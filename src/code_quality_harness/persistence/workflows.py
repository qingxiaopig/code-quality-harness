import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from code_quality_harness.domain.errors import StateConflict, TaskNotFound
from code_quality_harness.domain.workflow import (
    TERMINAL,
    TRANSITIONS,
    WorkflowEvent,
    WorkflowRun,
)
from code_quality_harness.persistence.sqlite import SQLiteTaskStore


class WorkflowStore:
    model: type[WorkflowRun] = WorkflowRun

    def __init__(self, store: SQLiteTaskStore) -> None:
        self.store = store

    def get(self, run_id: str) -> WorkflowRun:
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT payload FROM workflow_runs WHERE id = ?", (run_id,)
            ).fetchone()
        if row is None:
            raise TaskNotFound("Workflow does not exist")
        return self.model.model_validate_json(row[0])

    @staticmethod
    def _event(conn: sqlite3.Connection, run: WorkflowRun) -> None:
        event = WorkflowEvent(
            version=run.version,
            state=run.state,
            at=datetime.now(UTC),
            reason=run.reason,
        )
        conn.execute(
            "INSERT INTO workflow_events VALUES (?, ?, ?)",
            (run.run_id, run.version, event.model_dump_json()),
        )

    def create(self, run: WorkflowRun) -> None:
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "INSERT INTO workflow_runs VALUES (?, ?, ?)",
                (run.run_id, run.version, run.model_dump_json()),
            )
            self._event(conn, run)

    def save(self, previous: WorkflowRun, next_run: WorkflowRun) -> WorkflowRun:
        changed = next_run.state != previous.state
        if previous.state in TERMINAL or (
            changed
            and next_run.state not in TRANSITIONS.get(previous.state, ())
            and next_run.state not in {"FAILED", "BLOCKED", "CANCELLED", "TIMED_OUT"}
        ):
            raise StateConflict("Invalid workflow transition")
        updated = next_run.model_copy(update={"version": previous.version + 1})
        with self.store.transaction(immediate=True) as conn:
            cursor = conn.execute(
                "UPDATE workflow_runs SET version = ?, payload = ? WHERE id = ? AND version = ?",
                (
                    updated.version,
                    updated.model_dump_json(),
                    updated.run_id,
                    previous.version,
                ),
            )
            if cursor.rowcount != 1:
                raise StateConflict("Workflow changed concurrently")
            self._event(conn, updated)
        return updated

    def events(self, run_id: str) -> tuple[WorkflowEvent, ...]:
        with self.store.transaction() as conn:
            return tuple(
                WorkflowEvent.model_validate_json(row[0])
                for row in conn.execute(
                    "SELECT payload FROM workflow_events WHERE run_id = ? ORDER BY version",
                    (run_id,),
                )
            )

    @staticmethod
    @contextmanager
    def lock(directory: Path) -> Iterator[None]:
        # A separate local database holds the per-run writer lock without locking the registries.
        conn = sqlite3.connect(directory / "runner.lock.sqlite", timeout=0)
        try:
            try:
                conn.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError:
                raise StateConflict("Workflow already has an active worker") from None
            yield
        finally:
            conn.close()

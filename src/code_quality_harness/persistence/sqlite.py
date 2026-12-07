import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pydantic import ValidationError

from code_quality_harness.domain.errors import StateConflict, StorageError, TaskNotFound
from code_quality_harness.domain.models import Task, TaskEvent


class SQLiteTaskStore:
    def __init__(self, path: Path, timeout: float) -> None:
        self.path = path
        self.timeout = timeout

    @contextmanager
    def transaction(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.path, timeout=self.timeout)
            try:
                connection.execute("PRAGMA foreign_keys = ON")
                with connection:
                    connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                    yield connection
            finally:
                connection.close()
        except (OSError, sqlite3.Error, ValidationError):
            raise StorageError("Local task storage operation failed") from None

    def migrate(self) -> None:
        with self.transaction(immediate=True) as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 3:
                return
            if version == 2:
                self._migrate_workflows(connection)
                return
            if version not in {0, 1}:
                raise StorageError("Unsupported database schema version")
            if version == 0:
                connection.execute(
                    "CREATE TABLE tasks (id TEXT PRIMARY KEY, version INTEGER NOT NULL "
                    "CHECK(version >= 0), payload TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE task_events (task_id TEXT NOT NULL REFERENCES tasks(id), "
                    "version INTEGER NOT NULL, payload TEXT NOT NULL, "
                    "PRIMARY KEY (task_id, version))"
                )
            for statement in (
                "CREATE TABLE issues (id TEXT PRIMARY KEY, repository TEXT NOT NULL, fingerprint TEXT NOT NULL, "
                "payload TEXT NOT NULL, UNIQUE(repository, fingerprint))",
                "CREATE TABLE issue_events (issue_id TEXT NOT NULL REFERENCES issues(id), version INTEGER NOT NULL, "
                "state TEXT NOT NULL, occurred_at TEXT NOT NULL, PRIMARY KEY(issue_id, version))",
                "CREATE TABLE refactor_approvals (id TEXT PRIMARY KEY, payload TEXT NOT NULL)",
                "CREATE TABLE refactor_changes (workspace_id TEXT NOT NULL, patch_id TEXT NOT NULL, "
                "approval_id TEXT NOT NULL REFERENCES refactor_approvals(id), payload TEXT NOT NULL, "
                "PRIMARY KEY(workspace_id, patch_id))",
                "CREATE TABLE issue_changes (issue_id TEXT NOT NULL REFERENCES issues(id), workspace_id TEXT NOT NULL, "
                "patch_id TEXT NOT NULL, PRIMARY KEY(issue_id, workspace_id, patch_id), "
                "FOREIGN KEY(workspace_id, patch_id) REFERENCES refactor_changes(workspace_id, patch_id))",
                "CREATE TABLE issue_verifications (issue_id TEXT NOT NULL, workspace_id TEXT NOT NULL, "
                "patch_id TEXT NOT NULL, evidence_id TEXT NOT NULL, payload TEXT NOT NULL, "
                "PRIMARY KEY(issue_id, workspace_id, patch_id, evidence_id), "
                "FOREIGN KEY(issue_id, workspace_id, patch_id) REFERENCES issue_changes(issue_id, workspace_id, patch_id))",
                "CREATE TABLE issue_waivers (id TEXT PRIMARY KEY, issue_id TEXT NOT NULL REFERENCES issues(id), payload TEXT NOT NULL)",
            ):
                connection.execute(statement)
            self._migrate_workflows(connection)

    @staticmethod
    def _migrate_workflows(connection: sqlite3.Connection) -> None:
        connection.execute(
            "CREATE TABLE workflow_runs (id TEXT PRIMARY KEY, version INTEGER NOT NULL, "
            "payload TEXT NOT NULL)"
        )
        connection.execute(
            "CREATE TABLE workflow_events (run_id TEXT NOT NULL REFERENCES workflow_runs(id), "
            "version INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(run_id, version))"
        )
        connection.execute("PRAGMA user_version = 3")

    @staticmethod
    def _append(connection: sqlite3.Connection, event: TaskEvent) -> None:
        connection.execute(
            "INSERT INTO task_events VALUES (?, ?, ?)",
            (event.task_id, event.version, event.model_dump_json()),
        )

    def create(self, task: Task, event: TaskEvent) -> None:
        with self.transaction() as connection:
            connection.execute(
                "INSERT INTO tasks VALUES (?, ?, ?)",
                (task.task_id, task.version, task.model_dump_json()),
            )
            self._append(connection, event)

    def get(self, task_id: str) -> Task:
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT payload FROM tasks WHERE id = ?", (task_id,)
            ).fetchone()
            if row is None:
                raise TaskNotFound("Task does not exist")
            return Task.model_validate_json(row[0])

    def update(self, task: Task, event: TaskEvent, expected_version: int) -> None:
        with self.transaction() as connection:
            cursor = connection.execute(
                "UPDATE tasks SET version = ?, payload = ? WHERE id = ? AND version = ?",
                (task.version, task.model_dump_json(), task.task_id, expected_version),
            )
            if cursor.rowcount != 1:
                raise StateConflict("Task state changed")
            self._append(connection, event)

    def events(self, task_id: str) -> list[TaskEvent]:
        with self.transaction() as connection:
            rows = connection.execute(
                "SELECT payload FROM task_events WHERE task_id = ? ORDER BY version",
                (task_id,),
            )
            return [TaskEvent.model_validate_json(row[0]) for row in rows]

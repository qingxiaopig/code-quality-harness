from datetime import UTC, datetime
from uuid import uuid4

from code_quality_harness.domain.errors import StateConflict
from code_quality_harness.domain.models import Task, TaskEvent, TaskSpec, TaskState
from code_quality_harness.domain.ports import TaskStore


class TaskManager:
    def __init__(self, store: TaskStore) -> None:
        self.store = store

    def start(self, spec: TaskSpec) -> Task:
        now = datetime.now(UTC)
        task = Task(
            task_id=uuid4().hex,
            spec=spec,
            state=TaskState.CREATED,
            version=0,
            created_at=now,
            updated_at=now,
        )
        self.store.create(
            task,
            TaskEvent(
                task_id=task.task_id,
                version=0,
                from_state=None,
                to_state=task.state,
                occurred_at=now,
            ),
        )
        return task

    def status(self, task_id: str) -> Task:
        return self.store.get(task_id)

    def cancel(self, task_id: str, expected_version: int) -> Task:
        previous = self.status(task_id)
        if previous.state != TaskState.CREATED or previous.version != expected_version:
            raise StateConflict("Task is no longer cancellable at this version")
        now = datetime.now(UTC)
        task = previous.model_copy(
            update={
                "state": TaskState.CANCELLED,
                "version": previous.version + 1,
                "updated_at": now,
            }
        )
        self.store.update(
            task,
            TaskEvent(
                task_id=task_id,
                version=task.version,
                from_state=previous.state,
                to_state=task.state,
                occurred_at=now,
            ),
            expected_version,
        )
        return task

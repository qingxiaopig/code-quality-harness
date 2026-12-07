import hashlib
import json
import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from code_quality_harness.cli import main
from code_quality_harness.config import load
from code_quality_harness.domain.errors import (
    ConfigurationError,
    PermissionDenied,
    StateConflict,
    TaskNotFound,
    ToolError,
)
from code_quality_harness.domain.models import (
    Capability,
    CapabilityContext,
    TaskSpec,
    TaskState,
    ToolRequest,
)
from code_quality_harness.gateway.executor import ToolGateway
from code_quality_harness.observability import JsonFormatter
from code_quality_harness.persistence.sqlite import SQLiteTaskStore
from code_quality_harness.workflow.task_manager import TaskManager


def test_config_precedence(tmp_path: Path) -> None:
    file = tmp_path / "settings.yaml"
    file.write_text("log_level: WARNING\nmax_read_bytes: 10\n", encoding="utf-8")
    settings = load(
        environ={"CQH_CONFIG": str(file), "CQH_MAX_READ_BYTES": "20"},
        overrides={"log_level": "DEBUG"},
    )
    assert settings.max_read_bytes == 20
    assert settings.log_level == "DEBUG"
    with pytest.raises(ConfigurationError):
        load(environ={"CQH_MAX_READ_BYTES": "-1"})


def test_task_persistence_and_version_conflict(tmp_path: Path) -> None:
    store = SQLiteTaskStore(tmp_path / "state.sqlite", 1)
    store.migrate()
    store.migrate()
    manager = TaskManager(store)
    with pytest.raises(TaskNotFound):
        manager.status("missing")
    task = manager.start(
        TaskSpec(repository_id="repo", target_id="target", config_digest="a" * 64)
    )
    assert manager.status(task.task_id) == task
    cancelled = manager.cancel(task.task_id, 0)
    assert cancelled.state is TaskState.CANCELLED
    assert [event.version for event in store.events(task.task_id)] == [0, 1]
    with pytest.raises(StateConflict):
        manager.cancel(task.task_id, 0)


def test_task_contract_rejects_unknown_field() -> None:
    with pytest.raises(ValidationError):
        TaskSpec.model_validate(
            {
                "repository_id": "repo",
                "target_id": "target",
                "config_digest": "a" * 64,
                "other": 1,
            }
        )


def test_gateway_hash_and_denials(tmp_path: Path) -> None:
    (tmp_path / "sample").write_bytes(b"abc")
    context = CapabilityContext(
        role="AUDIT",
        stage="AUDITING",
        resource_id="snapshot",
        root=tmp_path,
        grants=frozenset({Capability.READ}),
    )
    gateway = ToolGateway(3)
    request = ToolRequest(
        tool_id="file.sha256", resource_id="snapshot", relative_path="sample"
    )
    result = gateway.dispatch(request, context)
    assert result.sha256 == hashlib.sha256(b"abc").hexdigest()
    for update in (
        {"relative_path": "../outside"},
        {"relative_path": "C:sample"},
        {"tool_id": "process.execute"},
        {"resource_id": "another"},
    ):
        with pytest.raises(PermissionDenied):
            gateway.dispatch(request.model_copy(update=update), context)
    with pytest.raises(PermissionDenied):
        gateway.dispatch(request, context.model_copy(update={"stage": "APPLYING"}))
    with pytest.raises(ToolError):
        ToolGateway(2).dispatch(request, context)


def test_cli_lifecycle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    prefix = ["--database", str(tmp_path / "cli.sqlite")]
    assert main([*prefix, "create", "repo", "--target", "base"]) == 0
    task = json.loads(capsys.readouterr().out)
    assert main([*prefix, "task-status", task["task_id"]]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "CREATED"
    assert main([*prefix, "task-cancel", task["task_id"], "--version", "0"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "CANCELLED"


def test_structured_log_omits_arguments() -> None:
    record = logging.LogRecord("test", logging.INFO, "", 1, "event", ("secret",), None)
    formatted = JsonFormatter().format(record)
    assert json.loads(formatted)["event"] == "event"
    assert "secret" not in formatted

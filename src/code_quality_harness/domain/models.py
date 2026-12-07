from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1"] = "1"


class TaskMode(StrEnum):
    AUDIT_ONLY = "AUDIT_ONLY"
    AUDIT_AND_PLAN = "AUDIT_AND_PLAN"
    FULL_REFACTOR = "FULL_REFACTOR"


class TaskState(StrEnum):
    CREATED = "CREATED"
    CANCELLED = "CANCELLED"


class TaskSpec(Contract):
    repository_id: Identifier
    target_id: Identifier
    mode: TaskMode = TaskMode.AUDIT_ONLY
    baseline_selection: Literal["COMMIT", "CURRENT_TREE"] = "COMMIT"
    config_digest: Digest


class Task(Contract):
    task_id: Identifier
    spec: TaskSpec
    state: TaskState
    version: int = Field(ge=0)
    created_at: datetime
    updated_at: datetime


class TaskEvent(Contract):
    task_id: Identifier
    version: int = Field(ge=0)
    from_state: TaskState | None
    to_state: TaskState
    occurred_at: datetime


class Capability(StrEnum):
    READ = "READ"
    WRITE = "WRITE"
    EXECUTE = "EXECUTE"
    NETWORK = "NETWORK"
    DESTRUCTIVE = "DESTRUCTIVE"


class CapabilityContext(Contract):
    role: Literal["AUDIT", "REFACTOR", "VERIFICATION"]
    stage: Literal["PROFILING", "AUDITING", "APPLYING", "VERIFYING"]
    resource_id: Identifier
    root: Path
    grants: frozenset[Capability]


class ToolRequest(Contract):
    tool_id: Identifier
    resource_id: Identifier
    relative_path: Identifier


class ToolRun(Contract):
    run_id: Identifier
    tool_id: Identifier
    resource_id: Identifier
    started_at: datetime
    duration_ms: int = Field(ge=0)
    sha256: Digest
    size_bytes: int = Field(ge=0)

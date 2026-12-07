from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field

from code_quality_harness.domain.control import (
    AuditAgentRequest,
    AuditAgentResult,
    RefactorDraft,
)
from code_quality_harness.domain.models import Contract, TaskMode
from code_quality_harness.domain.plan import RefactoringPlan
from code_quality_harness.domain.release import ReleaseReadiness

WorkflowState = Literal[
    "CREATED",
    "AUDITED",
    "PLANNED",
    "WAITING_APPROVAL",
    "APPROVED",
    "APPLYING",
    "VERIFYING",
    "RELEASING",
    "COMPLETED",
    "FAILED",
    "BLOCKED",
    "CANCELLED",
    "TIMED_OUT",
]

TERMINAL = frozenset({"COMPLETED", "FAILED", "BLOCKED", "CANCELLED", "TIMED_OUT"})
TRANSITIONS: Mapping[WorkflowState, frozenset[WorkflowState]] = {
    "CREATED": frozenset({"AUDITED"}),
    "AUDITED": frozenset({"PLANNED", "COMPLETED", "BLOCKED"}),
    "PLANNED": frozenset({"WAITING_APPROVAL", "RELEASING", "COMPLETED"}),
    "WAITING_APPROVAL": frozenset({"APPROVED", "RELEASING"}),
    "APPROVED": frozenset({"APPLYING"}),
    "APPLYING": frozenset({"VERIFYING"}),
    "VERIFYING": frozenset({"WAITING_APPROVAL", "RELEASING"}),
    "RELEASING": frozenset({"COMPLETED", "FAILED", "BLOCKED"}),
}


class WorkflowRequest(Contract):
    audit: AuditAgentRequest
    mode: TaskMode = TaskMode.AUDIT_ONLY
    artifacts_root: Path
    deadline: AwareDatetime
    release_reviews: Path | None = None


class ApprovedStep(Contract):
    workspace: Path
    draft: RefactorDraft
    approval_id: str


class WorkflowRun(Contract):
    run_id: str
    request: WorkflowRequest
    directory: Path
    state: WorkflowState = "CREATED"
    version: int = 0
    cancel_requested: bool = False
    audit: AuditAgentResult | None = None
    plan: RefactoringPlan | None = None
    workspace: Path | None = None
    pending: ApprovedStep | None = None
    finished: tuple[ApprovedStep, ...] = ()
    reports: tuple[Path, ...] = ()
    attempt: Path | None = None
    release: ReleaseReadiness | None = None
    release_directory: Path | None = None
    outcome: Literal["COMPLETED", "FAILED", "BLOCKED"] = "COMPLETED"
    reason: str | None = None


class WorkflowEvent(Contract):
    version: int = Field(ge=0)
    state: WorkflowState
    at: AwareDatetime
    reason: str | None = None

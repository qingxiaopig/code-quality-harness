from pathlib import Path

from pydantic import AwareDatetime, Field

from code_quality_harness.domain.models import Contract, Digest, Identifier
from code_quality_harness.domain.workflow import WorkflowRun

BATCH_ORDER = ("stage0", "batch1", "batch2", "batch3", "batch4", "batch5", "batch6", "final")


class Batch(Contract):
    batch_id: str
    label: str
    task_ids: tuple[str, ...] = ()


class SkipRecord(Contract):
    task_id: Identifier
    reason: str


class ApprovalRequestRecord(Contract):
    """Human approval binding: task, issues, source baseline, patch digest, diff, risk and verification plan."""

    request_id: Identifier
    task_id: Identifier
    issue_ids: tuple[Identifier, ...] = Field(min_length=1)
    patch_id: Digest
    patch_sha256: Digest
    baseline_commit: Identifier
    workspace: Path
    files: tuple[str, ...] = Field(min_length=1)
    diff: str
    risk: str
    verification_ids: tuple[Identifier, ...] = Field(min_length=1)
    verification_argv: tuple[str, ...] = ()
    replacements: dict[str, str | None]
    expires_at: AwareDatetime
    created_at: AwareDatetime


class AutopilotRun(WorkflowRun):
    batches: tuple[Batch, ...] = ()
    skipped: tuple[SkipRecord, ...] = ()
    gate: ApprovalRequestRecord | None = None
    auto_approved: tuple[str, ...] = ()

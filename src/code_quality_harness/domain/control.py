from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, Field

from code_quality_harness.domain.audit import AuditReport, AuditRequest
from code_quality_harness.domain.models import Contract, Digest, Identifier
from code_quality_harness.domain.patch import ChangeRecord
from code_quality_harness.domain.plan import ArtifactIssue, IssueArtifact, PlanTask
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.semantic_refactor import Impact, Strategy
from code_quality_harness.domain.verification import (
    VerificationEvidence,
    VerificationReport,
)

IssueState = Literal[
    "OPEN",
    "PLANNED",
    "APPROVED",
    "FIXED",
    "VERIFIED",
    "CLOSED",
    "BLOCKED",
    "WAIVED",
    "REOPENED",
]


class AuditAgentRequest(Contract):
    repository_id: Identifier
    audit: AuditRequest
    policy_sources: tuple[Path, ...] = Field(min_length=1)
    target_id: str | None = None
    semantic: bool = True
    version_pins: dict[str, str] = Field(default_factory=dict)
    approved_override_hashes: frozenset[str] = frozenset()
    approved_exception_ids: frozenset[str] = frozenset()


class AuditAgentResult(Contract):
    profile: RepositoryProfile
    policy: PolicyBundle
    audit: AuditReport
    issues: IssueArtifact


class RegistryIssue(Contract):
    repository_id: Identifier
    fingerprint: Digest
    issue: ArtifactIssue
    state: IssueState = "OPEN"
    policy_bundle_id: Digest | None = None
    task_id: str | None = None
    planned_task: PlanTask | None = None
    planned_commit: str | None = None
    version: int = 0


class RegistryApproval(Contract):
    approval_id: Identifier
    actor: Identifier
    task_id: Identifier
    patch_id: Digest
    workspace_id: Identifier
    baseline_commit: Identifier
    paths: frozenset[str] = Field(min_length=1)
    verification_ids: frozenset[str] = Field(min_length=1)
    expires_at: AwareDatetime
    confirmed_impacts: frozenset[Impact] = frozenset()


class RegistryWaiver(Contract):
    approval_id: Identifier
    approver: Identifier
    issue_id: Identifier
    exception_id: Identifier
    rule_id: Identifier
    policy_bundle_id: Digest
    reason: Identifier
    expires_at: AwareDatetime


class RefactorDraft(Contract):
    task: PlanTask
    patch_id: Digest
    workspace_id: Identifier
    baseline_commit: Identifier
    paths: tuple[str, ...]
    strategy: Strategy
    impacts: tuple[Impact, ...]


class RegistryChange(Contract):
    draft: RefactorDraft
    approval_id: Identifier
    status: Literal["PREPARED", "APPLIED", "ROLLED_BACK"]
    files: tuple[ChangeRecord, ...] = ()
    applied_at: AwareDatetime | None = None


class RegistryVerification(Contract):
    evidence: VerificationEvidence
    report_path: Path
    candidate_patches: tuple[Digest, ...] = Field(min_length=1)


class VerificationAgentRequest(Contract):
    baseline: Path
    after: Path
    output: Path
    check_ids: tuple[str, ...] = ()
    timeout_seconds: float = Field(default=120, gt=0, le=1800)
    # Narrow a ruff check to the rules and files a single task actually changed
    # (baseline and after runs use the same scoped command). Empty means the
    # full catalog command runs, as before.
    select_rules: frozenset[str] = frozenset()
    scope_paths: tuple[str, ...] = ()


class VerificationAgentResult(Contract):
    output: Path
    report: VerificationReport

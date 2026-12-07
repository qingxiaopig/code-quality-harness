from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

from code_quality_harness.domain.models import Contract, Digest, Identifier
from code_quality_harness.domain.plan import ArtifactIssue

GateId = Literal[
    "license_ip",
    "sensitive_information",
    "secret_exposure",
    "private_dependencies",
    "customer_data",
    "high_risk_vulnerabilities",
    "configuration",
    "generalization",
    "module_architecture",
    "code_quality",
    "tests",
    "documentation",
    "pr_contribution",
]
ReleaseStatus = Literal["PASS", "FAIL", "BLOCKED"]


class ReleaseIssue(ArtifactIssue):
    blocking: bool | None = None
    remediation_state: str | None = None


class ReleaseIssues(BaseModel):
    policy_bundle_id: Digest | None = None
    issues: list[ReleaseIssue]


class ReleaseChange(BaseModel):
    issue_ids: list[Identifier] = Field(
        default_factory=list, validation_alias="issue_ids"
    )
    approved_issue_ids: list[Identifier] = Field(default_factory=list)
    patch_id: Digest | None = None
    snapshot_id: Digest | None = None
    evidence_ids: list[Identifier] = Field(default_factory=list)
    status: Identifier


class ReleaseChanges(BaseModel):
    changes: list[ReleaseChange]


class ReviewArtifact(Contract):
    path: str
    sha256: Digest


class GateReview(Contract):
    review_id: Identifier
    gate: GateId
    reviewer: Identifier
    decision: Literal["PASS", "FAIL", "NOT_APPLICABLE"]
    reason: str = Field(min_length=1)
    reviewed_at: AwareDatetime
    expires_at: AwareDatetime
    artifacts: tuple[ReviewArtifact, ...] = Field(min_length=1)
    rule_ids: tuple[Identifier, ...] = ()


class WaiverApproval(Contract):
    approval_id: Identifier
    issue_id: Identifier
    rule_id: Identifier
    approver: Identifier
    reason: str = Field(min_length=1)
    starts_at: AwareDatetime
    expires_at: AwareDatetime
    artifact: ReviewArtifact


class ReleaseReviews(Contract):
    snapshot_id: Digest
    policy_bundle_id: Digest
    input_sha256: dict[str, Digest]
    reviews: tuple[GateReview, ...] = ()
    waivers: tuple[WaiverApproval, ...] = ()


class GateResult(Contract):
    gate: GateId
    applicable: bool
    result: ReleaseStatus | None
    reasons: tuple[str, ...]
    issue_ids: tuple[str, ...] = ()
    review_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    waiver_ids: tuple[str, ...] = ()


class ReleaseReadiness(Contract):
    snapshot_id: Digest
    policy_bundle_id: Digest
    assessed_at: AwareDatetime
    result: ReleaseStatus
    gates: tuple[GateResult, ...]

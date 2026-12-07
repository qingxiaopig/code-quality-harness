from typing import Literal

from pydantic import Field

from code_quality_harness.domain.models import Contract

SemanticDecision = Literal["CONFIRMED", "SUSPECTED", "NEEDS_HUMAN_REVIEW"]
SemanticRule = Literal[
    "GEN-SEM-001",
    "GEN-SEM-002",
    "CFG-SEM-001",
    "ARC-SEM-001",
    "ARC-SEM-002",
    "ARC-SEM-003",
    "ARC-SEM-004",
    "GEN-SEM-003",
    "SEC-SEM-001",
    "SEC-SEM-002",
    "ERR-SEM-001",
    "ERR-SEM-002",
    "PERF-SEM-001",
    "RMV-SEM-001",
    "BND-SEM-001",
]
# Review dimension for each semantic rule, mirroring the checklist families used
# in review-based audits (SOLID / SECURITY / QUALITY / BOUNDARY / REMOVAL).
Dimension = Literal[
    "SECURITY",
    "QUALITY",
    "BOUNDARY",
    "SOLID",
    "REMOVAL",
    "CONFIG",
    "ARCHITECTURE",
]
CoverageStatus = Literal["COVERED", "PARTIAL", "NOT_APPLICABLE", "SKIPPED"]


class SourceLocation(Contract):
    path: str = Field(min_length=1)
    line: int = Field(ge=1)


class SemanticEvidence(Contract):
    kind: Literal["STRUCTURE", "CALL", "CONFIG_REFERENCE", "DETERMINISTIC_FINDING"]
    location: SourceLocation
    detail: str
    related_location: SourceLocation | None = None
    related_rule_id: str | None = None


class SemanticCandidate(Contract):
    rule_id: SemanticRule
    location: SourceLocation
    evidence: tuple[SemanticEvidence, ...] = Field(min_length=2)
    terminating_environment_guard: bool = False


class SemanticReview(Contract):
    """Optional second-opinion result attached to a semantic issue.

    A review can only adjust an existing issue; it never invents findings.
    `source` records where the decision came from so the report stays honest
    about whether an external model was involved.
    """

    source: Literal["local", "llm"]
    status: SemanticDecision
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    summary: str
    note: str


class SemanticIssue(Contract):
    issue_id: str
    path: str
    line: int = Field(ge=1)
    rule_id: SemanticRule
    dimension: Dimension
    status: SemanticDecision
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    summary: str
    evidence: tuple[SemanticEvidence, ...] = Field(min_length=2)
    remediation: str
    auto_fix: Literal["MANUAL_ONLY", "ASSISTED_REVIEW"]
    review: SemanticReview | None = None


class DimensionCoverage(Contract):
    dimension: Dimension
    status: CoverageStatus
    reason: str


class SemanticReport(Contract):
    status: Literal["COMPLETED", "PARTIAL", "NOT_APPLICABLE", "TIMEOUT", "CANCELLED"]
    reasons: tuple[str, ...] = ()
    issues: tuple[SemanticIssue, ...] = ()
    # Declares which review dimensions were checked and how completely, so the
    # report never silently claims coverage it does not have.
    coverage: tuple[DimensionCoverage, ...] = ()

from enum import IntEnum
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, model_validator

from code_quality_harness.domain.models import Contract, Digest

Text = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Priority = Literal["P0", "P1", "P2"]
Mode = Literal["AUTO", "AI_ASSISTED", "HUMAN_REQUIRED"]
RelationKind = Literal[
    "shared_file", "shared_module", "shared_rule", "file_reference", "module_dependency"
]
EvidenceStatus = Literal["CONFIRMED", "SUSPECTED", "UNVERIFIED"]
Confidence = Literal["HIGH", "MEDIUM", "LOW"]
Fixability = Literal["AUTO_SAFE", "REVIEW_REQUIRED", "NOT_FIXABLE"]
ModificationRisk = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ExecutionApproval = Literal["REQUIRED", "APPROVED"]

# Registered deterministic recipes. Only these rule IDs may produce AUTO tasks, and
# only when the named tool is the evidence source for the finding.
SAFE_FIX_RECIPES: dict[str, str] = {
    "I001": "ruff",
    "W291": "ruff",
    "W292": "ruff",
    "W293": "ruff",
}


class ArtifactLocation(BaseModel):
    path: str
    line: int | None = Field(default=None, ge=1)
    symbol: Text | None = None


class ArtifactEvidence(BaseModel):
    tool: Text | None = None
    kind: Text | None = None
    path: str | None = None
    line: int | None = Field(default=None, ge=1)
    location: ArtifactLocation | None = None
    related_location: ArtifactLocation | None = None

    @model_validator(mode="after")
    def has_source(self) -> "ArtifactEvidence":
        if not (self.tool or self.kind or self.path or self.location):
            raise ValueError("Issue evidence must identify a source or location")
        return self


class ArtifactIssue(BaseModel):
    issue_id: Text
    rule_id: Text
    category: Text | None = None
    priority: Priority | None = None
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    status: Literal[
        "CONFIRMED",
        "SUSPECTED",
        "NEEDS_HUMAN_REVIEW",
        "OPEN",
        "PLANNED",
        "APPROVED",
        "FIXED",
        "VERIFIED",
        "CLOSED",
        "WAIVED",
        "REOPENED",
        "BLOCKED",
        "DISMISSED",
    ] = "OPEN"
    path: str | None = None
    line: int | None = Field(default=None, ge=1)
    location: ArtifactLocation | None = None
    evidence: list[ArtifactEvidence] = Field(min_length=1)
    observation_status: (
        Literal["CONFIRMED", "SUSPECTED", "NEEDS_HUMAN_REVIEW"] | None
    ) = None
    auto_fix: Text | None = None
    requires_human_review: bool = False
    evidence_status: EvidenceStatus | None = None
    confidence: Confidence | None = None
    fixability: Fixability | None = None
    modification_risk: ModificationRisk | None = None
    execution_approval: ExecutionApproval | None = None


class IssueArtifact(BaseModel):
    schema_version: Literal["1"] = "1"
    policy_bundle_id: Digest | None = None
    issues: list[ArtifactIssue]


class Phase(IntEnum):
    RIGHTS_AND_ASSETS = 1
    CREDENTIALS_AND_SENSITIVE_DATA = 2
    PRIVATE_AND_ENVIRONMENT_DEPENDENCIES = 3
    CONFIGURATION_EXTRACTION = 4
    CUSTOMER_CUSTOMIZATION = 5
    ARCHITECTURE_DECOUPLING = 6
    NAMING_AND_QUALITY = 7
    DOCUMENTATION_AND_TESTS = 8


class PlanIssue(Contract):
    issue_ids: tuple[Text, ...] = Field(min_length=1)
    rule_id: Text
    phase: Phase
    priority: Priority
    location: ArtifactLocation | None
    evidence_count: int = Field(ge=1)


class IssueRelation(Contract):
    kind: RelationKind
    scope: str
    target: str | None = None
    issue_ids: tuple[Text, ...] = Field(min_length=1)


class TaskScope(Contract):
    module: str
    candidate_files: tuple[str, ...]
    inspect_only_files: tuple[str, ...] = ()
    requires_scope_confirmation: bool


class AcceptanceMethod(Contract):
    method: str
    required_evidence: str
    policy_rule_ids: tuple[str, ...] = ()
    argv_candidate: tuple[str, ...] = ()
    directory: str | None = None
    status: Literal["NOT_RUN"] = "NOT_RUN"


class PlanTask(Contract):
    task_id: str
    phase: Phase
    title: str
    mode: Mode
    priority: Priority
    issue_ids: tuple[Text, ...] = Field(min_length=1)
    depends_on: tuple[str, ...]
    scope: TaskScope
    feasibility_reason: str
    approval_conditions: tuple[str, ...] = Field(min_length=1)
    acceptance: tuple[AcceptanceMethod, ...] = Field(min_length=1)


class RefactoringPlan(Contract):
    plan_id: Digest
    policy_bundle_id: Digest
    input_sha256: dict[str, Digest]
    baseline_commit: str | None
    issues: tuple[PlanIssue, ...]
    relations: tuple[IssueRelation, ...]
    tasks: tuple[PlanTask, ...]
    execution_order: tuple[str, ...]
    deferred_issue_ids: tuple[Text, ...] = ()
    notes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def valid_dag(self) -> "RefactoringPlan":
        task_ids = {task.task_id for task in self.tasks}
        if (
            len(task_ids) != len(self.tasks)
            or len(self.execution_order) != len(task_ids)
            or set(self.execution_order) != task_ids
        ):
            raise ValueError("Execution order must cover all tasks exactly once")
        expected = [
            identifier for issue in self.issues for identifier in issue.issue_ids
        ]
        assigned = [identifier for task in self.tasks for identifier in task.issue_ids]
        expected_issues = set(expected)
        if (
            len(expected) != len(expected_issues)
            or len(assigned) != len(expected_issues)
            or expected_issues != set(assigned)
            or expected_issues.intersection(self.deferred_issue_ids)
        ):
            raise ValueError("Tasks must trace exactly to the planned issue IDs")
        if any(
            not expected_issues.issuperset(relation.issue_ids)
            for relation in self.relations
        ):
            raise ValueError("Relations must refer to planned issues")
        positions = {
            identifier: index for index, identifier in enumerate(self.execution_order)
        }
        for task in self.tasks:
            if any(
                dependency not in positions
                or positions[dependency] >= positions[task.task_id]
                for dependency in task.depends_on
            ):
                raise ValueError("Task dependencies must precede the dependent task")
        return self

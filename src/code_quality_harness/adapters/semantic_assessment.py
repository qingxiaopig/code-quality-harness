import hashlib
from dataclasses import dataclass

from code_quality_harness.domain.semantic import (
    Dimension,
    SemanticCandidate,
    SemanticDecision,
    SemanticIssue,
    SemanticRule,
)


@dataclass(frozen=True)
class Assessment:
    status: SemanticDecision
    summary: str
    remediation: str
    dimension: Dimension


ASSESSMENTS: dict[SemanticRule, Assessment] = {
    "GEN-SEM-001": Assessment(
        "NEEDS_HUMAN_REVIEW",
        "An identity selector controls a separate behavior path; customer ownership is unverified",
        "Ask the workflow owner to confirm applicability and consider an explicit policy or extension point",
        "SECURITY",
    ),
    "GEN-SEM-002": Assessment(
        "NEEDS_HUMAN_REVIEW",
        "A project or lab selector controls a separate behavior path; ownership is unverified",
        "Confirm the integration scope with maintainers and consider explicit project configuration",
        "SECURITY",
    ),
    "CFG-SEM-001": Assessment(
        "SUSPECTED",
        "An environment-derived selector is compared with a fixed value to choose behavior",
        "Review supported deployment modes and make the behavior explicit in validated configuration",
        "CONFIG",
    ),
    "ARC-SEM-001": Assessment(
        "NEEDS_HUMAN_REVIEW",
        "An entry point combines runtime-facing network and session operations",
        "Compare this behavior with the supported Runtime API before deciding which logic belongs here",
        "ARCHITECTURE",
    ),
    "ARC-SEM-002": Assessment(
        "SUSPECTED",
        "One module directly performs multiple kinds of infrastructure work",
        "Review whether adapters or separate responsibilities would clarify the module boundary",
        "SOLID",
    ),
    "ARC-SEM-003": Assessment(
        "SUSPECTED",
        "One function directly calls into several local modules",
        "Review which collaborators need direct dependencies and whether a narrower interface is useful",
        "SOLID",
    ),
    "ARC-SEM-004": Assessment(
        "SUSPECTED",
        "A local wrapper only forwards arguments unchanged to another local function",
        "Check for a public API or extension role before simplifying the wrapper",
        "SOLID",
    ),
    "GEN-SEM-003": Assessment(
        "SUSPECTED",
        "A workflow combines multiple infrastructure effects with a fixed selector or configuration reference",
        "Separate workflow policy from infrastructure effects and review how to inject collaborators",
        "ARCHITECTURE",
    ),
    "SEC-SEM-001": Assessment(
        "SUSPECTED",
        "A composed string reaches a command or query sink",
        "Use parameterized queries or argument lists instead of string composition",
        "SECURITY",
    ),
    "SEC-SEM-002": Assessment(
        "SUSPECTED",
        "A filesystem check and the following operation are not atomic",
        "Use an atomic operation or handle the failure without a separate existence check",
        "SECURITY",
    ),
    "ERR-SEM-001": Assessment(
        "CONFIRMED",
        "An exception handler silently discards the error",
        "Re-raise, return a failure, or record a structured error instead of swallowing it",
        "QUALITY",
    ),
    "ERR-SEM-002": Assessment(
        "SUSPECTED",
        "An exception handler catches a broad base exception",
        "Catch specific exception types and let unexpected failures surface",
        "QUALITY",
    ),
    "PERF-SEM-001": Assessment(
        "CONFIRMED",
        "A loop performs a database or network call per iteration",
        "Batch the operation or move it out of the loop",
        "QUALITY",
    ),
    "RMV-SEM-001": Assessment(
        "SUSPECTED",
        "A private module function has no local references",
        "Confirm no dynamic or external caller exists before removing it",
        "REMOVAL",
    ),
    "BND-SEM-001": Assessment(
        "SUSPECTED",
        "A divisor is used without a zero check",
        "Validate the divisor or handle the zero case before dividing",
        "BOUNDARY",
    ),
}


class SemanticAssessment:
    """Assess structured facts without filesystem, tool, or provider access."""

    def assess(self, candidate: SemanticCandidate) -> SemanticIssue:
        rule = ASSESSMENTS[candidate.rule_id]
        status = rule.status
        summary = rule.summary
        if (
            candidate.rule_id == "CFG-SEM-001"
            and candidate.terminating_environment_guard
            and any(item.kind == "CONFIG_REFERENCE" for item in candidate.evidence)
        ):
            status = "CONFIRMED"
            summary = "A fixed environment comparison directly terminates the guarded code path"
        location = candidate.location
        key = f"{candidate.rule_id}\0{location.path}\0{location.line}".encode()
        return SemanticIssue(
            issue_id=hashlib.sha256(key).hexdigest(),
            path=location.path,
            line=location.line,
            rule_id=candidate.rule_id,
            dimension=rule.dimension,
            status=status,
            severity="HIGH"
            if status == "CONFIRMED" or candidate.rule_id.startswith("SEC-")
            else ("LOW" if candidate.rule_id == "ARC-SEM-004" else "MEDIUM"),
            summary=summary,
            evidence=candidate.evidence,
            remediation=rule.remediation,
            auto_fix="ASSISTED_REVIEW"
            if candidate.rule_id == "ARC-SEM-004"
            else "MANUAL_ONLY",
        )

from collections.abc import Callable
from hashlib import sha256
from threading import Event

from code_quality_harness.adapters.semantic_assessment import SemanticAssessment
from code_quality_harness.domain.control import AuditAgentRequest, AuditAgentResult
from code_quality_harness.domain.plan import (
    SAFE_FIX_RECIPES,
    ArtifactEvidence,
    ArtifactIssue,
    ArtifactLocation,
    Confidence,
    EvidenceStatus,
    Fixability,
    IssueArtifact,
    ModificationRisk,
)
from code_quality_harness.domain.profile import ProfileRequest
from code_quality_harness.domain.semantic import SemanticIssue
from code_quality_harness.skills.policy_rule_loader import PolicyRuleLoader
from code_quality_harness.skills.repository_profiler import RepositoryProfiler
from code_quality_harness.workflow.audit import audit_repository

SUSPECTED_RULES = {
    "SECRET-CANDIDATE",
    "SENSITIVE-LOG",
    "DEP-001",
    "LOCKFILE-UNPARSED",
    "POM-UNPARSED",
}
SECRET_RULES = {
    "SECRET-CANDIDATE",
    "SENSITIVE-LOG",
    "B105",
    "B106",
    "B107",
    "S105",
    "S106",
    "S107",
}
SEVERITY_RISK: dict[str, ModificationRisk] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "LOW",
}


def evidence_dimension(rule_id: str, status: str) -> tuple[EvidenceStatus, Confidence]:
    suspected = (
        "-SEM-" in rule_id
        or rule_id in SUSPECTED_RULES
        or rule_id.endswith("-REVIEW")
        or status in {"SUSPECTED", "NEEDS_HUMAN_REVIEW"}
    )
    return ("SUSPECTED", "LOW") if suspected else ("CONFIRMED", "HIGH")


def fixability_for(rule_id: str, evidence_status: EvidenceStatus, tool: str) -> Fixability:
    recipe = SAFE_FIX_RECIPES.get(rule_id)
    if recipe is not None and recipe == tool and evidence_status == "CONFIRMED":
        return "AUTO_SAFE"
    return "REVIEW_REQUIRED"


def risk_for(
    rule_id: str, severity: str | None, fixability: Fixability
) -> ModificationRisk:
    if fixability == "AUTO_SAFE":
        return "LOW"
    if rule_id in SECRET_RULES:
        return "HIGH"
    return SEVERITY_RISK.get(severity or "", "MEDIUM")


class AuditAgent(SemanticAssessment):
    """Coordinate read-only repository analysis and produce planner-compatible issues."""

    def __init__(self, max_read_bytes: int = 1_048_576) -> None:
        self.max_read_bytes = max_read_bytes

    def execute(
        self,
        request: AuditAgentRequest,
        *,
        cancelled: Event | None = None,
        assist: Callable[[SemanticIssue], SemanticIssue] | None = None,
    ) -> AuditAgentResult:
        profile = RepositoryProfiler(self.max_read_bytes).execute(
            ProfileRequest.model_validate(
                request.audit.model_dump(
                    exclude={"timeout_seconds", "advisory_file", "static_checks"}
                )
            )
        )
        policy = PolicyRuleLoader().execute(
            request.policy_sources,
            target_id=request.target_id,
            version_pins=request.version_pins,
            approved_override_hashes=request.approved_override_hashes,
            approved_exception_ids=request.approved_exception_ids,
        )
        audit = audit_repository(
            request.audit,
            max_read_bytes=self.max_read_bytes,
            semantic=request.semantic,
            cancelled=cancelled,
            assess=self.assess,
            assist=assist,
        )
        rules = {rule.rule_id: rule for rule in policy.rules}
        issues: dict[str, ArtifactIssue] = {}
        for run in audit.runs:
            for finding in run.findings:
                key = (
                    request.repository_id,
                    finding.rule_id,
                    finding.path,
                    finding.line,
                )
                identifier = sha256(repr(key).encode()).hexdigest()
                rule = rules.get(finding.rule_id)
                evidence_status, confidence = evidence_dimension(
                    finding.rule_id, "CONFIRMED"
                )
                fixability = fixability_for(
                    finding.rule_id, evidence_status, finding.scanner
                )
                evidence = ArtifactEvidence(
                    tool=finding.scanner,
                    path=finding.path,
                    line=finding.line,
                    related_location=ArtifactLocation(
                        path=finding.related_path, line=finding.related_line
                    )
                    if finding.related_path is not None
                    else None,
                )
                issue = issues.setdefault(
                    identifier,
                    ArtifactIssue(
                        issue_id=identifier,
                        rule_id=finding.rule_id,
                        category=rule.category if rule else None,
                        severity=rule.severity if rule else None,
                        status="CONFIRMED"
                        if evidence_status == "CONFIRMED"
                        else "SUSPECTED",
                        path=finding.path,
                        line=finding.line,
                        evidence=[evidence],
                        requires_human_review=evidence_status != "CONFIRMED",
                        evidence_status=evidence_status,
                        confidence=confidence,
                        fixability=fixability,
                        modification_risk=risk_for(
                            finding.rule_id,
                            rule.severity if rule else None,
                            fixability,
                        ),
                        execution_approval="REQUIRED",
                    ),
                )
                if evidence not in issue.evidence:
                    issue.evidence.append(evidence)
        if audit.semantic:
            for observation in audit.semantic.issues:
                identifier = sha256(
                    f"{request.repository_id}:{observation.issue_id}".encode()
                ).hexdigest()
                rule = rules.get(observation.rule_id)
                severity = rule.severity if rule else observation.severity
                evidence_status, confidence = evidence_dimension(
                    observation.rule_id, observation.status
                )
                fixability = fixability_for(
                    observation.rule_id, evidence_status, "semantic"
                )
                issues[identifier] = ArtifactIssue(
                    issue_id=identifier,
                    rule_id=observation.rule_id,
                    category=rule.category if rule else None,
                    severity=severity,
                    status=observation.status,
                    path=observation.path,
                    line=observation.line,
                    evidence=[
                        ArtifactEvidence(
                            kind=e.kind, path=e.location.path, line=e.location.line
                        )
                        for e in observation.evidence
                    ],
                    requires_human_review=observation.status != "CONFIRMED",
                    auto_fix=observation.auto_fix,
                    evidence_status=evidence_status,
                    confidence=confidence,
                    fixability=fixability,
                    modification_risk=risk_for(
                        observation.rule_id, severity, fixability
                    ),
                    execution_approval="REQUIRED",
                )
        return AuditAgentResult(
            profile=profile,
            policy=policy,
            audit=audit,
            issues=IssueArtifact(
                policy_bundle_id=policy.bundle_id,
                issues=list(issues.values()),
            ),
        )

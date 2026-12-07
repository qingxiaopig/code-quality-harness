from collections.abc import Callable
from threading import Event
from time import monotonic

from code_quality_harness.adapters.audit_semantic import semantic_candidates
from code_quality_harness.adapters.semantic_assessment import SemanticAssessment
from code_quality_harness.domain.audit import AuditReport, AuditRequest
from code_quality_harness.domain.semantic import (
    DimensionCoverage,
    SemanticCandidate,
    SemanticIssue,
    SemanticReport,
)
from code_quality_harness.skills.code_auditor import (
    CodeAuditor,
    ScanStopped,
    checkpoint_until,
)

DIMENSION_COVERAGE: tuple[DimensionCoverage, ...] = (
    DimensionCoverage(
        dimension="SECURITY",
        status="PARTIAL",
        reason="pattern-based checks only; no taint or authorization analysis",
    ),
    DimensionCoverage(
        dimension="QUALITY",
        status="PARTIAL",
        reason="structural error-handling and loop-query checks only",
    ),
    DimensionCoverage(
        dimension="BOUNDARY", status="PARTIAL", reason="division checks only"
    ),
    DimensionCoverage(
        dimension="SOLID",
        status="PARTIAL",
        reason="cohesion and dependency heuristics only",
    ),
    DimensionCoverage(
        dimension="REMOVAL", status="PARTIAL", reason="private unused functions only"
    ),
    DimensionCoverage(
        dimension="CONFIG",
        status="COVERED",
        reason="configuration branch rules executed",
    ),
    DimensionCoverage(
        dimension="ARCHITECTURE",
        status="COVERED",
        reason="architecture rules executed",
    ),
)


def _skipped_coverage(reason: str) -> tuple[DimensionCoverage, ...]:
    return tuple(
        DimensionCoverage(dimension=item.dimension, status="SKIPPED", reason=reason)
        for item in DIMENSION_COVERAGE
    )


def audit_repository(
    request: AuditRequest,
    *,
    max_read_bytes: int,
    semantic: bool = False,
    cancelled: Event | None = None,
    assess: Callable[[SemanticCandidate], SemanticIssue] | None = None,
    assist: Callable[[SemanticIssue], SemanticIssue] | None = None,
) -> AuditReport:
    token = cancelled if cancelled is not None else Event()
    report, data = CodeAuditor(max_read_bytes).scan(request, cancelled=token)
    if not semantic:
        return report
    if token.is_set():
        result = SemanticReport(
            status="CANCELLED",
            reasons=("cancel_requested",),
            coverage=_skipped_coverage("cancel_requested"),
        )
    elif "Python" not in data.languages:
        result = (
            SemanticReport(
                status="PARTIAL",
                reasons=("repository_input_incomplete",),
                coverage=_skipped_coverage("repository_input_incomplete"),
            )
            if data.gaps
            else SemanticReport(
                status="NOT_APPLICABLE",
                reasons=("python_required",),
                coverage=_skipped_coverage("python_required"),
            )
        )
    else:
        assess = assess or SemanticAssessment().assess
        check = checkpoint_until(monotonic() + request.timeout_seconds, token)
        issues: dict[str, SemanticIssue] = {}
        gaps = set()
        if data.gaps:
            gaps.add("repository_input_incomplete")
        if data.languages - {"Python"}:
            gaps.add("other_languages_not_analyzed")
        findings = [item for run in report.runs for item in run.findings]
        try:
            for candidate in semantic_candidates(data, findings, check, gaps):
                issue = assess(candidate)
                issues[issue.issue_id] = issue
            check()
            if assist is not None:
                for key in tuple(issues):
                    issues[key] = assist(issues[key])
            result = SemanticReport(
                status="PARTIAL" if gaps else "COMPLETED",
                reasons=tuple(sorted(gaps)),
                issues=tuple(issues.values()),
                coverage=DIMENSION_COVERAGE,
            )
        except ScanStopped as error:
            result = SemanticReport(
                status=error.status,
                reasons=("semantic_analysis_interrupted",),
                issues=tuple(issues.values()),
                coverage=DIMENSION_COVERAGE,
            )
        except KeyboardInterrupt:
            token.set()
            result = SemanticReport(
                status="CANCELLED",
                reasons=("cancel_requested",),
                issues=tuple(issues.values()),
                coverage=DIMENSION_COVERAGE,
            )
        except RecursionError:
            result = SemanticReport(
                status="PARTIAL",
                reasons=("semantic_structure_limit",),
                issues=tuple(issues.values()),
                coverage=DIMENSION_COVERAGE,
            )
    return report.model_copy(update={"semantic": result})

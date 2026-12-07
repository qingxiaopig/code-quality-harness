"""Tests for the dimensioned semantic review rules and report coverage matrix.

Covers the checklist-driven rule families added from review-based audits:
SECURITY (injection / TOCTOU), QUALITY (swallowed and broad exceptions,
per-iteration queries), BOUNDARY (division), REMOVAL (unused private
functions), plus the explicit coverage declaration on SemanticReport.
"""

from code_quality_harness.adapters.audit_semantic import semantic_candidates
from code_quality_harness.adapters.semantic_assessment import SemanticAssessment
from code_quality_harness.domain.audit import AuditInput, AuditRequest
from code_quality_harness.domain.semantic import SemanticIssue
from code_quality_harness.workflow.audit import audit_repository


def analyze(source: str, path: str = "app.py") -> list[SemanticIssue]:
    data = AuditInput(
        paths=frozenset({path}),
        texts={path: source},
        languages=frozenset({"Python"}),
        gaps={},
    )
    gaps: set[str] = set()
    candidates = semantic_candidates(data, [], lambda: None, gaps)
    return [SemanticAssessment().assess(candidate) for candidate in candidates]


def test_swallowed_and_broad_exception_handlers():
    issues = analyze(
        """
def swallow():
    try:
        run()
    except ValueError:
        pass


def broad():
    try:
        run()
    except Exception:
        log()
"""
    )
    by_rule = {issue.rule_id: issue for issue in issues}
    assert by_rule["ERR-SEM-001"].status == "CONFIRMED"
    assert by_rule["ERR-SEM-001"].dimension == "QUALITY"
    assert by_rule["ERR-SEM-002"].status == "SUSPECTED"
    assert by_rule["ERR-SEM-002"].dimension == "QUALITY"


def test_loop_query_candidates_reports_n_plus_one():
    issues = analyze(
        """
import sqlite3


def load(ids):
    rows = []
    for item in ids:
        rows.append(sqlite3.connect("db").execute("select 1"))
    return rows
"""
    )
    performance = [issue for issue in issues if issue.rule_id == "PERF-SEM-001"]
    assert len(performance) == 1
    assert performance[0].status == "CONFIRMED"
    assert performance[0].dimension == "QUALITY"


def test_toctou_and_interpolation_sink_are_security_suspected():
    issues = analyze(
        """
import os


def load(path):
    if os.path.exists(path):
        return open(path).read()


def run_query(cursor, name):
    cursor.execute(f"select * from t where name = {name}")
"""
    )
    by_rule = {issue.rule_id: issue for issue in issues}
    assert by_rule["SEC-SEM-002"].dimension == "SECURITY"
    assert by_rule["SEC-SEM-002"].status == "SUSPECTED"
    assert by_rule["SEC-SEM-001"].dimension == "SECURITY"
    assert by_rule["SEC-SEM-001"].status == "SUSPECTED"


def test_division_boundary_flags_literal_and_parameter_divisors():
    issues = analyze(
        """
def avg(total, count):
    return total / count


def broken(total):
    return total / 0
"""
    )
    division = [issue for issue in issues if issue.rule_id == "BND-SEM-001"]
    assert len(division) == 2
    assert all(issue.dimension == "BOUNDARY" for issue in division)


def test_division_parameter_with_guard_is_not_flagged():
    issues = analyze(
        """
def avg(total, count):
    if count == 0:
        return 0
    return total / count
"""
    )
    division = [issue for issue in issues if issue.rule_id == "BND-SEM-001"]
    assert division == []


def test_unused_private_function_is_flagged_once():
    issues = analyze(
        """
def _helper(value):
    return value


def _used(value):
    return value


def caller():
    return _used(1)
"""
    )
    removal = [issue for issue in issues if issue.rule_id == "RMV-SEM-001"]
    assert len(removal) == 1
    assert removal[0].dimension == "REMOVAL"
    assert removal[0].status == "SUSPECTED"


def test_security_issues_carry_high_severity():
    issues = analyze(
        """
import os


def load(path):
    if os.path.exists(path):
        return open(path).read()
"""
    )
    assert issues
    for issue in issues:
        assert issue.dimension == "SECURITY"
        assert issue.severity == "HIGH"


def test_semantic_report_declares_dimension_coverage(tmp_path):
    (tmp_path / "app.py").write_text(
        "def main():\n    return 1\n", encoding="utf-8"
    )
    request = AuditRequest(
        repository_path=tmp_path,
        timeout_seconds=20,
        max_depth=3,
        exclude_dirs=[],
        include_languages=[],
    )
    report = audit_repository(
        request, max_read_bytes=64 * 1024 * 1024, semantic=True
    )
    assert report.semantic.status == "COMPLETED"
    by_dimension = {item.dimension: item for item in report.semantic.coverage}
    assert set(by_dimension) == {
        "SECURITY",
        "QUALITY",
        "BOUNDARY",
        "SOLID",
        "REMOVAL",
        "CONFIG",
        "ARCHITECTURE",
    }
    assert by_dimension["CONFIG"].status == "COVERED"
    assert by_dimension["ARCHITECTURE"].status == "COVERED"
    assert by_dimension["SECURITY"].status == "PARTIAL"

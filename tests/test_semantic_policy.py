"""Stage-2 tests: semantic rules as policy rules, and the optional assist seam."""

import json
from pathlib import Path

import pytest

from code_quality_harness.adapters.audit_semantic import semantic_candidates
from code_quality_harness.adapters.semantic_assessment import SemanticAssessment
from code_quality_harness.adapters.semantic_assist import Post, SemanticAssist
from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.domain.audit import AuditInput, AuditRequest
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.domain.plan import (
    ArtifactEvidence,
    ArtifactIssue,
    ArtifactLocation,
    Phase,
)
from code_quality_harness.domain.profile import ProfileRequest
from code_quality_harness.domain.semantic import SemanticIssue
from code_quality_harness.policy.resolver import resolve
from code_quality_harness.skills.refactoring_planner import (
    IssueGroup,
    RefactoringPlanner,
    classify,
)
from code_quality_harness.skills.release_readiness import classify as gate_classify
from code_quality_harness.skills.repository_profiler import RepositoryProfiler
from code_quality_harness.workflow.audit import audit_repository

SEMANTIC_POLICY = """\
schema_version: "1"
policy_id: fixture-semantic-policy
version: 1.0.0
layer: common
rules:
  - rule_id: "ERR-SEM-001"
    name: "Silently swallowed exception"
    category: "ERR"
    severity: "MEDIUM"
    blocking: false
    description: "Review handlers that discard errors."
    scope: []
    check_method: "review"
    tool: "semantic_analysis"
    auto_fix: "NEVER"
    remediation: "Re-raise or record a structured error."
    verification: "Review the supporting evidence."
    references: []
    waivable: true
  - rule_id: "SEC-SEM-001"
    name: "Composed string reaches a sink"
    category: "SEC"
    severity: "HIGH"
    blocking: true
    description: "Review string composition at command or query sinks."
    scope: []
    check_method: "review"
    tool: "semantic_analysis"
    auto_fix: "NEVER"
    remediation: "Use parameterized queries or argument lists."
    verification: "Review the supporting evidence."
    references: []
    waivable: false
"""


def analyze(source: str) -> list[SemanticIssue]:
    data = AuditInput(
        paths=frozenset({"app.py"}),
        texts={"app.py": source},
        languages=frozenset({"Python"}),
        gaps={},
    )
    assess = SemanticAssessment().assess
    return [assess(item) for item in semantic_candidates(data, [], lambda: None, set())]


def test_declared_semantic_rules_get_policy_category_and_severity(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "source"
    repository.mkdir()
    repository.joinpath("app.py").write_text(
        "def swallow():\n"
        "    try:\n"
        "        risky()\n"
        "    except ValueError:\n"
        "        pass\n"
        "\n"
        "def query(cursor, name):\n"
        "    return cursor.execute('select * from ' + name)\n",
        encoding="utf-8",
    )
    policy = tmp_path / "semantic-policy.yaml"
    policy.write_text(SEMANTIC_POLICY, encoding="utf-8")
    request = AuditAgentRequest(
        repository_id="fixture-semantic-policy",
        policy_sources=(policy,),
        audit=AuditRequest(repository_path=repository),
        semantic=True,
    )
    result = AuditAgent().execute(request)
    issues = {issue.rule_id: issue for issue in result.issues.issues}
    swallowed = issues["ERR-SEM-001"]
    assert swallowed.category == "ERR"
    assert swallowed.severity == "MEDIUM"
    sink = issues["SEC-SEM-001"]
    assert sink.category == "SEC"
    assert sink.severity == "HIGH"


def test_undeclared_semantic_rule_keeps_observation_attributes(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "source"
    repository.mkdir()
    repository.joinpath("app.py").write_text(
        "def div(value):\n    return 10 // 0\n", encoding="utf-8"
    )
    policy = tmp_path / "semantic-policy.yaml"
    policy.write_text(SEMANTIC_POLICY, encoding="utf-8")
    request = AuditAgentRequest(
        repository_id="fixture-semantic-policy",
        policy_sources=(policy,),
        audit=AuditRequest(repository_path=repository),
        semantic=True,
    )
    result = AuditAgent().execute(request)
    issues = {issue.rule_id: issue for issue in result.issues.issues}
    division = issues["BND-SEM-001"]
    assert division.category is None
    assert division.severity == "MEDIUM"


def test_semantic_assist_is_inert_without_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CQH_SEMANTIC_LLM_ENDPOINT", raising=False)
    (tmp_path / "app.py").write_text(
        "def swallow():\n"
        "    try:\n"
        "        risky()\n"
        "    except ValueError:\n"
        "        pass\n",
        encoding="utf-8",
    )
    request = AuditRequest(repository_path=tmp_path)
    report = audit_repository(
        request,
        max_read_bytes=4096,
        semantic=True,
        assist=SemanticAssist().review,
    )
    assert report.semantic is not None and report.semantic.issues
    assert all(issue.review is None for issue in report.semantic.issues)


def test_semantic_assist_applies_llm_review_when_configured() -> None:
    (issue,) = [
        item
        for item in analyze(
            "def swallow():\n"
            "    try:\n"
            "        risky()\n"
            "    except ValueError:\n"
            "        pass\n"
        )
        if item.rule_id == "ERR-SEM-001"
    ]
    assist = SemanticAssist(
        endpoint="https://example.invalid",
        post=lambda url, payload: json.dumps(
            {"status": "CONFIRMED", "severity": "HIGH", "summary": "sink confirmed"}
        ),
    )
    reviewed = assist.review(issue)
    assert reviewed.status == "CONFIRMED"
    assert reviewed.severity == "HIGH"
    assert reviewed.review is not None
    assert reviewed.review.source == "llm"


def test_semantic_assist_keeps_issue_on_invalid_response() -> None:
    def make_post(raw: str) -> Post:
        def post(url: str, payload: dict[str, object]) -> str:
            return raw

        return post

    (issue,) = analyze(
        "def swallow():\n"
        "    try:\n"
        "        risky()\n"
        "    except ValueError:\n"
        "        pass\n"
    )
    for raw in ("not json", '{"status":"UNKNOWN","severity":"HIGH"}', "{}"):
        assist = SemanticAssist(endpoint="https://example.invalid", post=make_post(raw))
        assert assist.review(issue) is issue


def group_for(rule_id: str, category: str) -> IssueGroup:
    location = ArtifactLocation(path="src/app.py", line=1)
    group = IssueGroup(rule_id, location)
    group.originals.append(
        ArtifactIssue(
            issue_id=rule_id,
            rule_id=rule_id,
            category=category,
            status="CONFIRMED",
            path="src/app.py",
            line=1,
            evidence=[ArtifactEvidence(path="src/app.py", line=1)],
        )
    )
    return group


def test_new_semantic_categories_route_without_breaking_planner() -> None:
    """Policy-declared semantic categories must not break downstream routing."""

    for rule_id, category in (
        ("ERR-SEM-001", "ERR"),
        ("PERF-SEM-001", "PERF"),
        ("RMV-SEM-001", "RMV"),
        ("BND-SEM-001", "BND"),
    ):
        assert classify(group_for(rule_id, category), None) is Phase.NAMING_AND_QUALITY
        assert gate_classify(rule_id, category) == "code_quality"


def test_semantic_security_rules_plan_as_quality_but_stay_security_gated() -> None:
    """Sink composition and TOCTOU are code defects, not exported credentials."""

    for rule_id in ("SEC-SEM-001", "SEC-SEM-002"):
        assert classify(group_for(rule_id, "SEC"), None) is Phase.NAMING_AND_QUALITY
        assert gate_classify(rule_id, "SEC") == "high_risk_vulnerabilities"


def test_declared_blocking_raises_semantic_issue_priority(tmp_path: Path) -> None:
    """Policy blocking must reach semantic tasks even at MEDIUM severity."""

    repository = tmp_path / "source"
    repository.mkdir()
    repository.joinpath("app.py").write_text(
        "def query(cursor, name):\n"
        "    return cursor.execute('select * from ' + name)\n",
        encoding="utf-8",
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        SEMANTIC_POLICY.replace('severity: "HIGH"', 'severity: "MEDIUM"'),
        encoding="utf-8",
    )
    audited = AuditAgent().execute(
        AuditAgentRequest(
            repository_id="fixture-blocking",
            policy_sources=(policy,),
            audit=AuditRequest(repository_path=repository),
            semantic=True,
        )
    )
    plan = RefactoringPlanner().execute(
        RepositoryProfiler().execute(ProfileRequest(repository_path=repository)),
        resolve([policy]),
        audited.issues,
    )
    issue = next(item for item in plan.issues if item.rule_id == "SEC-SEM-001")
    assert issue.phase is Phase.NAMING_AND_QUALITY
    assert issue.priority == "P1"
    observed = next(
        item for item in audited.issues.issues if item.rule_id == "SEC-SEM-001"
    )
    assert observed.severity == "MEDIUM"

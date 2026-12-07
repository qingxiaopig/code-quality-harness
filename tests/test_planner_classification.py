import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.domain.errors import PermissionDenied
from code_quality_harness.domain.plan import (
    ArtifactEvidence,
    ArtifactIssue,
    ArtifactLocation,
    IssueArtifact,
)
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import ProfileRequest, RepositoryProfile
from code_quality_harness.gateway.audit_tools import ExternalTool
from code_quality_harness.policy.resolver import resolve
from code_quality_harness.skills import code_auditor
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.refactoring_planner import RefactoringPlanner
from code_quality_harness.skills.repository_profiler import RepositoryProfiler

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "policies"
FIXTURE = ROOT / "tests" / "fixtures" / "java_maven_project"


@pytest.fixture(scope="module")
def policy() -> PolicyBundle:
    return resolve([ROOT / "policies/common/baseline.yaml"])


@pytest.fixture(scope="module")
def profile() -> RepositoryProfile:
    return RepositoryProfiler().execute(ProfileRequest(repository_path=FIXTURE))


def classified(
    identifier: str,
    rule: str = "W291",
    *,
    rule_path: str = "app/source.java",
    evidence_status: str = "CONFIRMED",
    confidence: str = "HIGH",
    fixability: str = "AUTO_SAFE",
    risk: str = "LOW",
    severity: str = "LOW",
    tool: str = "ruff",
) -> ArtifactIssue:
    return ArtifactIssue(
        issue_id=identifier,
        rule_id=rule,
        status="CONFIRMED" if evidence_status == "CONFIRMED" else "SUSPECTED",
        severity=severity,
        path=rule_path,
        line=1,
        evidence=[ArtifactEvidence(tool=tool, path=rule_path, line=1)],
        requires_human_review=evidence_status != "CONFIRMED",
        evidence_status=evidence_status,
        confidence=confidence,
        fixability=fixability,
        modification_risk=risk,
        execution_approval="REQUIRED",
    )


def mode_of(plan, issue_id: str) -> str:
    return next(
        task.mode for task in plan.tasks if issue_id in task.issue_ids
    )


def test_deterministic_low_risk_finding_plans_auto(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = tmp_path / "source"
    repository.mkdir()
    (repository / "a.py").write_text("value = 1  \n", encoding="utf-8")
    script = (
        "import json,sys;"
        "print(json.dumps([{'code':'W291','filename':'input/a.py',"
        "'location':{'row':1}}]));sys.exit(1)"
    )
    monkeypatch.setattr(
        code_auditor,
        "TOOLS",
        (ExternalTool("ruff", sys.executable, "Python", ("-c", script)),),
    )
    request = AuditAgentRequest(
        repository_id="fixture-auto",
        policy_sources=(POLICIES / "common" / "baseline.yaml",),
        audit=AuditRequest(repository_path=repository),
        semantic=False,
    )
    result = AuditAgent().execute(request)
    (issue,) = [item for item in result.issues.issues if item.rule_id == "W291"]
    assert issue.status == "CONFIRMED"
    assert issue.evidence_status == "CONFIRMED"
    assert issue.confidence == "HIGH"
    assert issue.fixability == "AUTO_SAFE"
    assert issue.modification_risk == "LOW"
    assert issue.execution_approval == "REQUIRED"
    plan = RefactoringPlanner().execute(result.profile, result.policy, result.issues)
    assert mode_of(plan, issue.issue_id) == "AUTO"


def test_suspected_finding_never_plans_auto(
    tmp_path: Path, policy: PolicyBundle, profile: RepositoryProfile
) -> None:
    repository = tmp_path / "source"
    repository.mkdir()
    (repository / "pyproject.toml").write_text(
        '[project]\nname = "fixture"\ndependencies = ["PyYAML"]\n', encoding="utf-8"
    )
    (repository / "a.py").write_text(
        "import yaml\nimport undeclared_example\n", encoding="utf-8"
    )
    request = AuditAgentRequest(
        repository_id="fixture-suspected",
        policy_sources=(POLICIES / "common" / "baseline.yaml",),
        audit=AuditRequest(repository_path=repository),
        semantic=False,
    )
    result = AuditAgent().execute(request)
    (issue,) = [item for item in result.issues.issues if item.rule_id == "DEP-001"]
    assert issue.status == "SUSPECTED"
    assert issue.evidence_status == "SUSPECTED"
    assert issue.requires_human_review
    plan = RefactoringPlanner().execute(profile, result.policy, result.issues)
    assert mode_of(plan, issue.issue_id) == "HUMAN_REQUIRED"


def test_high_risk_finding_cannot_bypass_approval(
    profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    issue = classified("high-risk", risk="HIGH", severity="HIGH")
    plan = RefactoringPlanner().execute(
        profile, policy, IssueArtifact(issues=[issue])
    )
    (task,) = plan.tasks
    assert task.mode == "HUMAN_REQUIRED"
    assert task.approval_conditions


def test_missing_safe_fix_recipe_is_not_auto(
    profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    issue = classified(
        "no-recipe", "COMPLEX-FUNCTION", fixability="REVIEW_REQUIRED", tool="quality"
    )
    plan = RefactoringPlanner().execute(
        profile, policy, IssueArtifact(issues=[issue])
    )
    assert mode_of(plan, issue.issue_id) == "HUMAN_REQUIRED"


@pytest.mark.skipif(shutil.which("git") is None, reason="Git CLI unavailable")
def test_auto_task_still_requires_explicit_patch_approval(
    tmp_path: Path, profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    issue = classified("auto-approval")
    plan = RefactoringPlanner().execute(
        profile, policy, IssueArtifact(issues=[issue])
    )
    (task,) = plan.tasks
    assert task.mode == "AUTO" and task.approval_conditions
    source = tmp_path / "source"
    state = tmp_path / "state"
    source.mkdir()
    state.mkdir()
    git = ["git", "-c", "core.autocrlf=false"]
    subprocess.run([*git, "init"], cwd=source, check=True, capture_output=True)
    (source / "app").mkdir()
    (source / "app" / "source.java").write_text("class A {}\n", encoding="utf-8")
    subprocess.run(
        [*git, "add", "."], cwd=source, check=True, capture_output=True
    )
    subprocess.run(
        [
            *git,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "base",
        ],
        cwd=source,
        check=True,
        capture_output=True,
    )
    manager = PatchManager.start(source, state, {"app/source.java"})
    draft = manager.create({"app/source.java": b"class A { }\n"})
    with pytest.raises(PermissionDenied):
        manager.apply(draft.patch_id, approved_digest="unapproved")
    manager.apply(draft.patch_id, approved_digest=draft.patch_id)

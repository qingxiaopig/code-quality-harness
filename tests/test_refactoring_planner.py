from pathlib import Path

import pytest
from pydantic import ValidationError

from code_quality_harness.cli import main
from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.plan import (
    ArtifactEvidence,
    ArtifactIssue,
    ArtifactLocation,
    IssueArtifact,
    Phase,
    RefactoringPlan,
)
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import (
    ModuleEdge,
    ProfileRequest,
    RepositoryProfile,
)
from code_quality_harness.policy.resolver import resolve
from code_quality_harness.skills.refactoring_planner import RefactoringPlanner
from code_quality_harness.skills.repository_profiler import RepositoryProfiler

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def policy() -> PolicyBundle:
    return resolve([ROOT / "policies/common/baseline.yaml"])


@pytest.fixture(scope="module")
def profile() -> RepositoryProfile:
    path = ROOT / "tests/fixtures/java_maven_project"
    return RepositoryProfiler().execute(ProfileRequest(repository_path=path))


def issue(
    identifier: str,
    rule: str,
    path: str = "app/source.java",
    *,
    related: str | None = None,
) -> ArtifactIssue:
    return ArtifactIssue(
        issue_id=identifier,
        rule_id=rule,
        status="CONFIRMED",
        path=path,
        line=1,
        evidence=[
            ArtifactEvidence(
                tool="ruff",
                path=path,
                line=1,
                related_location=ArtifactLocation(path=related) if related else None,
            )
        ],
    )


def test_issue_dedup_priority_and_mode(
    profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    auto = issue("auto", "W291").model_copy(update={"auto_fix": "DETERMINISTIC_SAFE"})
    duplicate = auto.model_copy(update={"issue_id": "auto-copy"})
    items = [
        issue("docs", "CONTRIBUTING-MISSING", "."),
        issue("quality", "COMPLEX-FUNCTION"),
        issue("architecture", "ARC-SEM-003"),
        issue("customer", "GEN-SEM-001"),
        issue("configuration", "FIXED-PORT"),
        issue("environment", "PRIVATE-SOURCE"),
        issue("credential", "B105"),
        issue("license", "LICENSE-MISSING", "."),
        auto,
        duplicate,
        auto,
        issue("closed", "OLD").model_copy(update={"status": "CLOSED"}),
    ]
    plan = RefactoringPlanner().execute(profile, policy, IssueArtifact(issues=items))
    assert len(plan.issues) == 9 and len(plan.tasks) == 9
    assert plan.deferred_issue_ids == ("closed",)
    by_id = {task.task_id: task for task in plan.tasks}
    ordered = [by_id[task_id] for task_id in plan.execution_order]
    assert list(dict.fromkeys(task.phase for task in ordered)) == list(Phase)
    assert ordered[0].scope.candidate_files == ("LICENSE",)
    assert ordered[-1].scope.candidate_files == ("CONTRIBUTING.md",)
    modes = {identifier: task.mode for task in ordered for identifier in task.issue_ids}
    assert modes["auto"] == modes["auto-copy"] == "AUTO"
    assert modes["quality"] == "AI_ASSISTED"
    assert modes["license"] == modes["customer"] == "HUMAN_REQUIRED"
    assert all(task.approval_conditions for task in ordered)
    assert all(
        method.status == "NOT_RUN" for task in ordered for method in task.acceptance
    )
    assert RefactoringPlan.model_validate_json(plan.model_dump_json()) == plan


def test_module_and_file_dependencies_are_cycle_safe(
    profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    app = issue("app", "QUA-A", related="common/source.java")
    common = issue("common", "QUA-B", "common/source.java", related="app/source.java")
    issues = IssueArtifact(issues=[app, common])
    planner = RefactoringPlanner()
    plan = planner.execute(profile, policy, issues)
    tasks = {task.issue_ids[0]: task for task in plan.tasks}
    assert tasks["common"].task_id in tasks["app"].depends_on
    assert plan.execution_order == (tasks["common"].task_id, tasks["app"].task_id)
    assert tasks["app"].scope.inspect_only_files == ("common/source.java",)
    assert {item.kind for item in plan.relations} >= {
        "file_reference",
        "module_dependency",
    }
    assert any("文件引用" in note for note in plan.notes)
    cyclic = profile.model_copy(
        update={
            "module_dependencies": [
                *profile.module_dependencies,
                ModuleEdge(
                    source="common",
                    target="app",
                    ecosystem="Maven",
                    relation="dependency",
                ),
            ],
        }
    )
    assert any(
        "模块依赖存在循环" in note
        for note in planner.execute(cyclic, policy, issues).notes
    )
    broken = plan.model_dump(mode="json")
    broken["execution_order"].reverse()
    with pytest.raises(ValidationError):
        RefactoringPlan.model_validate(broken)


def test_invalid_artifacts_and_empty_plan(
    profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    planner = RefactoringPlanner()
    assert not planner.execute(profile, policy, IssueArtifact(issues=[])).tasks
    with pytest.raises(ConfigurationError, match="do not match"):
        planner.execute(
            profile, policy, IssueArtifact(policy_bundle_id="0" * 64, issues=[])
        )
    with pytest.raises(ConfigurationError, match="conflicting"):
        planner.execute(
            profile,
            policy,
            IssueArtifact(issues=[issue("same", "X"), issue("same", "Y")]),
        )
    with pytest.raises(ConfigurationError, match="repository-relative"):
        planner.execute(
            profile, policy, IssueArtifact(issues=[issue("bad", "X", "../outside")])
        )
    with pytest.raises(ValidationError):
        ArtifactIssue(issue_id="unsupported", rule_id="X", evidence=[])
    with pytest.raises(ValidationError):
        ArtifactEvidence()


def test_cli_plans_from_artifacts(
    tmp_path: Path, profile: RepositoryProfile, policy: PolicyBundle
) -> None:
    inputs = {
        "--profile": profile,
        "--policy": policy,
        "--issues": IssueArtifact(
            policy_bundle_id=policy.bundle_id, issues=[issue("original", "X")]
        ),
    }
    args = ["plan"]
    for flag, value in inputs.items():
        path = tmp_path / f"{flag[2:]}.json"
        path.write_text(value.model_dump_json(), encoding="utf-8")
        args.extend([flag, str(path)])
    output = tmp_path / "refactoring_plan.json"
    assert main([*args, "--output", str(output)]) == 0
    plan = RefactoringPlan.model_validate_json(output.read_bytes())
    assert plan.tasks[0].issue_ids == ("original",)
    assert set(plan.input_sha256) == {"repository_profile", "policy_bundle", "issues"}

"""End-to-end tests for the open-source AutoPilot workflow.

These tests drive the real AutoPilotWorkflow over a synthetic repository so the
CLI commands, batches, approvals, verification and the thirteen release gates
are exercised against the actual Harness engine (not mocks of the workflow).
"""

import json
import os
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_verification_runner import FixtureBackend

from code_quality_harness.bootstrap import build_autopilot
from code_quality_harness.cli import main
from code_quality_harness.config import Settings
from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.domain.control import AuditAgentRequest
from code_quality_harness.domain.errors import StateConflict
from code_quality_harness.domain.models import TaskMode
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.workflow import TERMINAL, WorkflowRequest
from code_quality_harness.gateway.verification_executor import CheckOutput
from code_quality_harness.skills.release_readiness import required_tools
from code_quality_harness.workflow import autopilot as autopilot_engine

TERMINAL_STATES = frozenset(TERMINAL)

# --------------------------------------------------------------------------
# Fixtures and helpers
# --------------------------------------------------------------------------


def _write(repo: Path, relative: str, content: str) -> None:
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_repo(root: Path) -> Path:
    repo = root / "source"
    _write(
        repo,
        "app.py",
        "\n".join(
            [
                "from models import APP_NAME",
                "",
                'ENDPOINT = "https://api.acme-prod.example/v1"',
                "DEBUG = True",
                "MAX_RETRIES = 3",
                "",
                "",
                "def client():",
                "    return ENDPOINT",
                "",
                "",
                "def app_name():",
                "    return APP_NAME",
                "",
                "",
                "def debug_mode():",
                "    return DEBUG",
                "",
            ]
        ),
    )
    _write(
        repo,
        "models.py",
        "\n".join(
            [
                'APP_NAME = "acme-app"',
                "",
                "",
                "def banner():",
                "    from utils import LIMIT",
                "",
                '    return f"{APP_NAME} (limit={LIMIT})"',
                "",
            ]
        ),
    )
    _write(
        repo,
        "utils.py",
        "\n".join(
            [
                "from models import APP_NAME",
                "",
                "LIMIT = 3",
                "",
                "",
                "def tag(value):",
                '    return f"{APP_NAME}:{value}"',
                "",
                "",
                "def read():",
                '    with open("data.txt", encoding="utf-8") as handle:',
                "        return handle.read()   ",
                "",
            ]
        ),
    )
    _write(repo, "data.txt", "data\n")
    _write(repo, "requirements.txt", "-i https://pypi.acme.internal/simple\n")
    _write(
        repo,
        "tests/test_app.py",
        "\n".join(
            [
                "import app",
                "import models",
                "import utils",
                "",
                "",
                "def test_app_name():",
                '    if app.app_name() != "acme-app":',
                '        raise AssertionError("wrong app name")',
                "",
                "",
                "def test_endpoint():",
                '    if not app.client().startswith("https://"):',
                '        raise AssertionError("endpoint not https")',
                "",
                "",
                "def test_banner():",
                '    if "acme-app" not in models.banner():',
                '        raise AssertionError("banner missing name")',
                "",
                "",
                "def test_tag():",
                '    if utils.tag("x") != "acme-app:x":',
                '        raise AssertionError("tag mismatch")',
                "",
                "",
                "def test_read():",
                "    if utils.read().strip() != 'data':",
                '        raise AssertionError("read mismatch")',
                "",
            ]
        ),
    )
    return repo


POLICY_RULES = [
    {
        "rule_id": "LIC-001",
        "name": "License file required",
        "category": "LIC",
        "severity": "LOW",
        "blocking": True,
        "description": "A release requires a license file at the repository root.",
        "check_method": "review",
        "tool": "license_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Add a standard license file.",
        "verification": "License file present and attributed.",
    },
    {
        "rule_id": "DEP-001",
        "name": "Private dependency source",
        "category": "DEP",
        "severity": "MEDIUM",
        "blocking": True,
        "description": "Dependencies must not come from private registries.",
        "check_method": "review",
        "tool": "dependency_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Remove the private package index.",
        "verification": "No private index remains.",
    },
    {
        "rule_id": "CFG-001",
        "name": "Fixed endpoint",
        "category": "CFG",
        "severity": "LOW",
        "blocking": True,
        "description": "Endpoints must be configurable, not hard-coded.",
        "check_method": "review",
        "tool": "configuration_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Read the endpoint from the environment.",
        "verification": "The endpoint is configurable.",
    },
    {
        "rule_id": "CFG-002",
        "name": "Debug flag",
        "category": "CFG",
        "severity": "LOW",
        "blocking": True,
        "description": "Debug mode must be configurable, not always on.",
        "check_method": "review",
        "tool": "configuration_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Read the debug flag from the environment.",
        "verification": "The debug flag is configurable.",
    },
    {
        "rule_id": "ARC-001",
        "name": "Import cycle",
        "category": "ARC",
        "severity": "LOW",
        "blocking": True,
        "description": "Modules must not import each other in a cycle.",
        "check_method": "review",
        "tool": "architecture_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Inline the imported constant to break the cycle.",
        "verification": "The modules no longer import cyclically.",
    },
    {
        "rule_id": "QUA-001",
        "name": "Trailing whitespace",
        "category": "QUA",
        "severity": "LOW",
        "blocking": True,
        "description": "Lines must not end with trailing whitespace.",
        "check_method": "lint",
        "tool": "ruff",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Run ruff --fix for W291.",
        "verification": "Ruff reports no W291 findings.",
    },
    {
        "rule_id": "DOC-001",
        "name": "README required",
        "category": "DOC",
        "severity": "LOW",
        "blocking": True,
        "description": "A release requires a README at the repository root.",
        "check_method": "review",
        "tool": "documentation_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Generate a README file.",
        "verification": "README file is present.",
    },
    {
        "rule_id": "DOC-002",
        "name": "CONTRIBUTING required",
        "category": "DOC",
        "severity": "LOW",
        "blocking": True,
        "description": "A release requires a CONTRIBUTING file at the repository root.",
        "check_method": "review",
        "tool": "documentation_review",
        "auto_fix": "DETERMINISTIC_SAFE",
        "remediation": "Generate a CONTRIBUTING file.",
        "verification": "CONTRIBUTING file is present.",
    },
]

# The strict Rule model requires scope and references on every rule.
for _rule in POLICY_RULES:
    _rule.setdefault("scope", [])
    _rule.setdefault("references", [])


def _make_policy(root: Path) -> Path:
    policy = root / "policy.yaml"
    policy.write_text(
        json.dumps(
            {
                "schema_version": "1",
                "policy_id": "e2e-policy",
                "version": "1.0.0",
                "layer": "repository",
                "rules": POLICY_RULES,
            }
        ),
        encoding="utf-8",
    )
    return policy


def _settings(root: Path) -> Settings:
    return Settings(database_path=root / "tasks.sqlite3")


def _request(repo: Path, policy: Path, artifacts_root: Path) -> WorkflowRequest:
    artifacts_root.mkdir(parents=True, exist_ok=True)
    return WorkflowRequest(
        audit=AuditAgentRequest(
            repository_id="e2e-repo",
            audit=AuditRequest(repository_path=repo.resolve()),
            policy_sources=(policy.resolve(),),
            target_id=repo.name,
        ),
        mode=TaskMode.FULL_REFACTOR,
        artifacts_root=artifacts_root,
        deadline=datetime.now(UTC) + timedelta(hours=1),
    )


def _drive(workflow, run_id: str, *, approve: bool = True, limit: int = 60):
    """Advance the run, approving every gate, until a terminal state."""
    for _ in range(limit):
        run = workflow.advance(run_id)
        if run.state in TERMINAL_STATES:
            return run
        if run.state == "WAITING_APPROVAL":
            if not approve:
                return run
            assert run.gate is not None
            workflow.approve_from_request(run_id, run.gate.request_id, "reviewer")
            continue
    raise AssertionError(f"run did not reach a terminal state ({run.state})")


def _worktree(run) -> Path:
    return Path(run.workspace) / "worktree"


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    return _make_repo(tmp_path)


@pytest.fixture()
def policy(tmp_path: Path) -> Path:
    return _make_policy(tmp_path)


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return _settings(tmp_path)


def _enable_real_tools(monkeypatch) -> None:
    monkeypatch.setenv(
        "PATH",
        f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
    )


class RecordingBackend:
    """Wrap FixtureBackend and record which catalog checks were requested."""

    def __init__(self) -> None:
        self.inner = FixtureBackend()
        self.requested: list[str] = []

    def run(self, root, tool, timeout):
        self.requested.append(tool.check_id)
        return self.inner.run(root, tool, timeout)


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------


def test_full_autopilot_flow_rewrites_worktree_and_releases(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id)

    assert run.state in {"COMPLETED", "BLOCKED"}
    plan = run.plan
    assert plan is not None
    assert len(run.finished) + len(run.skipped) == len(plan.execution_order)
    assert len(run.finished) == len(set(step.draft.task.task_id for step in run.finished))
    assert run.skipped == ()

    # The W291 rule is a registered deterministic fix -> AUTO approval.
    auto = set(run.auto_approved)
    plan_issues = {
        issue_id: issue
        for issue in plan.issues
        for issue_id in issue.issue_ids
    }
    assert any(
        any(plan_issues[issue_id].rule_id == "W291" for issue_id in task.issue_ids)
        for task in plan.tasks
        if task.task_id in auto
    )

    tree = _worktree(run)
    assert (tree / "LICENSE").is_file()
    assert (tree / "README.md").is_file()
    assert (tree / "CONTRIBUTING.md").is_file()
    requirements = (tree / "requirements.txt").read_text(encoding="utf-8")
    assert "removed for open-source release" in requirements
    app_source = (tree / "app.py").read_text(encoding="utf-8")
    assert "os.getenv" in app_source
    sources = (
        (tree / "models.py").read_text(encoding="utf-8")
        + (tree / "utils.py").read_text(encoding="utf-8")
    )
    assert "inlined to break import cycle" in sources
    utils = (tree / "utils.py").read_text(encoding="utf-8")
    assert "handle.read()" in utils and not any(
        line.endswith("   ") for line in utils.splitlines()
    )

    assert run.release is not None
    assert len(run.release.gates) == 13
    assert run.release.result in {"PASS", "BLOCKED", "FAIL"}


def test_final_verification_covers_profile_required_tools(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    """The candidate verification must run every tool the release gates need.

    Per-task verification only requests pytest (plus the affected ruff rules),
    so gitleaks/semgrep/bandit/mypy/... evidence can only appear if the final
    candidate verification covers the profile-required tool set.
    """
    _enable_real_tools(monkeypatch)
    backend = RecordingBackend()
    workflow = build_autopilot(settings, backend=backend)
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id)

    assert run.state in {"COMPLETED", "BLOCKED"}
    assert run.release is not None
    required = set().union(
        *required_tools(
            RepositoryProfile.model_validate_json(
                (run.directory / "repository_profile.json").read_bytes()
            )
        ).values()
    )
    assert required.issubset(backend.requested)
    assert "semgrep" in required  # guard: the profile really expects scanners


def test_style_only_tasks_verify_with_ruff_only(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    """Style-only patches (I001/W291/W292/W293) must not require pytest.

    On repositories without executable tests, forcing pytest blocks the patch
    (no_executed_test_cases), so style tasks verify with a real ruff run only;
    everything else keeps pytest in its verification set.
    """
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id)
    assert run.state in {"COMPLETED", "BLOCKED"}

    style_rules = {"I001", "W291", "W292", "W293"}
    seen_style = False
    for step in run.finished:
        rules = {
            workflow.registry.get(identifier).issue.rule_id
            for identifier in step.draft.task.issue_ids
        }
        ids = set(
            workflow.registry.approval(step.approval_id).verification_ids
        )
        if rules <= style_rules:
            seen_style = True
            assert ids == {"ruff"}, (step.draft.task.task_id, rules, ids)
        else:
            assert "pytest" in ids, (step.draft.task.task_id, rules, ids)
    assert seen_style, "expected at least one style-only task to land"



def test_rejected_approval_skips_task_and_keeps_issue_planned(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id, approve=False)
    assert run.state == "WAITING_APPROVAL"
    assert run.gate is not None
    gate = run.gate

    # Reject the first pending approval (LICENSE, phase 1).
    workflow.reject(run.run_id, gate.request_id)
    run = _drive(workflow, run.run_id, approve=True)

    reasons = {record.task_id: record.reason for record in run.skipped}
    assert gate.task_id in reasons
    assert reasons[gate.task_id] == "approval_rejected"
    # Later phases depend on the rejected task and must be skipped.
    assert any(
        reason.startswith("dependency_skipped") for reason in reasons.values()
    )
    # The rejected task's issue stays PLANNED (open for manual follow-up).
    for issue_id in gate.issue_ids:
        issue = workflow.registry.get(issue_id)
        assert issue is not None and issue.state == "PLANNED"


def test_no_recipe_skip_does_not_block_dependents(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))

    # The plan is only built during the first advance(), so identify the root
    # task by spying: the first build_replacements call is execution_order[0].
    original = autopilot_engine.build_replacements
    root_task_id: str | None = None

    def selective(registry, task, workspace):
        nonlocal root_task_id
        if root_task_id is None:
            root_task_id = task.task_id
            return None
        return original(registry, task, workspace)

    monkeypatch.setattr(autopilot_engine, "build_replacements", selective)
    run = _drive(workflow, run.run_id)

    assert root_task_id is not None
    reasons = {record.task_id: record.reason for record in run.skipped}
    assert reasons[root_task_id] == "no_deterministic_recipe"
    # A no-recipe skip applied no change, so dependents with recipes must not
    # be cascade-skipped; actionable tasks still land.
    assert not any(
        reason.startswith("dependency_skipped") for reason in reasons.values()
    )
    assert len(run.finished) > 0
    # The run reaches a terminal state; the unresolved review-only issue still
    # fails the release gates honestly (that is not a cascade block).
    assert run.state in TERMINAL_STATES


def test_repeated_approval_after_apply_is_rejected(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id, approve=False)
    assert run.gate is not None
    request_id = run.gate.request_id
    workflow.approve_from_request(run.run_id, request_id, "reviewer")
    # Applying the same approval again must fail: the run is no longer paused.
    with pytest.raises(StateConflict):
        workflow.approve_from_request(run.run_id, request_id, "reviewer")


def test_target_file_change_invalidates_approval(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))

    # Advance until a gate whose patch touches utils.py, then mutate that file
    # inside the candidate workspace so the recorded patch digest no longer
    # matches the current worktree.
    for _ in range(40):
        run = workflow.advance(run.run_id)
        if run.state == "WAITING_APPROVAL" and run.gate is not None:
            if "utils.py" in run.gate.files:
                break
            # Approve every non-utils.py gate so the run keeps advancing.
            workflow.approve_from_request(run.run_id, run.gate.request_id, "reviewer")
            continue
        if run.state in TERMINAL_STATES:
            pytest.fail("run finished before a utils.py gate appeared")
    assert run.gate is not None
    target = _worktree(run) / "utils.py"
    target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    with pytest.raises(StateConflict):
        workflow.approve_from_request(run.run_id, run.gate.request_id, "reviewer")


def test_run_resumes_after_process_restart(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FixtureBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id, approve=False)
    assert run.state == "WAITING_APPROVAL"
    assert run.gate is not None

    # Simulate a restart: a brand-new engine instance on the same store resumes
    # the run from the persisted state and the same paused gate.
    restarted = build_autopilot(settings, backend=FixtureBackend())
    resumed = restarted.advance(run.run_id)
    assert resumed.state == "WAITING_APPROVAL"
    assert resumed.gate is not None
    restarted.approve_from_request(run.run_id, resumed.gate.request_id, "reviewer")
    finished = _drive(restarted, run.run_id)
    assert finished.state in {"COMPLETED", "BLOCKED"}
    assert (Path(finished.workspace) / "worktree" / "LICENSE").is_file()


class FlakyBackend(FixtureBackend):
    """Succeeds on the baseline copy, fails on every patched workspace."""

    def run(self, root: Path, tool, timeout: float) -> CheckOutput:
        result = super().run(root, tool, timeout)
        if (Path(root) / "LICENSE").is_file():
            return replace(result, exit_code=1, stdout=result.stdout + b"\n")
        return result


def test_verification_failure_rolls_back_and_skips(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings, backend=FlakyBackend())
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id, approve=True)
    reasons = {record.task_id: record.reason for record in run.skipped}
    assert any(reason == "verification_failed" for reason in reasons.values())
    # The failing task is rolled back: LICENSE was applied then removed again.
    if run.state in {"COMPLETED", "BLOCKED"}:
        assert run.release is not None
    assert not (Path(run.workspace) / "worktree" / "LICENSE").is_file()


def test_no_verification_backend_skips_with_incomplete_evidence(
    monkeypatch, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    workflow = build_autopilot(settings)  # backend=None -> evidence BLOCKED
    run = workflow.start(_request(repo, policy, repo.parent / "runs"))
    run = _drive(workflow, run.run_id, approve=True)
    reasons = {record.task_id: record.reason for record in run.skipped}
    assert any(
        reason in {"verification_incomplete", "verification_failed"}
        for reason in reasons.values()
    )


def test_cli_drives_a_real_run(
    monkeypatch, capsys, repo: Path, policy: Path, settings: Settings
) -> None:
    _enable_real_tools(monkeypatch)
    monkeypatch.setenv("CQH_DATABASE_PATH", str(settings.database_path))
    artifacts = repo.parent / "runs"

    def invoke(argv: list[str]) -> int:
        return main(argv)

    code = invoke(
        [
            "start",
            "--source",
            str(repo),
            "--policy",
            str(policy),
            "--artifacts-root",
            str(artifacts),
            "--repository-id",
            "e2e-repo",
            "--semantic",
            "--local",
        ]
    )
    out = capsys.readouterr().out
    assert "run_id=" in out
    run_id = next(line[7:] for line in out.splitlines() if line.startswith("run_id="))

    seen_gates = 0
    while True:
        code = invoke(["status", run_id])
        summary = json.loads(capsys.readouterr().out)
        if summary["state"] in {"COMPLETED", "BLOCKED", "FAILED"}:
            break
        code = invoke(["approvals", run_id])
        approval_out = capsys.readouterr().out
        if not approval_out.strip():
            break
        gate = json.loads(approval_out)
        assert gate["request_id"]
        seen_gates += 1
        code = invoke(
            [
                "approve",
                run_id,
                "--approval-id",
                gate["request_id"],
                "--actor",
                "reviewer",
                "--local",
            ]
        )
        capsys.readouterr()
        assert code in (0, 3)

    assert seen_gates >= 1
    code = invoke(["report", run_id])
    report_out = capsys.readouterr().out.strip()
    assert report_out.endswith("report.md")
    assert Path(report_out).is_file()

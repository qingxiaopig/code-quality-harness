import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_patch_manager import git
from test_verification_runner import FixtureBackend

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.agents.verification import VerificationAgent
from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.domain.control import AuditAgentRequest, RegistryApproval
from code_quality_harness.domain.models import TaskMode
from code_quality_harness.domain.release import ReleaseReadiness
from code_quality_harness.domain.semantic_refactor import Strategy
from code_quality_harness.domain.verification import VerificationReport
from code_quality_harness.domain.workflow import WorkflowRequest
from code_quality_harness.gateway.verification_executor import CheckOutput
from code_quality_harness.gateway.verification_tools import VerificationTool
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.persistence.sqlite import SQLiteTaskStore
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.test_security_runner import TestSecurityRunner
from code_quality_harness.workflow.control import CodeQualityOrchestrator
from code_quality_harness.workflow.durable import DurableWorkflow

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPLACEMENT = (
    b'import os\n\nendpoint = os.getenv("APP_ENDPOINT", "https://example.invalid/")\n'
)


class InterruptedBackend:
    def run(self, root: Path, tool: VerificationTool, timeout: float) -> CheckOutput:
        raise KeyboardInterrupt


class MissingScannerBackend(FixtureBackend):
    def run(self, root: Path, tool: VerificationTool, timeout: float) -> CheckOutput:
        if tool.check_id == "bandit":
            return CheckOutput(blocked="tool_unavailable")
        return super().run(root, tool, timeout)


@pytest.fixture
def project(tmp_path: Path) -> tuple[Path, Path, SQLiteTaskStore]:
    if not shutil.which("git"):
        pytest.skip("Git CLI unavailable")
    source = tmp_path / "source"
    shutil.copytree(FIXTURES / "orchestrator_project", source)
    root = tmp_path / "workflow"
    root.mkdir()
    git(source, "init")
    git(source, "add", ".")
    git(
        source,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "base",
    )
    return source, root, SQLiteTaskStore(root / "state.sqlite", 3)


def make_workflow(store, backend=None):
    return DurableWorkflow(
        CodeQualityOrchestrator(
            SQLiteIssueRegistry(store),
            AuditAgent(),
            VerificationAgent(TestSecurityRunner(backend)),
        )
    )


def request(source, root, mode=TaskMode.FULL_REFACTOR, seconds=300):
    return WorkflowRequest(
        audit=AuditAgentRequest(
            repository_id="fixture",
            audit=AuditRequest(repository_path=source),
            policy_sources=(FIXTURES / "orchestrator_policy.yaml",),
            semantic=False,
        ),
        mode=mode,
        artifacts_root=root,
        deadline=datetime.now(UTC) + timedelta(seconds=seconds),
    )


@pytest.mark.parametrize(
    "scenario", ["success", "failure", "unavailable", "conflict", "interrupted"]
)
def test_durable_workflow(project, scenario):
    source, root, store = project
    backend = (
        MissingScannerBackend()
        if scenario == "unavailable"
        else (InterruptedBackend() if scenario == "interrupted" else FixtureBackend())
    )
    workflow = make_workflow(store, backend)
    run = workflow.advance(workflow.start(request(source, root)).run_id)
    assert run.state == "WAITING_APPROVAL"
    original = (source / "app.py").read_bytes()
    issue = next(
        item for item in run.audit.issues.issues if item.rule_id == "FIXED-ENDPOINT"
    )
    (task,) = run.plan.tasks
    assert issue.issue_id in task.issue_ids
    workspace = PatchManager.start(source, root, {"app.py"})
    replacement = b'endpoint = "wrong"\n' if scenario == "failure" else REPLACEMENT
    draft = workflow.control.refactor.draft(
        workspace,
        task,
        run.plan.baseline_commit,
        {"app.py": replacement},
        strategy=Strategy.ADAPTER,
    )
    assert workflow.advance(run.run_id).state == "WAITING_APPROVAL"
    assert (workspace.root / "app.py").read_bytes() == original
    approval = RegistryApproval(
        approval_id="fixture-approval",
        actor="maintainer",
        task_id=task.task_id,
        patch_id=draft.patch_id,
        workspace_id=draft.workspace_id,
        baseline_commit=draft.baseline_commit,
        paths=frozenset(draft.paths),
        confirmed_impacts=frozenset(draft.impacts),
        verification_ids=frozenset(
            {"pytest", "bandit"} if scenario == "unavailable" else {"pytest"}
        ),
        expires_at=datetime.now(UTC) + timedelta(minutes=3),
    )
    assert workflow.approve(run.run_id, workspace, draft, approval).state == "APPROVED"
    if scenario == "conflict":
        (workspace.root / "app.py").write_bytes(b"# local worktree conflict\n")
    if scenario == "interrupted":
        with pytest.raises(KeyboardInterrupt):
            workflow.advance(run.run_id)
        assert workflow.store.get(run.run_id).state == "VERIFYING"
        workflow = make_workflow(SQLiteTaskStore(store.path, 3), FixtureBackend())
    run = workflow.advance(run.run_id)
    assert (source / "app.py").read_bytes() == original
    assert not git(source, "status", "--porcelain")
    if scenario == "conflict":
        assert run.state == "BLOCKED" and run.release is None
        assert (
            workspace.root / "app.py"
        ).read_bytes() == b"# local worktree conflict\n"
        assert workflow.registry.get(issue.issue_id).state == "APPROVED"
        return
    assert run.release is not None
    assert (
        ReleaseReadiness.model_validate_json(
            (run.release_directory / "release_readiness.json").read_bytes()
        )
        == run.release
    )
    assert len(run.reports) == 1
    report = VerificationReport.model_validate_json(run.reports[0].read_bytes())
    after = next(
        row
        for row in report.evidence
        if row.stage == "AFTER" and row.check_id == "pytest"
    )
    if scenario in {"success", "interrupted"}:
        assert (
            after.result == "PASS"
            and after.exit_code == 0
            and after.observed_tests == 1
        )
        assert workflow.registry.get(issue.issue_id).state == "CLOSED"
        assert workflow.registry.evidence(issue.issue_id) == (after,)
        assert (
            workflow.registry.changes_for_issue(issue.issue_id)[0].status == "APPLIED"
        )
        configuration = next(
            gate for gate in run.release.gates if gate.gate == "configuration"
        )
        assert "blocking_policy_rule_unverified:CFG-001" in configuration.reasons
        assert run.state == "BLOCKED" and run.release.result == "BLOCKED"
    else:
        if scenario == "failure":
            assert after.result == "FAIL"
        else:
            assert after.result == "PASS"
            scanner = next(
                row
                for row in report.evidence
                if row.stage == "AFTER" and row.check_id == "bandit"
            )
            assert scanner.result == "BLOCKED" and scanner.exit_code is None
        assert run.state == ("FAILED" if scenario == "failure" else "BLOCKED")
        assert workflow.registry.get(issue.issue_id).state == "REOPENED"
        assert (workspace.root / "app.py").read_bytes() == original
        assert any(
            item.rule_id == "TST-EXECUTION-FAILED"
            for item in workflow.registry.export("fixture").issues
        )


@pytest.mark.parametrize("mode", [TaskMode.AUDIT_ONLY, TaskMode.AUDIT_AND_PLAN])
def test_read_only_modes(project, mode):
    source, root, store = project
    workflow = make_workflow(store)
    run = workflow.advance(workflow.start(request(source, root, mode)).run_id)
    assert run.state == "COMPLETED" and run.workspace is None
    assert (run.plan is None) == (mode == TaskMode.AUDIT_ONLY)
    assert not git(source, "status", "--porcelain")


def test_cancel_and_timeout_are_durable(project):
    source, root, store = project
    workflow = make_workflow(store)
    expired = workflow.start(request(source, root, seconds=-1))
    assert workflow.advance(expired.run_id).state == "TIMED_OUT"
    waiting = workflow.advance(workflow.start(request(source, root)).run_id)
    workflow.cancel(waiting.run_id)
    assert make_workflow(store).advance(waiting.run_id).state == "CANCELLED"
    assert not git(source, "status", "--porcelain")

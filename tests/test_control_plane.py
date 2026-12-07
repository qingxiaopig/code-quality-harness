import shutil
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_patch_manager import git
from test_patch_manager import repository as repository
from test_verification_runner import FixtureBackend

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.agents.verification import VerificationAgent
from code_quality_harness.domain.audit import AuditRequest
from code_quality_harness.domain.control import (
    AuditAgentRequest,
    RegistryApproval,
    RegistryWaiver,
)
from code_quality_harness.domain.errors import PermissionDenied, StateConflict
from code_quality_harness.domain.plan import (
    ArtifactEvidence,
    ArtifactIssue,
    IssueArtifact,
)
from code_quality_harness.domain.policy import PolicyException
from code_quality_harness.domain.semantic_refactor import Strategy
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.persistence.sqlite import SQLiteTaskStore
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.policy_rule_loader import PolicyRuleLoader
from code_quality_harness.skills.test_security_runner import TestSecurityRunner
from code_quality_harness.workflow.control import CodeQualityOrchestrator

POLICY = Path(__file__).resolve().parents[1] / "policies/common/baseline.yaml"


def sample(identifier: str, *, rule: str = "GEN-001") -> ArtifactIssue:
    return ArtifactIssue(
        issue_id=identifier,
        rule_id=rule,
        status="CONFIRMED",
        path="app.py",
        line=1,
        evidence=[ArtifactEvidence(tool="fixture", path="app.py", line=1)],
    )


def test_registry_migrates_v1_and_preserves_evidence_requirements(
    tmp_path: Path,
) -> None:
    db = tmp_path / "legacy.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE tasks (id TEXT PRIMARY KEY, version INTEGER, payload TEXT)"
        )
        conn.execute(
            "CREATE TABLE task_events (task_id TEXT, version INTEGER, payload TEXT)"
        )
        conn.execute("INSERT INTO tasks VALUES ('prior-task', 0, '{}')")
        conn.execute("PRAGMA user_version = 1")
    registry = SQLiteIssueRegistry(SQLiteTaskStore(db, 3))
    legacy = sample("old").model_copy(update={"status": "CLOSED"})
    registry.import_json("repo", IssueArtifact(issues=[legacy]).model_dump_json())
    registry.import_issues("repo", IssueArtifact(issues=[sample("duplicate")]))
    assert len(registry.export("repo").issues) == 1
    with pytest.raises(StateConflict, match="verified"):
        registry.close("old")
    registry.block("old")
    registry.reopen("old")
    reloaded = SQLiteIssueRegistry(SQLiteTaskStore(db, 3))
    assert reloaded.get("old").state == "REOPENED"
    assert reloaded.events("old") == ("OPEN", "BLOCKED", "REOPENED")
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT id FROM tasks").fetchone() == ("prior-task",)
    other = reloaded.import_issues(
        "another-repo", IssueArtifact(issues=[sample("old")])
    )
    assert other[0].issue.issue_id != "old"


@pytest.mark.parametrize("protected", [False, True])
def test_waiver_requires_scoped_human_policy_approval(
    tmp_path: Path, protected: bool
) -> None:
    registry = SQLiteIssueRegistry(SQLiteTaskStore(tmp_path / "db", 3))
    rule = "SEC-001" if protected else "GEN-001"
    policy = PolicyRuleLoader().execute((POLICY,), target_id="fixture")
    now = datetime.now(UTC)
    exception = PolicyException(
        exception_id="exception",
        rule_id=rule,
        target_id="fixture",
        scope=["app.py"],
        reason="Reviewed",
        approver="maintainer",
        approval_id="waiver-id",
        starts_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=20),
    )
    policy = policy.model_copy(update={"exceptions": [exception]})
    registry.import_issues(
        "repo",
        IssueArtifact(
            policy_bundle_id=policy.bundle_id, issues=[sample("issue", rule=rule)]
        ),
    )
    waiver = RegistryWaiver(
        approval_id="waiver-id",
        approver="maintainer",
        issue_id="issue",
        exception_id="exception",
        rule_id=rule,
        policy_bundle_id=policy.bundle_id,
        reason="Reviewed",
        expires_at=now + timedelta(minutes=5),
    )
    with pytest.raises(StateConflict):
        registry.waive(waiver.model_copy(update={"expires_at": now}), policy)
    if protected:
        with pytest.raises(StateConflict):
            registry.waive(waiver, policy)
        assert registry.get("issue").state == "OPEN"
    else:
        registry.waive(waiver, policy)
        assert registry.waivers("issue") == (waiver,)
        assert registry.export("repo").issues[0].status == "WAIVED"
        registry.reopen("issue")
        assert registry.export("repo").issues[0].observation_status == "CONFIRMED"


@pytest.mark.skipif(shutil.which("git") is None, reason="Git CLI unavailable")
@pytest.mark.parametrize("outcome", ["PASS", "FAIL", "BLOCKED"])
def test_agents_real_end_to_end(
    repository: tuple[Path, Path],
    outcome: str,
) -> None:
    source, state = repository
    initial = b'endpoint = "https://example.invalid/"\n'
    (source / "app.py").write_bytes(initial)
    (source / "test_app.py").write_text(
        "from app import endpoint\n\ndef test_endpoint():\n    assert endpoint == 'configured'\n",
        encoding="utf-8",
    )
    (source / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    (source / "README.md").write_text("# Control fixture\n", encoding="utf-8")
    git(source, "add", "app.py", "test_app.py", "LICENSE", "README.md")
    git(
        source,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "app",
    )
    store = SQLiteTaskStore(state / "db", 3)
    registry = SQLiteIssueRegistry(store)
    audit_agent = AuditAgent()
    backend = None if outcome == "BLOCKED" else FixtureBackend()
    verifier = VerificationAgent(TestSecurityRunner(backend))
    orchestrator = CodeQualityOrchestrator(registry, audit_agent, verifier)
    audit, plan = orchestrator.prepare(
        AuditAgentRequest(
            repository_id="fixture",
            audit=AuditRequest(repository_path=source),
            policy_sources=(POLICY,),
            semantic=False,
        )
    )
    finding = next(
        issue for issue in audit.issues.issues if issue.rule_id == "FIXED-ENDPOINT"
    )
    task = next(task for task in plan.tasks if finding.issue_id in task.issue_ids)
    # Exercise the isolated task on its own. Other audit findings remain unmodified.
    assert plan.baseline_commit is not None
    workspace = PatchManager.start(source, state, {"app.py"})
    with pytest.raises(PermissionDenied):
        orchestrator.refactor.draft(
            workspace,
            task,
            plan.baseline_commit,
            {"second.txt": b"x"},
            strategy=Strategy.ADAPTER,
        )
    draft = orchestrator.refactor.draft(
        workspace,
        task,
        plan.baseline_commit,
        {
            "app.py": b"endpoint = 'configured'\n"
            if outcome == "PASS"
            else b"endpoint = 'wrong'\n"
        },
        strategy=Strategy.ADAPTER,
    )
    with pytest.raises(StateConflict, match="approval"):
        orchestrator.refactor.execute(workspace, draft)
    approval = RegistryApproval(
        approval_id="reviewed-patch",
        actor="maintainer",
        task_id=task.task_id,
        patch_id=draft.patch_id,
        workspace_id=draft.workspace_id,
        baseline_commit=draft.baseline_commit,
        paths=frozenset(draft.paths),
        verification_ids=frozenset({"pytest"}),
        confirmed_impacts=frozenset(draft.impacts),
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    with pytest.raises(StateConflict):
        registry.approve(
            draft, approval.model_copy(update={"paths": frozenset({"second.txt"})})
        )
    with pytest.raises(StateConflict):
        registry.approve(
            draft, approval.model_copy(update={"expires_at": datetime.now(UTC)})
        )
    registry.approve(draft, approval)
    result = orchestrator.execute_approved(
        plan, workspace, draft, source, state / "verify.json"
    )
    assert [item.result for item in result.report.evidence] == [
        "BLOCKED" if outcome == "BLOCKED" else "FAIL",
        outcome,
    ]
    assert (source / "app.py").read_bytes() == initial and not git(
        source, "status", "--porcelain"
    )
    restarted = SQLiteIssueRegistry(store)
    change = restarted.change(draft)
    assert change is not None and change.files[0].path == "app.py"
    assert restarted.changes_for_issue(finding.issue_id) == (change,)
    if outcome == "PASS":
        assert change.status == "APPLIED"
        assert restarted.get(finding.issue_id).state == "VERIFIED"
        assert restarted.evidence(finding.issue_id) == (result.report.evidence[1],)
        (receipt,) = restarted.verifications(finding.issue_id)
        assert receipt.report_path == result.output
        assert receipt.candidate_patches == (draft.patch_id,)
        artifact = receipt.report_path.parent / receipt.evidence.artifact_path
        original = artifact.read_bytes()
        artifact.unlink()
        with pytest.raises(StateConflict, match="evidence"):
            restarted.close(finding.issue_id)
        artifact.write_text("{}", encoding="utf-8")
        with pytest.raises(StateConflict, match="evidence"):
            restarted.close(finding.issue_id)
        assert restarted.get(finding.issue_id).state == "VERIFIED"
        artifact.write_bytes(original)
        restarted.close(finding.issue_id)
        assert restarted.get(finding.issue_id).state == "CLOSED"
        orchestrator.refactor.rollback(workspace, draft)
    else:
        assert change.status == "ROLLED_BACK"
        assert not restarted.evidence(finding.issue_id)
        with pytest.raises(StateConflict):
            restarted.close(finding.issue_id)
    assert restarted.get(finding.issue_id).state == "REOPENED"
    assert (workspace.root / "app.py").read_bytes() == initial

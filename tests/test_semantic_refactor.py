import hashlib
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

import pytest
from test_patch_manager import git
from test_patch_manager import repository as repository

from code_quality_harness.domain.errors import PermissionDenied
from code_quality_harness.domain.patch import FileChange, FileImage
from code_quality_harness.domain.plan import (
    AcceptanceMethod,
    Phase,
    PlanTask,
    TaskScope,
)
from code_quality_harness.domain.semantic_refactor import (
    LocalCheckEvidence,
    SemanticApproval,
    SemanticDraft,
    Strategy,
)
from code_quality_harness.skills.code_refactor import PatchManager, SemanticRefactor
from code_quality_harness.skills.semantic_refactor import impacts_for

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="Git CLI unavailable"
)
ORIGINAL = "def _increment(n):\n    return n + 1\n\ndef evaluate(n):\n    return _increment(n) * 2\n"
REFACTORED = "def _increment(n):\n    return n + 1\n\ndef _double(n):\n    return n * 2\n\ndef evaluate(n):\n    return _double(_increment(n))\n"


class FixtureVerifier:
    def __init__(self, scratch: Path, *, fail: bool = False) -> None:
        self.scratch = scratch
        self.fail = fail
        self.runs = 0

    def run(self, worktree: Path, check_id: str) -> LocalCheckEvidence:
        self.runs += 1
        with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
            staged = Path(directory)
            shutil.copyfile(worktree / "algorithm.py", staged / "algorithm.py")
            script = (
                "import runpy; m=runpy.run_path('algorithm.py');"
                "print([m['evaluate'](x) for x in (-2,0,3)])"
            )
            if self.fail:
                script = "raise SystemExit(1)"
            command = (sys.executable, "-I", "-B", "-c", script)
            start, time = monotonic(), datetime.now(UTC)
            result = subprocess.run(
                command,
                cwd=staged,
                capture_output=True,
                timeout=10,
                check=False,
            )
            return LocalCheckEvidence(
                check_id=check_id,
                command_sha256=hashlib.sha256(repr(command).encode()).hexdigest(),
                exit_code=result.returncode,
                started_at=time,
                duration_ms=int((monotonic() - start) * 1000),
                observed_cases=3 if result.returncode == 0 else 0,
                behavior_sha256=hashlib.sha256(result.stdout).hexdigest()
                if result.returncode == 0
                else None,
            )


def setup(repository: tuple[Path, Path]) -> tuple[PatchManager, PlanTask]:
    source, state = repository
    (source / "algorithm.py").write_text(ORIGINAL, encoding="utf-8")
    git(source, "add", "algorithm.py")
    git(
        source,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "algorithm",
    )
    workspace = PatchManager.start(source, state, {"algorithm.py", "first.txt"})
    task = PlanTask(
        task_id="one-task",
        phase=Phase.NAMING_AND_QUALITY,
        title="Split",
        mode="AI_ASSISTED",
        priority="P2",
        issue_ids=("issue-1",),
        depends_on=(),
        scope=TaskScope(
            module=".",
            candidate_files=("algorithm.py",),
            inspect_only_files=("first.txt",),
            requires_scope_confirmation=True,
        ),
        feasibility_reason="fixture",
        approval_conditions=("review",),
        acceptance=(
            AcceptanceMethod(method="local", required_evidence="behavior comparison"),
        ),
    )
    return workspace, task


def test_semantic_equivalence_and_required_confirmation(
    repository: tuple[Path, Path],
) -> None:
    workspace, task = setup(repository)
    refactor = SemanticRefactor(workspace)
    for strategy in Strategy:
        assert refactor.analyze(task, strategy, ("fixture",)).steps
    plan = refactor.analyze(task, Strategy.SPLIT_FUNCTION, ("fixture",))
    assert any(
        edge.caller == "evaluate" and edge.target_path == "algorithm.py"
        for edge in plan.call_chain
    )
    with pytest.raises(PermissionDenied):
        refactor.propose(
            plan,
            SemanticDraft(rationale="outside scope", replacements={"first.txt": "x"}),
        )
    proposal = refactor.propose(
        plan,
        SemanticDraft(
            rationale="Extract helper",
            replacements={"algorithm.py": REFACTORED},
        ),
    )
    approval = SemanticApproval(
        proposal_id=proposal.proposal_id,
        patch_id=proposal.patch_id,
        baseline_commit=plan.baseline_commit,
        actor="reviewer",
        workspace_id=workspace.session.name,
        allowed_paths=frozenset({"algorithm.py"}),
        verification_ids=("fixture",),
    )
    runner = FixtureVerifier(workspace.session)
    assert "CORE_ALGORITHM" in proposal.impacts
    assert "PUBLIC_API" in proposal.impacts
    with pytest.raises(PermissionDenied):
        refactor.execute(proposal, approval, runner)
    approved = approval.model_copy(
        update={"confirmed_impacts": frozenset(proposal.impacts)}
    )
    with pytest.raises(PermissionDenied, match="verification backend"):
        refactor.execute(proposal, approved, None)
    result = refactor.execute(proposal, approved, runner)
    assert result.status == "APPLIED" and runner.runs == 2
    assert result.before[0].behavior_sha256 == result.after[0].behavior_sha256
    assert (workspace.root / "algorithm.py").read_text(encoding="utf-8") == REFACTORED
    assert (repository[0] / "algorithm.py").read_text(encoding="utf-8") == ORIGINAL


def test_behavior_change_rolls_back_current_patch(
    repository: tuple[Path, Path],
) -> None:
    workspace, task = setup(repository)
    refactor = SemanticRefactor(workspace)
    plan = refactor.analyze(task, Strategy.SPLIT_FUNCTION, ("fixture",))
    proposal = refactor.propose(
        plan,
        SemanticDraft(
            rationale="Intentional test mismatch",
            replacements={"algorithm.py": REFACTORED.replace("n * 2", "n * 3")},
        ),
    )
    approval = SemanticApproval(
        proposal_id=proposal.proposal_id,
        patch_id=proposal.patch_id,
        baseline_commit=plan.baseline_commit,
        actor="reviewer",
        workspace_id=workspace.session.name,
        allowed_paths=frozenset({"algorithm.py"}),
        confirmed_impacts=frozenset(proposal.impacts),
        verification_ids=("fixture",),
    )
    failed = refactor.execute(
        proposal, approval, FixtureVerifier(workspace.session, fail=True)
    )
    assert failed.status == "BASELINE_FAILED" and not failed.after
    result = refactor.execute(proposal, approval, FixtureVerifier(workspace.session))
    assert result.status == "ROLLED_BACK"
    assert result.before[0].behavior_sha256 != result.after[0].behavior_sha256
    assert (workspace.root / "algorithm.py").read_text(encoding="utf-8") == ORIGINAL


def test_multiline_schema_changes_are_protected() -> None:
    change = FileChange(
        path="storage.py",
        before=FileImage.capture(b"statement = None\n"),
        after=FileImage.capture(
            b'statement = """ALTER\nTABLE sample ADD COLUMN value INT"""\n'
        ),
    )
    assert "DATABASE_SCHEMA" in impacts_for((change,), Strategy.ADAPTER)

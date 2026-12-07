from collections.abc import Callable
from pathlib import Path

from code_quality_harness.agents.audit import AuditAgent
from code_quality_harness.agents.refactor import RefactorAgent
from code_quality_harness.agents.verification import VerificationAgent
from code_quality_harness.domain.control import (
    AuditAgentRequest,
    AuditAgentResult,
    RefactorDraft,
    VerificationAgentRequest,
    VerificationAgentResult,
)
from code_quality_harness.domain.errors import StateConflict
from code_quality_harness.domain.plan import RefactoringPlan
from code_quality_harness.gateway.patch_git import PatchGit
from code_quality_harness.gateway.patch_workspace import NON_GIT_PREFIX, tree_token
from code_quality_harness.gateway.verification_tools import RUFF_RULES
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.skills.code_refactor import PatchManager


class CodeQualityOrchestrator:
    """Run audit and planning, then resume each explicitly approved change."""

    def __init__(
        self,
        registry: SQLiteIssueRegistry,
        audit: AuditAgent,
        verification: VerificationAgent,
    ) -> None:
        self.registry = registry
        self.audit = audit
        self.refactor = RefactorAgent(registry)
        self.verification = verification

    def prepare(
        self, request: AuditAgentRequest
    ) -> tuple[AuditAgentResult, RefactoringPlan]:
        if self.registry.store.path.resolve().is_relative_to(
            request.audit.repository_path.resolve()
        ):
            raise StateConflict("Issue database must be outside the audited repository")
        audit = self.audit.execute(request)
        self.registry.import_issues(request.repository_id, audit.issues)
        issues = self.registry.export(request.repository_id, plannable=True)
        plan = self.refactor.plan(audit.profile, audit.policy, issues)
        self.registry.plan(request.repository_id, plan)
        return audit, plan

    def execute_approved(
        self,
        plan: RefactoringPlan,
        workspace: PatchManager,
        draft: RefactorDraft,
        baseline: Path,
        output: Path,
        *,
        timeout_seconds: float = 120,
        checkpoint: Callable[[], None] | None = None,
        on_applied: Callable[[], None] | None = None,
        noop_task_ids: frozenset[str] = frozenset(),
    ) -> VerificationAgentResult:
        git_baseline = (
            plan.baseline_commit is not None
            and not plan.baseline_commit.startswith(NON_GIT_PREFIX)
        )
        if draft.task not in plan.tasks or (
            plan.baseline_commit is not None
            and draft.baseline_commit != plan.baseline_commit
        ):
            raise StateConflict("Approved task does not belong to the supplied plan")
        baseline = baseline.resolve(strict=True)
        if baseline == workspace.root:
            raise StateConflict(
                "Verification requires a clean checkout of the approved baseline"
            )
        if git_baseline:
            if PatchGit().inspect(baseline) != (draft.baseline_commit, {}):
                raise StateConflict(
                    "Verification requires a clean checkout of the approved baseline"
                )
            if PatchGit().status_entries(baseline, include_ignored=True):
                raise StateConflict("Verification baseline contains extra files")
        elif tree_token(baseline) != draft.baseline_commit:
            raise StateConflict(
                "Verification baseline no longer matches the approved tree"
            )
        output = output.resolve()
        source = Path(workspace.metadata().source)
        if (
            output.exists()
            or output.is_relative_to(workspace.session)
            or output.is_relative_to(baseline)
            or output.is_relative_to(source)
        ):
            raise StateConflict(
                "Verification output must be new and outside all source trees"
            )
        if any(
            self.registry.get(identifier).state in {"VERIFIED", "CLOSED"}
            for identifier in draft.task.issue_ids
        ):
            raise StateConflict("This change already has successful verification")
        if checkpoint is not None:
            checkpoint()
        change = self.refactor.execute(
            workspace, draft, noop_task_ids=noop_task_ids
        )
        approval = self.registry.approval(change.approval_id)
        try:
            if on_applied is not None:
                on_applied()
            candidate = workspace.validate_candidate()
            rules = {
                self.registry.get(identifier).issue.rule_id
                for identifier in draft.task.issue_ids
            }
            result = self.verification.execute(
                VerificationAgentRequest(
                    baseline=baseline,
                    after=workspace.root,
                    output=output,
                    check_ids=tuple(sorted(approval.verification_ids)),
                    timeout_seconds=timeout_seconds,
                    select_rules=frozenset(rules & RUFF_RULES),
                    scope_paths=tuple(
                        path for path in draft.paths if path.endswith(".py")
                    ),
                ),
                checkpoint=checkpoint,
            )
            if checkpoint is not None:
                checkpoint()
            if (
                git_baseline
                and (
                    PatchGit().inspect(baseline) != (draft.baseline_commit, {})
                    or PatchGit().status_entries(baseline, include_ignored=True)
                )
            ) or (
                not git_baseline and tree_token(baseline) != draft.baseline_commit
            ):
                raise StateConflict("Verification baseline changed during execution")
            if workspace.validate_candidate() != candidate:
                raise StateConflict("Verification candidate changed during execution")
            if {
                item.check_id for item in result.report.comparisons
            } != approval.verification_ids or any(
                not item.comparable or item.introduced or item.after_result != "PASS"
                for item in result.report.comparisons
            ):
                failed = True
            else:
                failed = False
                self.registry.record_verification(
                    draft,
                    tuple(
                        item for item in result.report.evidence if item.stage == "AFTER"
                    ),
                    report_path=result.output,
                    candidate_patches=candidate,
                )
        except Exception:
            self.refactor.rollback(workspace, draft)
            raise
        if failed:
            self.refactor.rollback(workspace, draft)
        return result

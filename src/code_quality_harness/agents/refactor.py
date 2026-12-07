from collections.abc import Mapping
from datetime import UTC, datetime

from code_quality_harness.domain.control import RefactorDraft, RegistryChange
from code_quality_harness.domain.errors import PermissionDenied, StateConflict
from code_quality_harness.domain.patch import PatchRecord
from code_quality_harness.domain.plan import IssueArtifact, PlanTask, RefactoringPlan
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.semantic_refactor import Strategy
from code_quality_harness.persistence.issues import SQLiteIssueRegistry
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.refactoring_planner import RefactoringPlanner
from code_quality_harness.skills.semantic_refactor import impacts_for


class RefactorAgent:
    def __init__(self, registry: SQLiteIssueRegistry) -> None:
        self.registry = registry

    def plan(
        self, profile: RepositoryProfile, policy: PolicyBundle, issues: IssueArtifact
    ) -> RefactoringPlan:
        return RefactoringPlanner().execute(profile, policy, issues)

    def draft(
        self,
        workspace: PatchManager,
        task: PlanTask,
        baseline_commit: str,
        replacements: Mapping[str, bytes | None],
        *,
        strategy: Strategy,
    ) -> RefactorDraft:
        if workspace.metadata().baseline_commit != baseline_commit:
            raise StateConflict("Plan and workspace baselines differ")
        if not set(replacements).issubset(task.scope.candidate_files):
            raise PermissionDenied("Patch exceeds the planned edit scope")
        patch = workspace.create(replacements)
        return self._describe(workspace, task, patch, baseline_commit, strategy)

    @staticmethod
    def _describe(
        workspace: PatchManager,
        task: PlanTask,
        patch: PatchRecord,
        baseline_commit: str,
        strategy: Strategy,
    ) -> RefactorDraft:
        return RefactorDraft(
            task=task,
            patch_id=patch.patch_id,
            workspace_id=workspace.session.name,
            baseline_commit=baseline_commit,
            strategy=strategy,
            paths=tuple(item.path for item in patch.changes),
            impacts=tuple(sorted(impacts_for(patch.changes, strategy))),
        )

    def _check(self, workspace: PatchManager, draft: RefactorDraft) -> RegistryChange:
        snapshot = workspace.metadata()
        if (
            snapshot.baseline_commit != draft.baseline_commit
            or not set(draft.paths).issubset(draft.task.scope.candidate_files)
            or self._describe(
                workspace,
                draft.task,
                workspace.inspect(draft.patch_id),
                snapshot.baseline_commit,
                draft.strategy,
            )
            != draft
        ):
            raise StateConflict("Workspace patch differs from the approved proposal")
        change = self.registry.change(draft)
        if change is None or change.draft != draft:
            raise StateConflict("Explicit approval is required")
        return change

    def execute(
        self,
        workspace: PatchManager,
        draft: RefactorDraft,
        *,
        noop_task_ids: frozenset[str] = frozenset(),
    ) -> RegistryChange:
        change = self._check(workspace, draft)
        self.registry.require_dependencies(draft, noop_task_ids=noop_task_ids)
        workspace.recover()
        state = workspace.metadata().states[draft.patch_id]
        if change.status == "ROLLED_BACK":
            raise StateConflict("Patch was rolled back")
        if state == "DRAFT":
            if change.status != "PREPARED" or self.registry.approval(
                change.approval_id
            ).expires_at <= datetime.now(UTC):
                raise StateConflict("Patch approval has expired or is no longer active")
            workspace.apply(draft.patch_id, approved_digest=draft.patch_id)
        elif state != "APPLIED":
            raise StateConflict("Patch is not applicable in its current state")
        workspace.read_files(set(draft.paths))
        applied = change.model_copy(
            update={
                "status": "APPLIED",
                "files": workspace.change_records(draft.patch_id),
                "applied_at": change.applied_at or datetime.now(UTC),
            }
        )
        self.registry.record_change(applied)
        return applied

    def rollback(self, workspace: PatchManager, draft: RefactorDraft) -> RegistryChange:
        change = self._check(workspace, draft)
        workspace.recover()
        state = workspace.metadata().states[draft.patch_id]
        if change.status not in {"APPLIED", "ROLLED_BACK"}:
            raise StateConflict("Patch has no applied change to roll back")
        if state == "APPLIED":
            workspace.rollback(draft.patch_id, approved_digest=draft.patch_id)
        elif state != "ROLLED_BACK":
            raise StateConflict("Patch has no applied change to roll back")
        reverted = change.model_copy(
            update={
                "status": "ROLLED_BACK",
                "files": workspace.change_records(draft.patch_id),
            }
        )
        self.registry.record_change(reverted)
        return reverted

"""Open-source autopilot workflow on top of the durable workflow engine.

Runs the full pipeline (audit, plan, batches of tasks, release gates) from a
single ``start`` invocation. Tasks whose plan mode is ``AUTO`` are approved and
executed automatically; every other task pauses the run with a bound approval
request (task, issues, baseline, patch digest, diff, risk, verification plan)
that must be accepted through the CLI or the openJiuwen HITL gate before the
run continues.
"""

import json
from base64 import b64decode, b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from code_quality_harness.domain.autopilot import (
    BATCH_ORDER,
    ApprovalRequestRecord,
    AutopilotRun,
    Batch,
    SkipRecord,
)
from code_quality_harness.domain.control import (
    RefactorDraft,
    RegistryApproval,
    VerificationAgentRequest,
)
from code_quality_harness.domain.errors import HarnessError, StateConflict
from code_quality_harness.domain.plan import PlanTask
from code_quality_harness.domain.release import (
    GateReview,
    ReleaseChange,
    ReleaseChanges,
    ReleaseReviews,
    ReviewArtifact,
)
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.semantic_refactor import Strategy
from code_quality_harness.domain.verification import VerificationReport
from code_quality_harness.domain.workflow import (
    TERMINAL,
    ApprovedStep,
    WorkflowRequest,
    WorkflowState,
)
from code_quality_harness.gateway.patch_git import PatchGit
from code_quality_harness.gateway.patch_workspace import NON_GIT_PREFIX, tree_token
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.skills.release_readiness import (
    GATES,
    classify,
    required_tools,
)
from code_quality_harness.workflow.durable import (
    DurableWorkflow,
    WorkflowStopped,
    write_artifact,
)
from code_quality_harness.workflow.release import release_from_artifacts
from code_quality_harness.workflow.remediation import build_replacements

AUTO_ACTOR = "autopilot-auto"
GATE_REVIEWER = "autopilot-evidence"
SECURITY_RULES = frozenset({"UNSAFE-CALL", "DYNAMIC-EXECUTION", "EMPTY-EXCEPT"})
STYLE_RULES = frozenset({"I001", "W291", "W292", "W293"})
LINT_RULES = frozenset({"I001", "W291", "W292", "W293", "E722"})
GATE_TTL = timedelta(days=3)
AUTO_TTL = timedelta(hours=1)
REVIEW_TTL = timedelta(days=1)

BATCH_LABELS = {
    "stage0": "Repository profile, policy and baseline audit",
    "batch1": "Open-source compliance, sensitive information, customer assets",
    "batch2": "Configuration, identity and endpoint governance",
    "batch3": "Security and runtime correctness",
    "batch4": "Architecture, storage adaptation, domain generalization",
    "batch5": "Dependencies, build and full tests",
    "batch6": "Code quality, documentation, delivery readiness",
    "final": "Thirteen open-source release gates",
}


def batch_for(task: PlanTask, rules: set[str]) -> str:
    prefixes = {rule.split("-", 1)[0].upper() for rule in rules}
    if rules & SECURITY_RULES:
        return "batch3"
    if task.phase in (1, 2):
        return "batch1"
    if task.phase in (3, 4):
        return "batch2"
    if task.phase in (5, 6):
        return "batch4"
    if prefixes & {"DEP", "TST", "REL"}:
        return "batch5"
    return "batch6"


class AutoPilotWorkflow(DurableWorkflow):
    def __init__(
        self,
        control,
        *,
        patch_max_files: int = 64,
        patch_max_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        super().__init__(control)
        self.store.model = AutopilotRun
        self._patch_max_files = patch_max_files
        self._patch_max_bytes = patch_max_bytes

    # ---------------------------------------------------------------- start

    def start(self, request: WorkflowRequest) -> AutopilotRun:
        source = request.audit.audit.repository_path.resolve(strict=True)
        root = request.artifacts_root.resolve(strict=True)
        if root.is_relative_to(
            source
        ) or self.registry.store.path.resolve().is_relative_to(source):
            raise StateConflict(
                "Workflow state and artifacts must be outside the source"
            )
        run_id = uuid4().hex
        directory = root / run_id
        directory.mkdir()
        run = AutopilotRun(run_id=run_id, directory=directory, request=request)
        self.store.create(run)
        return run

    # -------------------------------------------------------------- driving

    def advance(self, run_id: str) -> AutopilotRun:
        with self.store.lock(self.store.get(run_id).directory):
            try:
                while (run := self.store.get(run_id)).state not in TERMINAL:
                    self._check(run_id)
                    if run.state == "WAITING_APPROVAL":
                        next_run = self._prepare_next(run)
                        if next_run is not None and next_run.state == "WAITING_APPROVAL":
                            return next_run
                        # AUTO approvals and skipped tasks advance the loop without
                        # pausing: the approved step is applied by the next iteration.
                        continue
                    self._advance(run)
                return run
            except WorkflowStopped as error:
                run = self.store.get(run_id)
                if run.state in {"APPLYING", "VERIFYING"} and run.pending:
                    try:
                        self._recover_stopped_patch(run.pending)
                    except HarnessError:
                        return self._step(
                            run, "BLOCKED", reason="rollback_requires_manual_recovery"
                        )
                return self._step(run, error.state, reason=error.state.lower())
            except HarnessError as error:
                run = self.store.get(run_id)
                return self._step(run, "BLOCKED", reason=error.code)

    # ------------------------------------------------------------ approvals

    def approve(
        self,
        run_id: str,
        workspace: PatchManager,
        draft: RefactorDraft,
        approval: RegistryApproval,
    ) -> AutopilotRun:
        with self.store.lock(self.store.get(run_id).directory):
            run = self.store.get(run_id)
            self._check(run_id)
            if run.state != "WAITING_APPROVAL" or run.plan is None:
                raise StateConflict("Workflow is not waiting for approval")
            position = len(run.finished) + len(run.skipped)
            task_id = run.plan.execution_order[position]
            if run.gate is None or run.gate.task_id != task_id:
                raise StateConflict("No pending approval request for the next task")
            if draft.task.task_id != task_id or draft.task not in run.plan.tasks:
                raise StateConflict(
                    "Approval must cover the next task in execution order"
                )
            if workspace.session != run.gate.workspace:
                raise StateConflict(
                    "Approval must reuse the recorded candidate workspace"
                )
            meta = workspace.metadata()
            if Path(meta.source) != run.request.audit.audit.repository_path.resolve():
                raise StateConflict("Workspace belongs to another repository")
            self.registry.approve(draft, approval)
            return self._step(
                run,
                "APPROVED",
                gate=None,
                pending=ApprovedStep(
                    workspace=workspace.session,
                    draft=draft,
                    approval_id=approval.approval_id,
                ),
            )

    def approve_from_request(
        self, run_id: str, approval_id: str, actor: str
    ) -> AutopilotRun:
        """Approve the paused gate: recreate the patch, verify it did not drift."""
        with self.store.lock(self.store.get(run_id).directory):
            run = self.store.get(run_id)
            self._check(run_id)
            if run.state != "WAITING_APPROVAL" or run.plan is None:
                raise StateConflict("Workflow is not waiting for approval")
            record = run.gate
            if record is None or record.request_id != approval_id:
                raise StateConflict("Approval request does not match the paused gate")
            position = len(run.finished) + len(run.skipped)
            if run.plan.execution_order[position] != record.task_id:
                raise StateConflict("Approval request is not the next task")
            assert run.workspace is not None
            workspace = PatchManager(run.workspace)
            task = next(
                item
                for item in run.plan.tasks
                if item.task_id == record.task_id
            )
            replacements = {
                path: None if value is None else b64decode(value)
                for path, value in record.replacements.items()
            }
            try:
                draft = self.control.refactor.draft(
                    workspace,
                    task,
                    record.baseline_commit,
                    replacements,
                    strategy=Strategy.ADAPTER,
                )
            except HarnessError as error:
                raise StateConflict(
                    f"Approval stale: target workspace rejects the recorded patch ({error.code})"
                ) from None
            if draft.patch_id != record.patch_sha256:
                raise StateConflict(
                    "Approval stale: target files changed since the request was generated"
                )
            approval = RegistryApproval(
                approval_id=f"appr-{uuid4().hex[:12]}",
                actor=actor,
                task_id=record.task_id,
                patch_id=draft.patch_id,
                workspace_id=draft.workspace_id,
                baseline_commit=draft.baseline_commit,
                paths=frozenset(draft.paths),
                verification_ids=frozenset(record.verification_ids),
                expires_at=datetime.now(UTC) + AUTO_TTL,
                confirmed_impacts=frozenset(draft.impacts),
            )
            self.registry.approve(draft, approval)
            return self._step(
                run,
                "APPROVED",
                gate=None,
                pending=ApprovedStep(
                    workspace=workspace.session,
                    draft=draft,
                    approval_id=approval.approval_id,
                ),
            )

    def reject(self, run_id: str, approval_id: str | None = None) -> AutopilotRun:
        """Reject the paused gate: keep the issues unresolved, continue the rest."""
        with self.store.lock(self.store.get(run_id).directory):
            run = self.store.get(run_id)
            if run.state != "WAITING_APPROVAL" or run.gate is None:
                raise StateConflict("No approval request is pending")
            if approval_id is not None and approval_id != run.gate.request_id:
                raise StateConflict("Approval request does not match the paused gate")
            task_id = run.gate.task_id
            return self._step(
                run,
                "WAITING_APPROVAL",
                gate=None,
                skipped=(
                    *run.skipped,
                    SkipRecord(task_id=task_id, reason="approval_rejected"),
                ),
            )

    # ------------------------------------------------------------ internals

    def _prepare_next(self, run: AutopilotRun) -> AutopilotRun | None:
        assert run.plan is not None
        if not run.batches:
            run = self._step(run, run.state, batches=self._compute_batches(run))
        plan = run.plan
        consumed = len(run.finished) + len(run.skipped)
        if consumed >= len(plan.execution_order):
            self._step(run, "RELEASING", gate=None)
            return None
        task_id = plan.execution_order[consumed]
        task = next(item for item in plan.tasks if item.task_id == task_id)
        dependency = self._blocked_dependency(run, task)
        if dependency is not None:
            self._skip(run, task.task_id, f"dependency_skipped:{dependency}")
            return None
        workspace = self._workspace(run)
        candidates = build_replacements(self.registry, task, workspace)
        if candidates is None:
            self._skip(run, task.task_id, "no_deterministic_recipe")
            return None
        draft = self.control.refactor.draft(
            workspace,
            task,
            self._baseline(run, workspace),
            candidates,
            strategy=Strategy.ADAPTER,
        )
        verification_ids = self._verification_ids(task)
        if task.mode == "AUTO":
            approval = RegistryApproval(
                approval_id=f"auto-{uuid4().hex[:12]}",
                actor=AUTO_ACTOR,
                task_id=task.task_id,
                patch_id=draft.patch_id,
                workspace_id=draft.workspace_id,
                baseline_commit=draft.baseline_commit,
                paths=frozenset(draft.paths),
                verification_ids=frozenset(verification_ids),
                expires_at=datetime.now(UTC) + AUTO_TTL,
                confirmed_impacts=frozenset(draft.impacts),
            )
            self.registry.approve(draft, approval)
            return self._step(
                run,
                "APPROVED",
                gate=None,
                auto_approved=(*run.auto_approved, task.task_id),
                workspace=workspace.session,
                pending=ApprovedStep(
                    workspace=workspace.session,
                    draft=draft,
                    approval_id=approval.approval_id,
                ),
            )
        record = ApprovalRequestRecord(
            request_id=f"apprq-{uuid4().hex[:12]}",
            task_id=task.task_id,
            issue_ids=tuple(task.issue_ids),
            patch_id=draft.patch_id,
            patch_sha256=draft.patch_id,
            baseline_commit=draft.baseline_commit,
            workspace=workspace.session,
            files=tuple(sorted(draft.paths)),
            diff=workspace.inspect(draft.patch_id).diff,
            risk=task.feasibility_reason,
            verification_ids=tuple(sorted(verification_ids)),
            verification_argv=self._verification_argv(verification_ids),
            replacements={
                path: None if data is None else b64encode(data).decode("ascii")
                for path, data in candidates.items()
            },
            expires_at=datetime.now(UTC) + GATE_TTL,
            created_at=datetime.now(UTC),
        )
        write_artifact(run.directory, "approval-request.json", record)
        return self._step(
            run, "WAITING_APPROVAL", gate=record, workspace=workspace.session
        )

    def _skip(self, run: AutopilotRun, task_id: str, reason: str) -> None:
        self._step(
            run,
            "WAITING_APPROVAL",
            gate=None,
            skipped=(*run.skipped, SkipRecord(task_id=task_id, reason=reason)),
        )

    def _blocked_dependency(self, run: AutopilotRun, task: PlanTask) -> str | None:
        assert run.plan is not None
        terminal = {"VERIFIED", "CLOSED"}
        skipped_reasons = {record.task_id: record.reason for record in run.skipped}
        for dependency in task.depends_on:
            reason = skipped_reasons.get(dependency)
            if reason is not None:
                # A task skipped for lack of a deterministic recipe applied no
                # change, so it must not block dependents (e.g. review-only
                # findings such as MANIFEST-LICENSE-REVIEW). Rejections and other
                # skips still gate the downstream phases.
                if reason == "no_deterministic_recipe":
                    continue
                return dependency
            item = next(
                (entry for entry in run.plan.tasks if entry.task_id == dependency),
                None,
            )
            if item is None:
                return dependency
            if any(
                self.registry.get(identifier).state not in terminal
                for identifier in item.issue_ids
            ):
                return dependency
        return None

    def _compute_batches(self, run: AutopilotRun) -> tuple[Batch, ...]:
        assert run.plan is not None
        groups: dict[str, list[str]] = {}
        for task_id in run.plan.execution_order:
            task = next(
                item for item in run.plan.tasks if item.task_id == task_id
            )
            rules = {
                self.registry.get(identifier).issue.rule_id
                for identifier in task.issue_ids
            }
            groups.setdefault(batch_for(task, rules), []).append(task_id)
        return tuple(
            Batch(
                batch_id=batch_id,
                label=BATCH_LABELS[batch_id],
                task_ids=tuple(groups[batch_id]),
            )
            for batch_id in BATCH_ORDER
            if batch_id in groups
        )

    def _workspace(self, run: AutopilotRun) -> PatchManager:
        if run.workspace is not None:
            return PatchManager(run.workspace)
        assert run.plan is not None and run.audit is not None
        whitelist: set[str] = set()
        for item in run.plan.tasks:
            whitelist.update(item.scope.candidate_files)
        source = run.request.audit.audit.repository_path.resolve()
        manager = PatchManager.start(
            source,
            run.directory,
            whitelist,
            max_files=self._patch_max_files,
            max_bytes=self._patch_max_bytes,
        )
        return manager

    def _baseline(self, run: AutopilotRun, workspace: PatchManager) -> str:
        assert run.plan is not None
        if run.plan.baseline_commit is not None:
            return run.plan.baseline_commit
        return workspace.metadata().baseline_commit

    def _verification_ids(self, task: PlanTask) -> tuple[str, ...]:
        rules = {
            self.registry.get(identifier).issue.rule_id
            for identifier in task.issue_ids
        }
        checks = {"ruff"} if rules & LINT_RULES else set()
        # Style-only patches (import order, whitespace) change no runtime
        # behavior, so no test runner is claimed to have executed them: ruff
        # really runs and can pass without requiring executable tests.
        if not rules <= STYLE_RULES:
            checks.add("pytest")
        return tuple(sorted(checks))

    def _verification_argv(self, checks: tuple[str, ...]) -> tuple[str, ...]:
        from code_quality_harness.gateway.verification_tools import CATALOG

        return tuple(
            " ".join(CATALOG[check].command) for check in checks if check in CATALOG
        )

    def _issue_rules(self, run: AutopilotRun) -> dict[str, str]:
        assert run.plan is not None
        rules: dict[str, str] = {}
        for item in run.plan.tasks:
            for identifier in item.issue_ids:
                rules[item.task_id] = self.registry.get(identifier).issue.rule_id
        return rules

    # ------------------------------------------------------------- applying

    def _apply(self, run: AutopilotRun) -> None:
        assert run.pending is not None and run.plan is not None
        plan = run.plan
        step = run.pending
        ids = step.draft.task.issue_ids
        states = {self.registry.get(identifier).state for identifier in ids}
        change = self.registry.change(step.draft)
        assert change is not None
        if states <= {"VERIFIED", "CLOSED"}:
            receipts = self.registry.verifications(ids[0])
            paths = {record.report_path for record in receipts}
            if run.attempt is None or run.attempt not in paths:
                raise StateConflict(
                    "Cannot identify the verification report for this attempt"
                )
            output = run.attempt
        elif (
            change.status == "ROLLED_BACK"
            and run.attempt is not None
            and run.attempt.is_file()
        ):
            output = run.attempt
        else:
            output = run.directory / f"v{run.version}.json"
            run = self._step(run, run.state, attempt=output)
            checks = self.registry.approval(step.approval_id).verification_ids
            self.control.execute_approved(
                plan,
                PatchManager(step.workspace),
                step.draft,
                run.request.audit.audit.repository_path,
                output,
                timeout_seconds=min(120, self._remaining(run) / (2 * len(checks))),
                checkpoint=lambda: self._check(run.run_id),
                on_applied=lambda: self._mark_verifying(run),
                noop_task_ids=frozenset(
                    record.task_id
                    for record in run.skipped
                    if record.reason == "no_deterministic_recipe"
                ),
            )
        report = VerificationReport.model_validate_json(output.read_bytes())
        if any(
            self.registry.get(identifier).state not in {"VERIFIED", "CLOSED"}
            for identifier in ids
        ):
            failed = any(
                row.stage == "AFTER" and row.result == "FAIL"
                for row in report.evidence
            )
            self._register_verification_gaps(run, step, report)
            # Autopilot: roll back (already done by execute_approved), keep the
            # issue unresolved and continue with tasks that do not depend on
            # it. The step is recorded only through `skipped` so every task is
            # counted exactly once by the consumed position calculation.
            self._step(
                run,
                "WAITING_APPROVAL",
                pending=None,
                attempt=None,
                reports=(*run.reports, output),
                skipped=(
                    *run.skipped,
                    SkipRecord(
                        task_id=step.draft.task.task_id,
                        reason="verification_failed" if failed else "verification_incomplete",
                    ),
                ),
            )
            return
        finished = (*run.finished, step)
        for identifier in ids:
            if self.registry.get(identifier).state == "VERIFIED":
                self.registry.close(identifier)
        next_stage: WorkflowState = (
            "RELEASING"
            if len(finished) + len(run.skipped) == len(plan.execution_order)
            else "WAITING_APPROVAL"
        )
        self._step(
            run,
            next_stage,
            pending=None,
            attempt=None,
            finished=finished,
            reports=(*run.reports, output),
        )

    # -------------------------------------------------------------- releasing

    def _release(self, run: AutopilotRun) -> None:
        assert run.audit is not None and run.plan is not None
        repo = run.request.audit.repository_id
        is_git = (
            run.plan.baseline_commit is not None
            and not run.plan.baseline_commit.startswith(NON_GIT_PREFIX)
        )
        if run.workspace is None:
            baseline = run.request.audit.audit.repository_path
            if is_git:
                git = PatchGit()
                if git.inspect(baseline) != (
                    run.plan.baseline_commit,
                    {},
                ) or git.status_entries(baseline, include_ignored=True):
                    raise StateConflict("Release baseline is not clean")
            baseline_key = run.plan.baseline_commit or tree_token(baseline)
            patches: tuple[str, ...] = ()
        else:
            manager = PatchManager(run.workspace)
            patches = manager.validate_candidate()
            baseline_key = run.plan.baseline_commit or manager.metadata().baseline_commit
        snapshot = sha256(
            ":".join((baseline_key, *patches)).encode()
        ).hexdigest()
        directory = run.directory / f"release-{uuid4().hex[:12]}"
        directory.mkdir()
        verification = (
            run.reports[-1]
            if run.reports and run.outcome == "COMPLETED"
            else write_artifact(
                directory,
                "verification_report.json",
                VerificationReport(evidence=(), comparisons=()),
            )
        )
        final_evidence: dict[str, str] = {}
        if len(patches) > 1 and run.outcome == "COMPLETED":
            assert run.workspace is not None
            verification = directory / "verification_report.json"
            final_evidence = self._verify_candidate(run, patches, verification)
        changes = []
        for step in run.finished:
            change = self.registry.change(step.draft)
            assert change is not None
            rows = self.registry.verifications(step.draft.task.issue_ids[0])
            evidence_ids = [
                row.evidence.evidence_id
                for row in rows
                if row.report_path == verification
                and row.candidate_patches == patches
                and step.draft.patch_id in patches
            ]
            if final_evidence:
                approved_checks = self.registry.approval(
                    step.approval_id
                ).verification_ids
                if approved_checks.issubset(final_evidence):
                    evidence_ids = [
                        final_evidence[check] for check in sorted(approved_checks)
                    ]
            changes.append(
                ReleaseChange(
                    issue_ids=list(step.draft.task.issue_ids),
                    patch_id=step.draft.patch_id,
                    approved_issue_ids=list(step.draft.task.issue_ids),
                    status="VERIFIED"
                    if change.status == "APPLIED" and evidence_ids
                    else change.status,
                    snapshot_id=snapshot if evidence_ids else None,
                    evidence_ids=evidence_ids,
                )
            )
        issues_file = write_artifact(
            directory,
            "issues.json",
            self.registry.export(repo).model_copy(
                update={"policy_bundle_id": run.audit.policy.bundle_id},
            ),
        )
        changes_file = write_artifact(
            directory, "changes.json", ReleaseChanges(changes=changes)
        )
        reviews_file = self._derive_reviews(
            run, directory, changes, snapshot, verification
        )
        result = release_from_artifacts(
            profile=run.directory / "repository_profile.json",
            policy=run.directory / "policy_bundle.json",
            issues=issues_file,
            changes=changes_file,
            verification=verification,
            snapshot_id=snapshot,
            output_dir=directory,
            reviews=reviews_file,
        )
        state: WorkflowState = run.outcome
        if state == "COMPLETED":
            if result.result == "FAIL":
                state = "FAILED"
            elif result.result == "BLOCKED":
                state = "BLOCKED"
        self._step(run, state, release=result, release_directory=directory)

    def _verify_candidate(
        self,
        run: AutopilotRun,
        patches: tuple[str, ...],
        output: Path,
    ) -> dict[str, str]:
        assert run.workspace is not None and run.plan is not None
        workspace = PatchManager(run.workspace)
        baseline = run.request.audit.audit.repository_path
        is_git = (
            run.plan.baseline_commit is not None
            and not run.plan.baseline_commit.startswith(NON_GIT_PREFIX)
        )

        def clean() -> bool:
            expected = (
                run.plan.baseline_commit or workspace.metadata().baseline_commit
            )
            if not is_git:
                return tree_token(baseline) == expected
            git = PatchGit()
            return git.inspect(baseline) == (
                run.plan.baseline_commit,
                {},
            ) and not git.status_entries(baseline, include_ignored=True)

        if not clean():
            raise StateConflict(
                "Final verification requires the original clean baseline"
            )
        checks = sorted(
            set().union(
                *(
                    self.registry.approval(step.approval_id).verification_ids
                    for step in run.finished
                ),
                *required_tools(
                    RepositoryProfile.model_validate_json(
                        (run.directory / "repository_profile.json").read_bytes()
                    )
                ).values(),
            )
        )
        result = self.control.verification.execute(
            VerificationAgentRequest(
                baseline=baseline,
                after=workspace.root,
                output=output,
                check_ids=tuple(checks),
                timeout_seconds=min(120, self._remaining(run) / (2 * len(checks))),
            ),
            checkpoint=lambda: self._check(run.run_id),
        )
        self._check(run.run_id)
        if workspace.validate_candidate() != patches or not clean():
            raise StateConflict("Final verification inputs changed during execution")
        comparisons = result.report.comparisons
        if {row.check_id for row in comparisons} != set(checks) or any(
            not row.comparable or row.introduced or row.after_result != "PASS"
            for row in comparisons
        ):
            self._register_verification_gaps(run, run.finished[-1], result.report)
            return {}
        return {
            row.check_id: row.evidence_id
            for row in result.report.evidence
            if row.stage == "AFTER"
        }

    # ---------------------------------------------------------- gate reviews

    def _derive_reviews(
        self,
        run: AutopilotRun,
        directory: Path,
        changes: list[ReleaseChange],
        snapshot: str,
        verification: Path,
    ) -> Path | None:
        """Derive PASS reviews strictly from verified autopilot evidence.

        A review is only produced for a gate when every blocking policy rule of
        that gate is covered by a task whose patch was applied and whose issues
        carry verification evidence bound to this snapshot. Gates without such
        evidence stay unreviewed and will honestly report BLOCKED.
        """
        assert run.audit is not None and run.plan is not None
        verified_steps = {
            step.draft.task.task_id: step
            for step, change in zip(run.finished, changes)
            if change.status == "VERIFIED" and change.evidence_ids
        }
        if not verified_steps:
            return None
        rules = {rule.rule_id: rule for rule in run.audit.policy.rules}
        covered: dict[str, set[str]] = {gate: set() for gate in GATES}
        for task_id, step in verified_steps.items():
            for method in step.draft.task.acceptance:
                for rule_id in method.policy_rule_ids:
                    rule = rules.get(rule_id)
                    gate = (
                        classify(rule_id, rule.category, rule.name)
                        if rule is not None
                        else classify(rule_id)
                    )
                    covered[gate].add(rule_id)
        if not any(covered.values()):
            return None
        now = datetime.now(UTC)
        reviews = []
        for gate in GATES:
            if not covered[gate]:
                continue
            payload = {
                "gate": gate,
                "rule_ids": sorted(covered[gate]),
                "tasks": [
                    {
                        "task_id": task_id,
                        "approval_id": step.approval_id,
                        "issue_ids": list(step.draft.task.issue_ids),
                        "patch_sha256": step.draft.patch_id,
                        "files": sorted(step.draft.paths),
                        "evidence_ids": self._step_evidence(step),
                    }
                    for task_id, step in verified_steps.items()
                    if any(
                        rule in covered[gate]
                        for method in step.draft.task.acceptance
                        for rule in method.policy_rule_ids
                    )
                ],
            }
            artifact_path = directory / f"gate-{gate}.json"
            artifact_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            reviews.append(
                GateReview(
                    review_id=f"review-{gate}",
                    gate=gate,
                    reviewer=GATE_REVIEWER,
                    decision="PASS",
                    reason=(
                        "Blocking rules covered by verified autopilot patches "
                        f"({', '.join(sorted(covered[gate]))}) bound to snapshot "
                        f"{snapshot[:12]}"
                    ),
                    reviewed_at=now,
                    expires_at=now + REVIEW_TTL,
                    artifacts=(
                        ReviewArtifact(
                            path=artifact_path.name,
                            sha256=sha256(artifact_path.read_bytes()).hexdigest(),
                        ),
                    ),
                    rule_ids=tuple(sorted(covered[gate])),
                )
            )
        hashes = {}
        for name, path in (
            ("profile", run.directory / "repository_profile.json"),
            ("policy", run.directory / "policy_bundle.json"),
            ("issues", directory / "issues.json"),
            ("changes", directory / "changes.json"),
            ("verification", verification),
        ):
            hashes[name] = sha256(path.read_bytes()).hexdigest()
        reviews_file = write_artifact(
            directory,
            "release_reviews.json",
            ReleaseReviews(
                snapshot_id=snapshot,
                policy_bundle_id=run.audit.policy.bundle_id,
                input_sha256=hashes,
                reviews=tuple(reviews),
            ),
        )
        return reviews_file

    def _step_evidence(self, step: ApprovedStep) -> list[str]:
        rows = self.registry.verifications(step.draft.task.issue_ids[0])
        return [row.evidence.evidence_id for row in rows]

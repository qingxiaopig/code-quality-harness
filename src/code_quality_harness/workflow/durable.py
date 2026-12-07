from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from threading import Event, Thread
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel

from code_quality_harness.domain.control import (
    RefactorDraft,
    RegistryApproval,
    VerificationAgentRequest,
)
from code_quality_harness.domain.errors import HarnessError, StateConflict
from code_quality_harness.domain.models import TaskMode
from code_quality_harness.domain.plan import (
    ArtifactEvidence,
    ArtifactIssue,
    IssueArtifact,
)
from code_quality_harness.domain.release import ReleaseChange, ReleaseChanges
from code_quality_harness.domain.verification import VerificationReport
from code_quality_harness.domain.workflow import (
    TERMINAL,
    ApprovedStep,
    WorkflowRequest,
    WorkflowRun,
    WorkflowState,
)
from code_quality_harness.gateway.patch_git import PatchGit
from code_quality_harness.gateway.patch_workspace import NON_GIT_PREFIX, tree_token
from code_quality_harness.persistence.workflows import WorkflowStore
from code_quality_harness.skills.code_refactor import PatchManager
from code_quality_harness.workflow.control import CodeQualityOrchestrator
from code_quality_harness.workflow.release import release_from_artifacts


class WorkflowStopped(Exception):
    def __init__(self, state: Literal["CANCELLED", "TIMED_OUT"]) -> None:
        self.state = state


def write_artifact(directory: Path, name: str, value: BaseModel) -> Path:
    path = directory / name
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(value.model_dump_json(indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    return path


class DurableWorkflow:
    """Persist task progress around the existing Agent orchestration interfaces."""

    def __init__(self, control: CodeQualityOrchestrator) -> None:
        self.control = control
        self.registry = control.registry
        self.store = WorkflowStore(self.registry.store)

    def start(self, request: WorkflowRequest) -> WorkflowRun:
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
        run = WorkflowRun(run_id=run_id, directory=directory, request=request)
        self.store.create(run)
        return run

    def cancel(self, run_id: str) -> WorkflowRun:
        run = self.store.get(run_id)
        if run.state in TERMINAL or run.cancel_requested:
            return run
        return self.store.save(run, run.model_copy(update={"cancel_requested": True}))

    def _step(
        self, run: WorkflowRun, state: WorkflowState, **fields: object
    ) -> WorkflowRun:
        # Merge a request made by another process while the agent was running.
        current = self.store.get(run.run_id)
        return self.store.save(
            current, current.model_copy(update={"state": state, **fields})
        )

    def _check(self, run_id: str) -> None:
        run = self.store.get(run_id)
        if run.cancel_requested:
            raise WorkflowStopped("CANCELLED")
        if datetime.now(UTC) >= run.request.deadline:
            raise WorkflowStopped("TIMED_OUT")

    def approve(
        self,
        run_id: str,
        workspace: PatchManager,
        draft: RefactorDraft,
        approval: RegistryApproval,
    ) -> WorkflowRun:
        with self.store.lock(self.store.get(run_id).directory):
            run = self.store.get(run_id)
            self._check(run_id)
            if run.state != "WAITING_APPROVAL" or run.plan is None:
                raise StateConflict("Workflow is not waiting for approval")
            task_id = run.plan.execution_order[len(run.finished)]
            if draft.task.task_id != task_id or draft.task not in run.plan.tasks:
                raise StateConflict(
                    "Approval must cover the next task in execution order"
                )
            if run.workspace is not None and workspace.session != run.workspace:
                raise StateConflict(
                    "Approved tasks must use the same candidate workspace"
                )
            meta = workspace.metadata()
            if Path(meta.source) != run.request.audit.audit.repository_path.resolve():
                raise StateConflict("Workspace belongs to another repository")
            self.registry.approve(draft, approval)
            return self._step(
                run,
                "APPROVED",
                workspace=workspace.session,
                pending=ApprovedStep(
                    workspace=workspace.session,
                    draft=draft,
                    approval_id=approval.approval_id,
                ),
            )

    def advance(self, run_id: str) -> WorkflowRun:
        with self.store.lock(self.store.get(run_id).directory):
            try:
                while (run := self.store.get(run_id)).state not in TERMINAL:
                    self._check(run_id)
                    if run.state == "WAITING_APPROVAL":
                        return run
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

    def _recover_stopped_patch(self, step: ApprovedStep) -> None:
        workspace = PatchManager(step.workspace)
        workspace.recover()
        if workspace.metadata().states[step.draft.patch_id] != "APPLIED":
            return
        states = {
            self.registry.get(identifier).state
            for identifier in step.draft.task.issue_ids
        }
        if states == {"APPROVED"}:
            self.control.refactor.execute(workspace, step.draft)
        if states in ({"APPROVED"}, {"FIXED"}):
            self.control.refactor.rollback(workspace, step.draft)

    def _advance(self, run: WorkflowRun) -> None:
        if run.state == "CREATED":
            self._audit(run)
        elif run.state == "AUDITED":
            self._plan(run)
        elif run.state == "PLANNED":
            assert run.plan is not None
            self.registry.plan(run.request.audit.repository_id, run.plan)
            if run.request.mode == TaskMode.AUDIT_AND_PLAN:
                self._step(run, "COMPLETED")
            else:
                self._step(run, "WAITING_APPROVAL" if run.plan.tasks else "RELEASING")
        elif run.state == "APPROVED":
            self._step(run, "APPLYING")
        elif run.state in {"APPLYING", "VERIFYING"}:
            self._apply(run)
        elif run.state == "RELEASING":
            self._release(run)

    def _audit(self, run: WorkflowRun) -> None:
        request = run.request.audit
        timeout = min(request.audit.timeout_seconds, self._remaining(run))
        request = request.model_copy(
            update={
                "audit": request.audit.model_copy(update={"timeout_seconds": timeout})
            }
        )
        stopped, done = Event(), Event()

        def watch() -> None:
            while not done.wait(0.1):
                try:
                    self._check(run.run_id)
                except WorkflowStopped:
                    stopped.set()
                    return

        thread = Thread(target=watch, daemon=True)
        thread.start()
        try:
            result = self.control.audit.execute(request, cancelled=stopped)
        finally:
            done.set()
            thread.join()
        write_artifact(run.directory, "repository_profile.json", result.profile)
        write_artifact(run.directory, "policy_bundle.json", result.policy)
        write_artifact(run.directory, "audit_report.json", result.audit)
        self._step(run, "AUDITED", audit=result)

    def _plan(self, run: WorkflowRun) -> None:
        assert run.audit is not None
        repo = run.request.audit.repository_id
        records = self.registry.import_issues(repo, run.audit.issues)
        canonical = IssueArtifact(
            policy_bundle_id=run.audit.policy.bundle_id,
            issues=[
                record.issue
                for record in records
                if record.state in {"OPEN", "REOPENED", "PLANNED"}
            ],
        )
        write_artifact(run.directory, "issues.json", self.registry.export(repo))
        if run.request.mode == TaskMode.AUDIT_ONLY:
            self._step(run, "COMPLETED")
            return
        plan = self.control.refactor.plan(
            run.audit.profile, run.audit.policy, canonical
        )
        if plan.baseline_commit is None:
            # Non-Git repository: bind the plan to a deterministic tree token so
            # the issue registry, approval gates and the patch workspace agree on
            # the baseline that every change is measured against.
            source = run.request.audit.audit.repository_path.resolve()
            plan = plan.model_copy(
                update={"baseline_commit": tree_token(source)}
            )
        write_artifact(run.directory, "refactoring_plan.json", plan)
        self._step(run, "PLANNED", plan=plan)

    def _remaining(self, run: WorkflowRun) -> float:
        self._check(run.run_id)
        return max(0.001, (run.request.deadline - datetime.now(UTC)).total_seconds())

    def _apply(self, run: WorkflowRun) -> None:
        assert run.pending is not None and run.plan is not None
        plan = run.plan
        step = run.pending
        ids = step.draft.task.issue_ids
        states = {self.registry.get(identifier).state for identifier in ids}
        change = self.registry.change(step.draft)
        assert change is not None
        if states <= {"VERIFIED", "CLOSED"}:
            # Interruption after SQLite evidence commit, before the workflow checkpoint.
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
            )
        report = VerificationReport.model_validate_json(output.read_bytes())
        finished = (*run.finished, step)
        if any(
            self.registry.get(identifier).state not in {"VERIFIED", "CLOSED"}
            for identifier in ids
        ):
            failed = any(
                e.stage == "AFTER" and e.result == "FAIL" for e in report.evidence
            )
            self._register_verification_gaps(run, step, report)
            self._step(
                run,
                "RELEASING",
                pending=None,
                finished=finished,
                reports=(*run.reports, output),
                outcome="FAILED" if failed else "BLOCKED",
                reason="verification_failed" if failed else "verification_incomplete",
            )
            return
        for identifier in ids:
            if self.registry.get(identifier).state == "VERIFIED":
                self.registry.close(identifier)
        next_stage: WorkflowState = (
            "RELEASING"
            if len(finished) == len(plan.execution_order)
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

    def _mark_verifying(self, run: WorkflowRun) -> None:
        if run.state == "APPLYING":
            self._step(run, "VERIFYING")

    def _register_verification_gaps(
        self, run: WorkflowRun, step: ApprovedStep, report: VerificationReport
    ) -> None:
        issues = []
        for row in report.evidence:
            if row.stage != "AFTER" or row.result == "PASS":
                continue
            key = f"{run.request.audit.repository_id}:{step.draft.patch_id}:{row.check_id}"
            issues.append(
                ArtifactIssue(
                    issue_id=sha256(key.encode()).hexdigest(),
                    rule_id="TST-EXECUTION-FAILED",
                    category="TST",
                    status="CONFIRMED"
                    if row.result == "FAIL"
                    else "NEEDS_HUMAN_REVIEW",
                    evidence=[
                        ArtifactEvidence(
                            tool=row.tool_name, kind=row.result, path=row.artifact_path
                        )
                    ],
                    requires_human_review=True,
                )
            )
        assert run.audit is not None
        self.registry.import_issues(
            run.request.audit.repository_id,
            IssueArtifact(policy_bundle_id=run.audit.policy.bundle_id, issues=issues),
        )

    def _release(self, run: WorkflowRun) -> None:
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
        result = release_from_artifacts(
            profile=run.directory / "repository_profile.json",
            policy=run.directory / "policy_bundle.json",
            issues=issues_file,
            changes=write_artifact(
                directory, "changes.json", ReleaseChanges(changes=changes)
            ),
            verification=verification,
            snapshot_id=snapshot,
            output_dir=directory,
            reviews=run.request.release_reviews,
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
        run: WorkflowRun,
        patches: tuple[str, ...],
        output: Path,
    ) -> dict[str, str]:
        assert run.workspace is not None and run.plan is not None
        workspace = PatchManager(run.workspace)
        baseline = run.request.audit.audit.repository_path
        git = PatchGit()
        if git.inspect(baseline) != (
            run.plan.baseline_commit,
            {},
        ) or git.status_entries(baseline, include_ignored=True):
            raise StateConflict(
                "Final verification requires the original clean baseline"
            )
        checks = sorted(
            set().union(
                *(
                    self.registry.approval(step.approval_id).verification_ids
                    for step in run.finished
                )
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
        if (
            workspace.validate_candidate() != patches
            or git.inspect(baseline) != (run.plan.baseline_commit, {})
            or git.status_entries(baseline, include_ignored=True)
        ):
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

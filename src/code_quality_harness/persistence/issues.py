import sqlite3
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from hashlib import sha256
from pathlib import Path
from typing import cast

from code_quality_harness.domain.control import (
    IssueState,
    RefactorDraft,
    RegistryApproval,
    RegistryChange,
    RegistryIssue,
    RegistryVerification,
    RegistryWaiver,
)
from code_quality_harness.domain.errors import StateConflict
from code_quality_harness.domain.plan import IssueArtifact, RefactoringPlan
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.verification import VerificationEvidence
from code_quality_harness.gateway.evidence_artifacts import execution_artifact_matches
from code_quality_harness.gateway.verification_tools import CATALOG
from code_quality_harness.persistence.sqlite import SQLiteTaskStore
from code_quality_harness.skills.release_readiness import credible


class SQLiteIssueRegistry:
    """Serialize state changes and their supporting records in the existing database."""

    def __init__(self, store: SQLiteTaskStore) -> None:
        self.store = store
        store.migrate()

    @staticmethod
    def _get(connection: sqlite3.Connection, issue_id: str) -> RegistryIssue:
        row = connection.execute(
            "SELECT payload FROM issues WHERE id = ?", (issue_id,)
        ).fetchone()
        if row is None:
            raise StateConflict("Issue does not exist")
        return RegistryIssue.model_validate_json(row[0])

    def get(self, issue_id: str) -> RegistryIssue:
        with self.store.transaction() as connection:
            return self._get(connection, issue_id)

    @staticmethod
    def _event(connection: sqlite3.Connection, record: RegistryIssue) -> None:
        connection.execute(
            "INSERT INTO issue_events VALUES (?, ?, ?, ?)",
            (
                record.issue.issue_id,
                record.version,
                record.state,
                datetime.now(UTC).isoformat(),
            ),
        )

    @classmethod
    def _move(
        cls,
        connection: sqlite3.Connection,
        record: RegistryIssue,
        state: IssueState,
        *,
        task_id: str | None = None,
    ) -> None:
        changed = record.model_copy(
            update={
                "state": state,
                "version": record.version + 1,
                "task_id": task_id or record.task_id,
            }
        )
        connection.execute(
            "UPDATE issues SET payload = ? WHERE id = ?",
            (changed.model_dump_json(), record.issue.issue_id),
        )
        cls._event(connection, changed)

    def import_json(
        self, repository_id: str, raw: str | bytes
    ) -> tuple[RegistryIssue, ...]:
        return self.import_issues(repository_id, IssueArtifact.model_validate_json(raw))

    def import_issues(
        self, repository_id: str, artifact: IssueArtifact
    ) -> tuple[RegistryIssue, ...]:
        results: dict[str, RegistryIssue] = {}
        with self.store.transaction(immediate=True) as connection:
            for issue in artifact.issues:
                location = issue.location
                key = (
                    issue.rule_id,
                    location.path if location else issue.path,
                    location.line if location else issue.line,
                    location.symbol if location else None,
                )
                fingerprint = sha256(repr(key).encode()).hexdigest()
                row = connection.execute(
                    "SELECT payload FROM issues WHERE repository = ? AND fingerprint = ?",
                    (repository_id, fingerprint),
                ).fetchone()
                if row is not None:
                    record = RegistryIssue.model_validate_json(row[0])
                else:
                    identifier = issue.issue_id
                    if connection.execute(
                        "SELECT 1 FROM issues WHERE id = ?", (identifier,)
                    ).fetchone():
                        identifier = sha256(
                            repr((repository_id, identifier, fingerprint)).encode()
                        ).hexdigest()
                        if connection.execute(
                            "SELECT 1 FROM issues WHERE id = ?", (identifier,)
                        ).fetchone():
                            raise StateConflict(
                                "Issue ID conflicts with an existing issue"
                            )
                    observation = (
                        issue.status
                        if issue.status
                        in (
                            "CONFIRMED",
                            "SUSPECTED",
                            "NEEDS_HUMAN_REVIEW",
                        )
                        else "OPEN"
                    )
                    normalized = issue.model_copy(
                        update={"issue_id": identifier, "status": observation}
                    )
                    record = RegistryIssue(
                        repository_id=repository_id,
                        fingerprint=fingerprint,
                        issue=normalized,
                        policy_bundle_id=artifact.policy_bundle_id,
                    )
                    connection.execute(
                        "INSERT INTO issues VALUES (?, ?, ?, ?)",
                        (
                            identifier,
                            repository_id,
                            fingerprint,
                            record.model_dump_json(),
                        ),
                    )
                    self._event(connection, record)
                results[record.issue.issue_id] = record
        return tuple(results.values())

    def export(self, repository_id: str, *, plannable: bool = False) -> IssueArtifact:
        with self.store.transaction() as connection:
            rows = connection.execute(
                "SELECT payload FROM issues WHERE repository = ? ORDER BY id",
                (repository_id,),
            )
            records = [RegistryIssue.model_validate_json(row[0]) for row in rows]
            bundles = {record.policy_bundle_id for record in records}
            return IssueArtifact(
                policy_bundle_id=next(iter(bundles)) if len(bundles) == 1 else None,
                issues=[
                    record.issue.model_copy(
                        update={
                            "status": record.issue.status
                            if record.state == "OPEN" or plannable
                            else record.state,
                            "observation_status": record.issue.observation_status
                            or (
                                record.issue.status
                                if record.issue.status
                                in {"CONFIRMED", "SUSPECTED", "NEEDS_HUMAN_REVIEW"}
                                else None
                            ),
                        }
                    )
                    for record in records
                    if not plannable or record.state in {"OPEN", "REOPENED"}
                ],
            )

    def events(self, issue_id: str) -> tuple[IssueState, ...]:
        with self.store.transaction() as connection:
            return tuple(
                cast(IssueState, row[0])
                for row in connection.execute(
                    "SELECT state FROM issue_events WHERE issue_id = ? ORDER BY version",
                    (issue_id,),
                )
            )

    def plan(self, repository_id: str, plan: RefactoringPlan) -> None:
        with self.store.transaction(immediate=True) as connection:
            for task in plan.tasks:
                for issue_id in task.issue_ids:
                    record = self._get(connection, issue_id)
                    if (
                        record.repository_id == repository_id
                        and record.state == "PLANNED"
                        and record.planned_task == task
                        and record.planned_commit == plan.baseline_commit
                    ):
                        continue
                    if record.repository_id != repository_id or record.state not in {
                        "OPEN",
                        "REOPENED",
                    }:
                        raise StateConflict("Issue cannot be assigned to this plan")
                    record = record.model_copy(
                        update={
                            "planned_task": task,
                            "planned_commit": plan.baseline_commit,
                        }
                    )
                    self._move(connection, record, "PLANNED", task_id=task.task_id)

    def require_dependencies(
        self,
        draft: RefactorDraft,
        *,
        noop_task_ids: frozenset[str] = frozenset(),
    ) -> None:
        if not draft.task.depends_on:
            return
        with self.store.transaction() as connection:
            repository_id = self._get(connection, draft.task.issue_ids[0]).repository_id
            rows = connection.execute(
                "SELECT payload FROM issues WHERE repository = ?", (repository_id,)
            )
            records = [RegistryIssue.model_validate_json(row[0]) for row in rows]
            for task_id in draft.task.depends_on:
                if task_id in noop_task_ids:
                    # The dependency applied no change (for example a review-only
                    # finding without a deterministic recipe), so it cannot gate
                    # this patch's verification.
                    continue
                dependencies = [
                    record for record in records if record.task_id == task_id
                ]
                if not dependencies or any(
                    record.state not in {"VERIFIED", "CLOSED"}
                    for record in dependencies
                ):
                    raise StateConflict(
                        "Task dependencies require successful verification"
                    )

    def change(self, draft: RefactorDraft) -> RegistryChange | None:
        with self.store.transaction() as connection:
            return self._change(connection, draft)

    def changes_for_issue(self, issue_id: str) -> tuple[RegistryChange, ...]:
        with self.store.transaction() as connection:
            return tuple(
                RegistryChange.model_validate_json(row[0])
                for row in connection.execute(
                    "SELECT c.payload FROM issue_changes AS i JOIN refactor_changes AS c "
                    "USING (workspace_id, patch_id) WHERE i.issue_id = ? "
                    "ORDER BY i.workspace_id, i.patch_id",
                    (issue_id,),
                )
            )

    @staticmethod
    def _change(
        connection: sqlite3.Connection, draft: RefactorDraft
    ) -> RegistryChange | None:
        row = connection.execute(
            "SELECT payload FROM refactor_changes WHERE workspace_id = ? AND patch_id = ?",
            (draft.workspace_id, draft.patch_id),
        ).fetchone()
        return RegistryChange.model_validate_json(row[0]) if row else None

    def approval(self, approval_id: str) -> RegistryApproval:
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT payload FROM refactor_approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise StateConflict("Explicit approval is required")
            return RegistryApproval.model_validate_json(row[0])

    def approve(self, draft: RefactorDraft, approval: RegistryApproval) -> None:
        now = datetime.now(UTC)
        if (
            approval.expires_at <= now
            or approval.task_id != draft.task.task_id
            or not approval.verification_ids.issubset(CATALOG)
            or approval.patch_id != draft.patch_id
            or approval.workspace_id != draft.workspace_id
            or approval.baseline_commit != draft.baseline_commit
            or approval.paths != set(draft.paths)
            or not approval.confirmed_impacts.issuperset(draft.impacts)
        ):
            raise StateConflict(
                "Approval does not cover the patch, scope, impacts or time window"
            )
        with self.store.transaction(immediate=True) as connection:
            existing = self._change(connection, draft)
            if existing:
                row = connection.execute(
                    "SELECT payload FROM refactor_approvals WHERE id = ?",
                    (existing.approval_id,),
                ).fetchone()
                if (
                    existing.draft == draft
                    and RegistryApproval.model_validate_json(row[0]) == approval
                ):
                    return
                raise StateConflict("Patch already has a different approval")
            connection.execute(
                "INSERT INTO refactor_approvals VALUES (?, ?)",
                (approval.approval_id, approval.model_dump_json()),
            )
            change = RegistryChange(
                draft=draft, approval_id=approval.approval_id, status="PREPARED"
            )
            connection.execute(
                "INSERT INTO refactor_changes VALUES (?, ?, ?, ?)",
                (
                    draft.workspace_id,
                    draft.patch_id,
                    approval.approval_id,
                    change.model_dump_json(),
                ),
            )
            for issue_id in draft.task.issue_ids:
                record = self._get(connection, issue_id)
                if (
                    record.state != "PLANNED"
                    or record.planned_task != draft.task
                    or record.planned_commit != draft.baseline_commit
                ):
                    raise StateConflict("Issue has not been assigned to this task")
                connection.execute(
                    "INSERT INTO issue_changes VALUES (?, ?, ?)",
                    (issue_id, draft.workspace_id, draft.patch_id),
                )
                self._move(connection, record, "APPROVED")

    def record_change(self, change: RegistryChange) -> None:
        draft = change.draft
        with self.store.transaction(immediate=True) as connection:
            previous = self._change(connection, draft)
            if (
                previous is None
                or previous.draft != draft
                or previous.approval_id != change.approval_id
            ):
                raise StateConflict("Change has no matching approval")
            if previous == change:
                return
            expected = {"APPLIED": "PREPARED", "ROLLED_BACK": "APPLIED"}
            if expected.get(change.status) != previous.status or (
                {file.path for file in change.files} != set(draft.paths)
                or any(
                    file.patch_id != draft.patch_id or file.status != change.status
                    for file in change.files
                )
            ):
                raise StateConflict("Invalid change receipt")
            for issue_id in draft.task.issue_ids:
                record = self._get(connection, issue_id)
                if change.status == "APPLIED":
                    if record.state != "APPROVED":
                        raise StateConflict("Issue approval is no longer active")
                    self._move(connection, record, "FIXED")
                else:
                    self._move(connection, record, "REOPENED")
            connection.execute(
                "UPDATE refactor_changes SET payload = ? WHERE workspace_id = ? AND patch_id = ?",
                (change.model_dump_json(), draft.workspace_id, draft.patch_id),
            )

    def record_verification(
        self,
        draft: RefactorDraft,
        evidence: tuple[VerificationEvidence, ...],
        *,
        report_path: Path,
        candidate_patches: tuple[str, ...],
    ) -> None:
        now = datetime.now(UTC)
        if not report_path.is_absolute() or draft.patch_id not in candidate_patches:
            raise StateConflict("Evidence must identify its report and candidate patch")
        with self.store.transaction(immediate=True) as connection:
            change = self._change(connection, draft)
            if (
                change is None
                or change.draft != draft
                or change.status != "APPLIED"
                or change.applied_at is None
            ):
                raise StateConflict("Evidence needs an applied patch")
            row = connection.execute(
                "SELECT payload FROM refactor_approvals WHERE id = ?",
                (change.approval_id,),
            ).fetchone()
            approval = RegistryApproval.model_validate_json(row[0])
            if (
                len(evidence) != len(approval.verification_ids)
                or {item.check_id for item in evidence} != approval.verification_ids
                or any(
                    not credible(item, now)
                    or item.start_time is None
                    or item.start_time < change.applied_at
                    or item.result != "PASS"
                    or item.exit_code != 0
                    or (
                        item.category in {"unit", "regression"}
                        and not item.observed_tests
                    )
                    or not execution_artifact_matches(report_path, item)
                    for item in evidence
                )
            ):
                raise StateConflict("Required successful execution evidence is missing")
            for issue_id in draft.task.issue_ids:
                record = self._get(connection, issue_id)
                if record.state != "FIXED":
                    raise StateConflict("Issue is not awaiting verification")
                if any(
                    finding.rule_id == record.issue.rule_id
                    and (record.issue.path is None or finding.path == record.issue.path)
                    for item in evidence
                    for finding in item.findings
                ):
                    raise StateConflict("Verification still reports the issue")
                for item in evidence:
                    receipt = RegistryVerification(
                        evidence=item,
                        report_path=report_path,
                        candidate_patches=candidate_patches,
                    )
                    connection.execute(
                        "INSERT INTO issue_verifications VALUES (?, ?, ?, ?, ?)",
                        (
                            issue_id,
                            draft.workspace_id,
                            draft.patch_id,
                            item.evidence_id,
                            receipt.model_dump_json(),
                        ),
                    )
                self._move(connection, record, "VERIFIED")

    def evidence(self, issue_id: str) -> tuple[VerificationEvidence, ...]:
        return tuple(record.evidence for record in self.verifications(issue_id))

    def verifications(self, issue_id: str) -> tuple[RegistryVerification, ...]:
        with self.store.transaction() as connection:
            return tuple(
                RegistryVerification.model_validate_json(row[0])
                for row in connection.execute(
                    "SELECT payload FROM issue_verifications WHERE issue_id = ? ORDER BY evidence_id",
                    (issue_id,),
                )
            )

    def close(self, issue_id: str) -> None:
        with self.store.transaction(immediate=True) as connection:
            record = self._get(connection, issue_id)
            if record.state != "VERIFIED":
                raise StateConflict("An issue must be verified before closure")
            latest = connection.execute(
                "SELECT workspace_id, patch_id FROM issue_verifications "
                "WHERE issue_id = ? ORDER BY rowid DESC LIMIT 1",
                (issue_id,),
            ).fetchone()
            if latest is None:
                raise StateConflict("Issue verification evidence is missing")
            rows = connection.execute(
                "SELECT payload FROM issue_verifications "
                "WHERE issue_id = ? AND workspace_id = ? AND patch_id = ?",
                (issue_id, *latest),
            )
            for row in rows:
                receipt = RegistryVerification.model_validate_json(row[0])
                if not execution_artifact_matches(
                    receipt.report_path, receipt.evidence
                ):
                    raise StateConflict(
                        "Issue verification evidence is missing or has changed"
                    )
            self._move(connection, record, "CLOSED")

    def reopen(self, issue_id: str) -> None:
        with self.store.transaction(immediate=True) as connection:
            record = self._get(connection, issue_id)
            if record.state not in {"BLOCKED", "WAIVED", "CLOSED", "VERIFIED"}:
                raise StateConflict("Issue cannot be reopened in this state")
            self._move(connection, record, "REOPENED")

    def block(self, issue_id: str) -> None:
        with self.store.transaction(immediate=True) as connection:
            record = self._get(connection, issue_id)
            if record.state not in {"OPEN", "REOPENED", "PLANNED"}:
                raise StateConflict("Issue cannot be blocked in this state")
            self._move(connection, record, "BLOCKED")

    def waivers(self, issue_id: str) -> tuple[RegistryWaiver, ...]:
        with self.store.transaction() as connection:
            return tuple(
                RegistryWaiver.model_validate_json(row[0])
                for row in connection.execute(
                    "SELECT payload FROM issue_waivers WHERE issue_id = ? ORDER BY id",
                    (issue_id,),
                )
            )

    def waive(self, waiver: RegistryWaiver, policy: PolicyBundle) -> None:
        with self.store.transaction(immediate=True) as connection:
            record = self._get(connection, waiver.issue_id)
            rule = next(
                (rule for rule in policy.rules if rule.rule_id == record.issue.rule_id),
                None,
            )
            exception = next(
                (
                    item
                    for item in policy.exceptions
                    if item.exception_id == waiver.exception_id
                ),
                None,
            )
            path = (
                record.issue.location.path
                if record.issue.location
                else record.issue.path
            )
            if (
                record.state not in {"OPEN", "REOPENED", "PLANNED", "BLOCKED"}
                or rule is None
                or rule.category in {"SEC", "LIC", "PRI"}
                or not rule.waivable
                or waiver.rule_id != rule.rule_id
                or waiver.policy_bundle_id != policy.bundle_id
                or policy.bundle_id != record.policy_bundle_id
                or exception is None
                or exception.rule_id != rule.rule_id
                or exception.approval_id != waiver.approval_id
                or exception.approver != waiver.approver
                or exception.target_id != policy.target_id
                or not exception.starts_at
                <= datetime.now(UTC)
                < waiver.expires_at
                <= exception.expires_at
                or path is None
                or Path(path).is_absolute()
                or ".." in Path(path).parts
                or not any(fnmatchcase(path, pattern) for pattern in exception.scope)
            ):
                raise StateConflict(
                    "A matching active human-approved policy exception is required"
                )
            connection.execute(
                "INSERT INTO issue_waivers VALUES (?, ?, ?)",
                (waiver.approval_id, waiver.issue_id, waiver.model_dump_json()),
            )
            self._move(connection, record, "WAIVED")

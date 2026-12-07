from collections import defaultdict
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import PurePosixPath
from typing import Callable

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.release import (
    GateId,
    GateResult,
    ReleaseChanges,
    ReleaseIssue,
    ReleaseIssues,
    ReleaseReadiness,
    ReleaseReviews,
    ReleaseStatus,
)
from code_quality_harness.domain.verification import (
    VerificationEvidence,
    VerificationReport,
)
from code_quality_harness.gateway.verification_tools import (
    CATALOG,
    RUFF_RULES,
    VerificationTool,
)

GATES: tuple[GateId, ...] = (
    "license_ip",
    "sensitive_information",
    "secret_exposure",
    "private_dependencies",
    "customer_data",
    "high_risk_vulnerabilities",
    "configuration",
    "generalization",
    "module_architecture",
    "code_quality",
    "tests",
    "documentation",
    "pr_contribution",
)
MANUAL: set[GateId] = set(GATES) - {"code_quality", "tests"}
ALLOW_INAPPLICABLE: set[GateId] = {
    "customer_data",
    "private_dependencies",
    "pr_contribution",
}
TERMINAL = {"FIXED", "VERIFIED", "CLOSED"}


def classify(code: str, category: str = "", description: str = "") -> GateId:
    text = f"{code} {category} {description}".casefold()
    prefix = code.split("-", 1)[0].upper()
    if "cla" in text.split():
        return "pr_contribution"
    if prefix == "LIC" or "license" in text or "版权" in text or "许可证" in text:
        return "license_ip"
    if (
        "secret" in text
        or "credential" in text
        or "密钥" in text
        or code in {"B105", "B106", "B107"}
    ):
        return "secret_exposure"
    if "customer" in text or "客户数据" in text:
        return "customer_data"
    if "private-source" in text or "private depend" in text or "私有依赖" in text:
        return "private_dependencies"
    if prefix == "PRI" or "sensitive" in text or "隐私" in text:
        return "sensitive_information"
    if (
        prefix in {"SEC", "DEP"}
        or "vulnerability" in text
        or "security" in text
        or code in {"ADVISORY-MATCH", "UNSAFE-CALL", "DYNAMIC-EXECUTION"}
    ):
        return "high_risk_vulnerabilities"
    if prefix == "CFG" or code.startswith("FIXED-") or "config" in text:
        return "configuration"
    if prefix == "GEN" or "generalization" in text:
        return "generalization"
    if prefix == "ARC" or "architecture" in text or "CYCLE" in code:
        return "module_architecture"
    if prefix == "TST" or "test-missing" in text or category == "test":
        return "tests"
    if (
        prefix == "REL"
        or "cla" in text.split()
        or "code gate" in text
        or "提交与 pr" in text
        or "CONTRIBUTING" in code
    ):
        return "pr_contribution"
    if prefix == "DOC" or "documentation" in text or "README" in code:
        return "documentation"
    return "code_quality"


def required_tools(profile: RepositoryProfile) -> dict[GateId, set[str]]:
    python = "Python" in profile.languages or "Python" in profile.build_systems
    java = "Java" in profile.languages or "Maven" in profile.build_systems
    checks: dict[GateId, set[str]] = {
        "secret_exposure": {"gitleaks"},
        "high_risk_vulnerabilities": {"semgrep"},
        "code_quality": set(),
        "tests": set(),
    }
    if python:
        checks["high_risk_vulnerabilities"].add("bandit")
        checks["code_quality"].update(("ruff", "mypy"))
        checks["tests"].add("pytest")
        if "requirements.txt" in profile.dependency_files:
            checks["high_risk_vulnerabilities"].add("dependency")
        if {"pyproject.toml", "setup.py", "setup.cfg"} & set(profile.build_files):
            checks["tests"].add("python-package")
    if java:
        checks["code_quality"].update(("checkstyle", "spotbugs"))
        checks["tests"].update(("maven-build", "maven-surefire"))
    return checks


def _scoped_ruff_command(tool: VerificationTool, command: tuple[str, ...]) -> bool:
    """Accept a task-scoped ruff command: catalog prefix + --select + files.

    A style patch is proven by running the catalog ruff command on only the
    rules and changed files the task touched. The shape is fixed so no
    arbitrary command can be claimed as credible.
    """
    if tool.check_id != "ruff":
        return False
    catalog = tool.command
    if not catalog or catalog[-1] != ".":
        return False
    prefix = catalog[:-1]
    if command[: len(prefix)] != prefix:
        return False
    rest = command[len(prefix) :]
    if len(rest) < 3 or rest[0] != "--select":
        return False
    rules = rest[1].split(",")
    if not rules or not set(rules) <= RUFF_RULES:
        return False
    return all(
        path.endswith(".py")
        and not PurePosixPath(path).is_absolute()
        and ".." not in PurePosixPath(path).parts
        and "\\" not in path
        and ":" not in path
        for path in rest[2:]
    )


def credible(evidence: VerificationEvidence, now: datetime) -> bool:
    tool = CATALOG.get(evidence.check_id)
    return bool(
        tool
        and (
            evidence.command == tool.command
            or _scoped_ruff_command(tool, evidence.command)
        )
        and evidence.tool_name == tool.tool
        and evidence.category == tool.category
        and evidence.stage == "AFTER"
        and evidence.exit_code is not None
        and evidence.tool_version
        and evidence.command
        and evidence.start_time
        and evidence.start_time.utcoffset() is not None
        and evidence.start_time <= now
        and evidence.duration_ms is not None
    )


class ReleaseReadinessChecker:
    def execute(
        self,
        *,
        profile: RepositoryProfile,
        policy: PolicyBundle,
        issues: ReleaseIssues,
        changes: ReleaseChanges,
        verification: VerificationReport | None,
        snapshot_id: str,
        input_sha256: dict[str, str],
        reviews: ReleaseReviews | None = None,
        review_artifact_ok: Callable[[str, str], bool] = lambda _path, _digest: False,
        verification_artifact_ok: Callable[
            [VerificationEvidence], bool
        ] = lambda _record: False,
        now: datetime | None = None,
    ) -> ReleaseReadiness:
        time = datetime.now(UTC) if now is None else now
        if time.utcoffset() is None:
            raise ConfigurationError(
                "Release assessment requires a timezone-aware timestamp"
            )
        bindings = bool(
            reviews
            and reviews.snapshot_id == snapshot_id
            and reviews.policy_bundle_id == policy.bundle_id
            and reviews.input_sha256 == input_sha256
            and set(input_sha256)
            == {"profile", "policy", "issues", "changes", "verification"}
            and issues.policy_bundle_id == policy.bundle_id
        )
        issue_index = {issue.issue_id: issue for issue in issues.issues}
        if len(issue_index) != len(issues.issues):
            raise ConfigurationError("Issue Registry contains duplicate Issue IDs")
        known = {rule.rule_id: rule for rule in policy.rules}
        blocking_rules: dict[GateId, set[str]] = defaultdict(set)
        for policy_rule in policy.rules:
            if policy_rule.enabled and policy_rule.blocking:
                blocking_rules[
                    classify(
                        policy_rule.rule_id, policy_rule.category, policy_rule.name
                    )
                ].add(policy_rule.rule_id)
        gate_issues: dict[GateId, list[ReleaseIssue]] = defaultdict(list)
        for issue in issues.issues:
            rule = known.get(issue.rule_id)
            gate = (
                classify(issue.rule_id, rule.category, rule.name)
                if rule is not None
                else classify(issue.rule_id, issue.category or "")
            )
            gate_issues[gate].append(issue)
        rows = verification.evidence if verification is not None else ()
        if len({row.evidence_id for row in rows}) != len(rows):
            raise ConfigurationError(
                "Verification Evidence contains duplicate evidence IDs"
            )
        eligible = {
            row.evidence_id: row
            for row in rows
            if bindings and credible(row, time) and verification_artifact_ok(row)
        }
        after: dict[str, list[VerificationEvidence]] = defaultdict(list)
        for row in eligible.values():
            after[row.check_id].append(row)
        passed = {
            row.evidence_id
            for row in eligible.values()
            if row.result == "PASS"
            and row.exit_code == 0
            and not row.findings
            and (
                row.category not in {"unit", "regression"}
                or (row.observed_tests or 0) > 0
            )
        }
        change_index: dict[str, list[bool]] = defaultdict(list)
        unbound_change = False
        unverified_change = False
        for change in changes.changes:
            linked = set(change.issue_ids) | set(change.approved_issue_ids)
            verified = bool(
                change.status == "VERIFIED"
                and change.snapshot_id == snapshot_id
                and change.patch_id
                and change.evidence_ids
                and set(change.evidence_ids) <= passed
            )
            if not linked or not linked <= issue_index.keys():
                unbound_change = True
            if change.status not in {"DRAFT", "ROLLED_BACK"}:
                unverified_change = unverified_change or not verified
                for identifier in linked:
                    change_index[identifier].append(verified)
        approval_index = {}
        gate_reviews = defaultdict(list)
        if bindings and reviews is not None:
            if len({item.review_id for item in reviews.reviews}) != len(
                reviews.reviews
            ) or len({item.approval_id for item in reviews.waivers}) != len(
                reviews.waivers
            ):
                raise ConfigurationError(
                    "Release reviews contain duplicate approval or review IDs"
                )
            for review in reviews.reviews:
                if review.reviewed_at <= time < review.expires_at and all(
                    review_artifact_ok(item.path, item.sha256)
                    for item in review.artifacts
                ):
                    gate_reviews[review.gate].append(review)
            for waiver_record in reviews.waivers:
                if (
                    waiver_record.starts_at <= time < waiver_record.expires_at
                    and review_artifact_ok(
                        waiver_record.artifact.path, waiver_record.artifact.sha256
                    )
                ):
                    approval_index[waiver_record.approval_id] = waiver_record
        requirements = required_tools(profile)
        gates = []
        for gate in GATES:
            failures: set[str] = set()
            gaps: set[str] = set()
            references: set[str] = set()
            waivers: set[str] = set()
            evidence_ids: set[str] = set()
            valid_reviews = gate_reviews[gate]
            if any(item.decision == "FAIL" for item in valid_reviews):
                failures.add("review_confirmed_nonconformance")
            for issue in gate_issues[gate]:
                rule = known.get(issue.rule_id)
                critical = issue.priority in {"P0", "P1"} or issue.severity in {
                    "HIGH",
                    "CRITICAL",
                }
                is_blocker = issue.blocking is True or bool(
                    rule and rule.enabled and rule.blocking
                )
                if issue.rule_id == "LICENSE-MISSING" or critical:
                    is_blocker = True
                if issue.status == "DISMISSED":
                    if is_blocker:
                        references.add(issue.issue_id)
                        gaps.add("blocking_issue_dismissal_requires_review")
                    continue
                if issue.status == "WAIVED":
                    valid = False
                    path = issue.path or (
                        issue.location.path if issue.location else None
                    )
                    if (
                        rule is not None
                        and rule.enabled
                        and rule.waivable
                        and rule.category not in {"LIC", "SEC", "PRI"}
                    ):
                        for exception in policy.exceptions:
                            approval = approval_index.get(exception.approval_id)
                            if (
                                approval
                                and approval.issue_id == issue.issue_id
                                and approval.rule_id
                                == issue.rule_id
                                == exception.rule_id
                                and approval.approver == exception.approver
                                and exception.target_id == policy.target_id
                                and exception.starts_at <= time < exception.expires_at
                                and path
                                and not PurePosixPath(path).is_absolute()
                                and ".." not in PurePosixPath(path).parts
                                and not any(
                                    character in path for character in ("\\", ":", "\0")
                                )
                                and any(
                                    fnmatchcase(path, pattern)
                                    for pattern in exception.scope
                                )
                            ):
                                waivers.add(approval.approval_id)
                                valid = True
                    if not valid:
                        gaps.add("waiver_approval_invalid_expired_or_forbidden")
                        references.add(issue.issue_id)
                    continue
                if issue.status in TERMINAL or issue.remediation_state:
                    if change_index[issue.issue_id] and all(
                        change_index[issue.issue_id]
                    ):
                        continue
                    gaps.add("remediation_not_verified_on_release_candidate")
                    references.add(issue.issue_id)
                    continue
                if is_blocker:
                    references.add(issue.issue_id)
                    if (issue.observation_status or issue.status) == "CONFIRMED":
                        failures.add("confirmed_nonconforming_issue")
                    else:
                        gaps.add("blocking_issue_needs_confirmation")
            relevant_checks = requirements.get(gate, set())
            for check_id in sorted(relevant_checks):
                candidates = after[check_id]
                evidence_ids.update(item.evidence_id for item in candidates)
                if any(item.result == "FAIL" for item in candidates):
                    failures.add(f"verification_failed:{check_id}")
                elif len(candidates) != 1 or candidates[0].evidence_id not in passed:
                    gaps.add(f"verification_evidence_missing:{check_id}")
                if verification is not None and any(
                    comparison.check_id == check_id
                    and comparison.after_evidence_id in evidence_ids
                    and comparison.reason == "baseline_test_cases_missing_after_change"
                    for comparison in verification.comparisons
                ):
                    gaps.add(f"baseline_test_coverage_missing:{check_id}")
            passed_reviews = [item for item in valid_reviews if item.decision == "PASS"]
            rules_proven = {rule for item in passed_reviews for rule in item.rule_ids}
            for rule_id in blocking_rules[gate] - rules_proven:
                gaps.add(f"blocking_policy_rule_unverified:{rule_id}")
            skip = (
                gate in ALLOW_INAPPLICABLE
                and bool(valid_reviews)
                and all(item.decision == "NOT_APPLICABLE" for item in valid_reviews)
                and not blocking_rules[gate]
                and not failures
                and not gaps
                and not relevant_checks
            )
            if not skip:
                if not bindings:
                    gaps.add("candidate_evidence_binding_missing")
                if verification is None:
                    gaps.add("verification_report_missing_or_incompatible")
                if not profile.scan_complete:
                    gaps.add("repository_profile_incomplete")
                if unbound_change:
                    gaps.add("change_registry_has_unbound_records")
                if gate == "tests" and unverified_change:
                    gaps.add("change_registry_has_unverified_records")
                if (gate in MANUAL or not relevant_checks) and not passed_reviews:
                    gaps.add("explicit_review_evidence_missing")
            status: ReleaseStatus | None = (
                None
                if skip
                else ("FAIL" if failures else "BLOCKED" if gaps else "PASS")
            )
            gates.append(
                GateResult(
                    gate=gate,
                    applicable=not skip,
                    result=status,
                    reasons=tuple(sorted(failures | gaps))
                    if not skip
                    else ("reviewed_not_applicable",),
                    issue_ids=tuple(sorted(references)),
                    review_ids=tuple(sorted(item.review_id for item in valid_reviews)),
                    evidence_ids=tuple(sorted(evidence_ids)),
                    waiver_ids=tuple(sorted(waivers)),
                )
            )
        result: ReleaseStatus = (
            "FAIL"
            if any(gate.result == "FAIL" for gate in gates)
            else "BLOCKED"
            if any(gate.result == "BLOCKED" for gate in gates)
            else "PASS"
        )
        return ReleaseReadiness(
            snapshot_id=snapshot_id,
            policy_bundle_id=policy.bundle_id,
            assessed_at=time.astimezone(UTC),
            result=result,
            gates=tuple(gates),
        )

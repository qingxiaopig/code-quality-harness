from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.plan import ArtifactEvidence
from code_quality_harness.domain.policy import PolicyException
from code_quality_harness.domain.profile import ProfileRequest
from code_quality_harness.domain.release import (
    GateReview,
    ReleaseChanges,
    ReleaseIssue,
    ReleaseIssues,
    ReleaseReviews,
    ReviewArtifact,
    WaiverApproval,
)
from code_quality_harness.domain.verification import (
    VerificationEvidence,
    VerificationReport,
)
from code_quality_harness.gateway.verification_tools import CATALOG
from code_quality_harness.policy.resolver import resolve
from code_quality_harness.skills.release_readiness import (
    GATES,
    ReleaseReadinessChecker,
    classify,
)
from code_quality_harness.skills.repository_profiler import RepositoryProfiler
from code_quality_harness.workflow.release import (
    record_gate_review,
    release_from_artifacts,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 25, tzinfo=UTC)
HASH = "a" * 64
HASHES = {
    key: HASH for key in ("profile", "policy", "issues", "changes", "verification")
}


def fixture(tmp_path: Path):
    profile = RepositoryProfiler().execute(ProfileRequest(repository_path=tmp_path))
    policy = resolve([ROOT / "policies/common/baseline.yaml"], target_id="fixture")
    artifact = ReviewArtifact(path="approved.json", sha256=HASH)
    reviews = ReleaseReviews(
        snapshot_id=HASH,
        policy_bundle_id=policy.bundle_id,
        input_sha256=HASHES,
        reviews=tuple(
            GateReview(
                review_id=gate,
                gate=gate,
                reviewer="human-reviewer",
                decision="PASS",
                reason="test fixture",
                reviewed_at=NOW - timedelta(days=1),
                expires_at=NOW + timedelta(days=1),
                artifacts=(artifact,),
                rule_ids=tuple(
                    rule.rule_id
                    for rule in policy.rules
                    if classify(rule.rule_id, rule.category, rule.name) == gate
                ),
            )
            for gate in GATES
        ),
    )
    verification = VerificationReport(
        evidence=tuple(
            VerificationEvidence(
                evidence_id=key,
                stage="AFTER",
                check_id=key,
                tool_name=CATALOG[key].tool,
                tool_version="1.0.0",
                command=CATALOG[key].command,
                category=CATALOG[key].category,
                exit_code=0,
                start_time=NOW,
                duration_ms=10,
                result="PASS",
                artifact_path=key + ".json",
            )
            for key in ("gitleaks", "semgrep")
        ),
        comparisons=(),
    )
    return profile, policy, reviews, verification, artifact


def test_no_findings_lack_of_evidence_blocks(tmp_path: Path) -> None:
    profile, policy, _, verification, _ = fixture(tmp_path)
    result = ReleaseReadinessChecker().execute(
        profile=profile,
        policy=policy,
        issues=ReleaseIssues(policy_bundle_id=policy.bundle_id, issues=[]),
        changes=ReleaseChanges(changes=[]),
        verification=verification,
        snapshot_id=HASH,
        input_sha256=HASHES,
        now=NOW,
    )
    assert result.result == "BLOCKED" and all(
        g.result == "BLOCKED" for g in result.gates
    )


def test_explicit_evidence_pass_and_confirmed_failure(tmp_path: Path) -> None:
    profile, policy, reviews, verification, _ = fixture(tmp_path)
    checker = ReleaseReadinessChecker()
    args = dict(
        profile=profile,
        policy=policy,
        changes=ReleaseChanges(changes=[]),
        verification=verification,
        snapshot_id=HASH,
        input_sha256=HASHES,
        now=NOW,
        reviews=reviews,
        review_artifact_ok=lambda _p, _h: True,
        verification_artifact_ok=lambda _e: True,
    )
    empty = ReleaseIssues(policy_bundle_id=policy.bundle_id, issues=[])
    assert checker.execute(issues=empty, **args).result == "PASS"
    args["verification_artifact_ok"] = lambda _e: False
    assert checker.execute(issues=empty, **args).result == "BLOCKED"
    missing = ReleaseIssue(
        issue_id="license",
        rule_id="LICENSE-MISSING",
        status="CONFIRMED",
        evidence=[ArtifactEvidence(tool="scanner")],
    )
    failed = checker.execute(
        issues=empty.model_copy(update={"issues": [missing]}), **args
    )
    assert failed.result == "FAIL"
    assert failed.gates[0].issue_ids == ("license",)


def test_waivers_require_active_matching_approval_and_never_protect_secrets(
    tmp_path: Path,
) -> None:
    profile, policy, reviews, verification, artifact = fixture(tmp_path)
    exception = PolicyException(
        exception_id="exception",
        rule_id="CFG-001",
        target_id="fixture",
        scope=["src/*"],
        reason="test",
        approver="reviewer",
        approval_id="approval",
        starts_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
    )
    policy = policy.model_copy(update={"exceptions": [exception]})
    approval = WaiverApproval(
        approval_id="approval",
        issue_id="waived",
        rule_id="CFG-001",
        approver="reviewer",
        reason="manual",
        starts_at=exception.starts_at,
        expires_at=exception.expires_at,
        artifact=artifact,
    )
    reviews = reviews.model_copy(update={"waivers": (approval,)})
    item = ReleaseIssue(
        issue_id="waived",
        rule_id="CFG-001",
        blocking=True,
        status="WAIVED",
        path="src/a.py",
        evidence=[ArtifactEvidence(tool="scanner")],
    )

    def run(issue, assessment_time):
        return ReleaseReadinessChecker().execute(
            profile=profile,
            policy=policy,
            issues=ReleaseIssues(policy_bundle_id=policy.bundle_id, issues=[issue]),
            changes=ReleaseChanges(changes=[]),
            verification=verification,
            snapshot_id=HASH,
            input_sha256=HASHES,
            reviews=reviews,
            now=assessment_time,
            review_artifact_ok=lambda _p, _h: True,
            verification_artifact_ok=lambda _e: True,
        )

    assert run(item, NOW).result == "PASS"
    assert run(item, exception.expires_at).result == "BLOCKED"
    assert run(item.model_copy(update={"rule_id": "SEC-001"}), NOW).result == "BLOCKED"


def test_writes_reports_and_blocks_legacy_verification(tmp_path: Path) -> None:
    profile, policy, _, _, _ = fixture(tmp_path)
    objects = {
        "profile": profile,
        "policy": policy,
        "issues": ReleaseIssues(policy_bundle_id=policy.bundle_id, issues=[]),
        "changes": ReleaseChanges(changes=[]),
    }
    paths = {}
    for key, value in objects.items():
        path = tmp_path / (key + ".json")
        path.write_text(value.model_dump_json(), encoding="utf-8")
        paths[key] = path
    old = tmp_path / "verification.json"
    old.write_text('{"evidence": []}', encoding="utf-8")
    report = release_from_artifacts(
        **paths, verification=old, snapshot_id=HASH, output_dir=tmp_path / "out"
    )
    assert report.result == "BLOCKED"
    assert all(
        (tmp_path / "out" / f"release_readiness.{ext}").is_file()
        for ext in ("md", "json")
    )


def _write_inputs(tmp_path: Path, policy) -> dict[str, Path]:
    profile = RepositoryProfiler().execute(ProfileRequest(repository_path=tmp_path))
    objects = {
        "profile": profile,
        "policy": policy,
        "issues": ReleaseIssues(policy_bundle_id=policy.bundle_id, issues=[]),
        "changes": ReleaseChanges(changes=[]),
        "verification": VerificationReport(evidence=(), comparisons=()),
    }
    paths = {}
    for key, value in objects.items():
        path = tmp_path / f"{key}.json"
        path.write_text(value.model_dump_json(), encoding="utf-8")
        paths[key] = path
    return paths


def test_record_gate_review_reassesses_with_digest_verified_evidence(
    tmp_path: Path,
) -> None:
    _, policy, _, _, _ = fixture(tmp_path)
    inputs = _write_inputs(tmp_path, policy)
    license_file = tmp_path / "LICENSE"
    license_file.write_text("Apache License\nVersion 2.0\n", encoding="utf-8")
    reviews_dir = tmp_path / "reviews"
    reviews_file = record_gate_review(
        inputs=inputs,
        snapshot_id=HASH,
        policy_bundle_id=policy.bundle_id,
        reviews_dir=reviews_dir,
        gate="license_ip",
        reviewer="owner",
        decision="PASS",
        reason="Repository ships the Apache License 2.0 text",
        evidence=(license_file,),
        rule_ids=("LIC-001", "LIC-002"),
    )
    stored = ReleaseReviews.model_validate_json(reviews_file.read_bytes())
    assert stored.snapshot_id == HASH
    assert set(stored.input_sha256) == set(HASHES)
    assert len(stored.reviews) == 1
    review = stored.reviews[0]
    assert review.gate == "license_ip"
    assert review.rule_ids == ("LIC-001", "LIC-002")
    assert review.artifacts[0].path == "evidence/LICENSE"
    assert (reviews_dir / "evidence" / "LICENSE").is_file()

    report = release_from_artifacts(
        **inputs,
        snapshot_id=HASH,
        output_dir=tmp_path / "out",
        reviews=reviews_file,
    )
    license_gate = next(gate for gate in report.gates if gate.gate == "license_ip")
    assert license_gate.result == "PASS"
    assert license_gate.review_ids == (review.review_id,)


def test_record_gate_review_rejects_rebinding_and_unavailable_evidence(
    tmp_path: Path,
) -> None:
    _, policy, _, _, _ = fixture(tmp_path)
    inputs = _write_inputs(tmp_path, policy)
    evidence = tmp_path / "notice.txt"
    evidence.write_text("third party notices\n", encoding="utf-8")
    reviews_dir = tmp_path / "reviews"
    record_gate_review(
        inputs=inputs,
        snapshot_id=HASH,
        policy_bundle_id=policy.bundle_id,
        reviews_dir=reviews_dir,
        gate="license_ip",
        reviewer="owner",
        decision="PASS",
        reason="ok",
        evidence=(evidence,),
        rule_ids=("LIC-001", "LIC-002"),
    )
    # Touching any release input invalidates the existing review binding.
    with inputs["changes"].open("a", encoding="utf-8") as stream:
        stream.write("\n")
    with pytest.raises(ConfigurationError):
        record_gate_review(
            inputs=inputs,
            snapshot_id=HASH,
            policy_bundle_id=policy.bundle_id,
            reviews_dir=reviews_dir,
            gate="secret_exposure",
            reviewer="owner",
            decision="PASS",
            reason="ok",
            evidence=(evidence,),
            rule_ids=("SEC-001",),
        )
    # A review must attach at least one real, readable evidence file.
    with pytest.raises(ConfigurationError):
        record_gate_review(
            inputs=inputs,
            snapshot_id=HASH,
            policy_bundle_id=policy.bundle_id,
            reviews_dir=tmp_path / "reviews2",
            gate="secret_exposure",
            reviewer="owner",
            decision="PASS",
            reason="ok",
            evidence=(tmp_path / "missing.json",),
            rule_ids=("SEC-001",),
        )

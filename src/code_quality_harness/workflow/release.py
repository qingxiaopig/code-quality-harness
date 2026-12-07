import hashlib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Literal
from uuid import uuid4

from pydantic import ValidationError

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.domain.release import (
    GateId,
    GateReview,
    ReleaseChanges,
    ReleaseIssues,
    ReleaseReadiness,
    ReleaseReviews,
    ReviewArtifact,
)
from code_quality_harness.domain.verification import (
    VerificationReport,
)
from code_quality_harness.gateway.evidence_artifacts import (
    artifact_bytes,
    execution_artifact_matches,
    read_bounded,
)
from code_quality_harness.skills.release_readiness import ReleaseReadinessChecker

REVIEW_INPUT_KEYS = frozenset({"profile", "policy", "issues", "changes", "verification"})


def record_gate_review(
    *,
    inputs: dict[str, Path],
    snapshot_id: str,
    policy_bundle_id: str,
    reviews_dir: Path,
    gate: GateId,
    reviewer: str,
    decision: Literal["PASS", "FAIL", "NOT_APPLICABLE"],
    reason: str,
    evidence: tuple[Path, ...],
    rule_ids: tuple[str, ...] = (),
    ttl: timedelta = timedelta(days=30),
    now: datetime | None = None,
) -> Path:
    """Record one non-interactive gate review bound to release artifacts.

    The review is stored only when the candidate bindings (snapshot, policy
    bundle and the exact SHA-256 of every release input) match the run's
    artifacts. Evidence files are copied into the reviews directory so a later
    release assessment can verify them by digest.
    """
    if set(inputs) != REVIEW_INPUT_KEYS:
        raise ConfigurationError(
            "Release reviews must bind to all five release inputs"
        )
    time = datetime.now(UTC) if now is None else now
    if time.utcoffset() is None:
        raise ConfigurationError("Review requires a timezone-aware timestamp")
    hashes = {
        key: hashlib.sha256(read_bounded(path)).hexdigest()
        for key, path in inputs.items()
    }
    reviews_dir.mkdir(parents=True, exist_ok=True)
    reviews_file = reviews_dir / "release_reviews.json"
    existing: ReleaseReviews | None = None
    if reviews_file.exists():
        existing = ReleaseReviews.model_validate_json(read_bounded(reviews_file))
        if (
            existing.snapshot_id != snapshot_id
            or existing.policy_bundle_id != policy_bundle_id
            or existing.input_sha256 != hashes
        ):
            raise ConfigurationError(
                "Existing release reviews do not bind to these release artifacts"
            )
    existing_ids = {item.review_id for item in existing.reviews} if existing else set()
    review_id = f"review-{gate}-{uuid4().hex[:8]}"
    while review_id in existing_ids:
        review_id = f"review-{gate}-{uuid4().hex[:8]}"
    evidence_dir = reviews_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    artifacts = []
    for source in evidence:
        if not source.is_file():
            raise ConfigurationError("Review evidence file is unavailable")
        name = PurePosixPath(source.name).name
        if (
            not name
            or name in {".", ".."}
            or any(invalid in name for invalid in ("\\", ":", "\0"))
        ):
            raise ConfigurationError("Review evidence file name is unsafe")
        target = evidence_dir / name
        if target.exists():
            raise ConfigurationError("Review evidence file name collides")
        payload = read_bounded(source)
        target.write_bytes(payload)
        artifacts.append(
            ReviewArtifact(
                path=f"evidence/{name}",
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    review = GateReview(
        review_id=review_id,
        gate=gate,
        reviewer=reviewer,
        decision=decision,
        reason=reason,
        reviewed_at=time,
        expires_at=time + ttl,
        artifacts=tuple(artifacts),
        rule_ids=tuple(sorted(rule_ids)),
    )
    updated = ReleaseReviews(
        snapshot_id=snapshot_id,
        policy_bundle_id=policy_bundle_id,
        input_sha256=hashes,
        reviews=(existing.reviews + (review,)) if existing else (review,),
        waivers=existing.waivers if existing else (),
    )
    reviews_file.write_text(updated.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return reviews_file


def render_markdown(report: ReleaseReadiness) -> str:
    rows = [
        "# Release Readiness",
        "",
        f"**{report.result}**",
        "",
        f"Candidate snapshot SHA-256 `{report.snapshot_id}`.",
        f"Policy bundle `{report.policy_bundle_id}`.",
        "",
        "| Gate | Result | Evidence gaps or failures |",
        "| --- | --- | --- |",
    ]
    for gate in report.gates:
        reasons = ", ".join(gate.reasons) or "—"
        rows.append(f"| {gate.gate} | {gate.result or 'NOT_APPLICABLE'} | {reasons} |")
    rows += [
        "",
        "Issue, review, waiver and execution evidence IDs are recorded in [release_readiness.json](release_readiness.json).",
    ]
    return "\n".join(rows) + "\n"


def release_from_artifacts(
    *,
    profile: Path,
    policy: Path,
    issues: Path,
    changes: Path,
    verification: Path,
    snapshot_id: str,
    output_dir: Path,
    reviews: Path | None = None,
) -> ReleaseReadiness:
    if re.fullmatch(r"[a-f0-9]{64}", snapshot_id) is None:
        raise ConfigurationError("A release candidate SHA-256 is required")
    paths = {
        "profile": profile,
        "policy": policy,
        "issues": issues,
        "changes": changes,
        "verification": verification,
    }
    raw = {key: read_bounded(path) for key, path in paths.items()}
    hashes = {key: hashlib.sha256(value).hexdigest() for key, value in raw.items()}
    verification = verification.resolve()
    review_dir = reviews.resolve().parent if reviews is not None else None
    try:
        report = VerificationReport.model_validate_json(raw["verification"])
    except ValidationError:
        report = None

    def valid_review(path: str, digest: str) -> bool:
        if review_dir is None:
            return False
        try:
            return (
                hashlib.sha256(artifact_bytes(review_dir, path)).hexdigest() == digest
            )
        except ConfigurationError:
            return False

    result = ReleaseReadinessChecker().execute(
        profile=RepositoryProfile.model_validate_json(raw["profile"]),
        policy=PolicyBundle.model_validate_json(raw["policy"]),
        issues=ReleaseIssues.model_validate_json(raw["issues"]),
        changes=ReleaseChanges.model_validate_json(raw["changes"]),
        verification=report,
        snapshot_id=snapshot_id,
        input_sha256=hashes,
        reviews=ReleaseReviews.model_validate_json(read_bounded(reviews))
        if reviews is not None
        else None,
        review_artifact_ok=valid_review,
        verification_artifact_ok=lambda row: execution_artifact_matches(
            verification, row
        ),
    )
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        if any(
            (output_dir / name).exists()
            for name in ("release_readiness.json", "release_readiness.md")
        ):
            raise ConfigurationError("Release report already exists")
        with (output_dir / "release_readiness.json").open(
            "x", encoding="utf-8"
        ) as stream:
            stream.write(result.model_dump_json(indent=2) + "\n")
        with (output_dir / "release_readiness.md").open(
            "x", encoding="utf-8"
        ) as stream:
            stream.write(render_markdown(result))
    except OSError:
        raise ConfigurationError("Release report could not be stored") from None
    return result

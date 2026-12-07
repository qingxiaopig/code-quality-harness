import hashlib
from pathlib import Path

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.plan import IssueArtifact, RefactoringPlan
from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.domain.profile import RepositoryProfile
from code_quality_harness.skills.refactoring_planner import RefactoringPlanner

MAX_ARTIFACT_BYTES = 32 * 1024 * 1024


def plan_from_artifacts(
    profile_path: Path, policy_path: Path, issues_path: Path
) -> RefactoringPlan:
    artifacts = {}
    for key, path in (
        ("repository_profile", profile_path),
        ("policy_bundle", policy_path),
        ("issues", issues_path),
    ):
        try:
            with path.open("rb") as stream:
                data = stream.read(MAX_ARTIFACT_BYTES + 1)
        except OSError:
            raise ConfigurationError(f"Cannot read {key} artifact") from None
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ConfigurationError(f"{key} artifact exceeds the size limit")
        artifacts[key] = data
    return RefactoringPlanner().execute(
        RepositoryProfile.model_validate_json(artifacts["repository_profile"]),
        PolicyBundle.model_validate_json(artifacts["policy_bundle"]),
        IssueArtifact.model_validate_json(artifacts["issues"]),
        input_sha256={
            key: hashlib.sha256(data).hexdigest() for key, data in artifacts.items()
        },
    )

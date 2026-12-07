from pathlib import Path, PurePosixPath

from pydantic import ValidationError

from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.verification import VerificationEvidence

MAX_BYTES = 32 * 1024 * 1024


def read_bounded(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            value = stream.read(MAX_BYTES + 1)
    except OSError:
        raise ConfigurationError("Release input artifact is unreadable") from None
    if len(value) > MAX_BYTES:
        raise ConfigurationError("Release input artifact exceeds the size limit")
    return value


def artifact_bytes(directory: Path, location: str) -> bytes:
    path = PurePosixPath(location)
    if (
        not path.parts
        or path.is_absolute()
        or ".." in path.parts
        or any(invalid in location for invalid in ("\\", ":", "\0"))
    ):
        raise ConfigurationError("Invalid evidence artifact path")
    candidate = directory.joinpath(*path.parts)
    try:
        if candidate.resolve(strict=True) != candidate or not candidate.is_file():
            raise ConfigurationError(
                "Evidence artifacts must be local files without redirection"
            )
    except (OSError, RuntimeError):
        raise ConfigurationError("Evidence artifact is unavailable") from None
    return read_bounded(candidate)


def execution_artifact_matches(
    report_path: Path, evidence: VerificationEvidence
) -> bool:
    try:
        return (
            VerificationEvidence.model_validate_json(
                artifact_bytes(report_path.parent, evidence.artifact_path)
            )
            == evidence
        )
    except (ConfigurationError, ValidationError):
        return False

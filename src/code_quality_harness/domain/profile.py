from pathlib import Path

from pydantic import Field, field_validator

from code_quality_harness.domain.models import Contract


class ProfileRequest(Contract):
    repository_path: Path
    include_languages: list[str] = Field(default_factory=list)
    exclude_dirs: list[str] = Field(default_factory=list)
    max_depth: int = Field(default=20, ge=0)

    @field_validator("repository_path")
    @classmethod
    def absolute_path(cls, path: Path) -> Path:
        if not path.is_absolute():
            raise ValueError("An absolute repository path is required")
        return path


class ModuleProfile(Contract):
    path: str
    ecosystem: str
    manifest: str
    name: str | None = None


class ModuleEdge(Contract):
    source: str
    target: str
    ecosystem: str
    relation: str


class ServiceCandidate(Contract):
    path: str
    line: int
    key: str


class CommandCandidate(Contract):
    directory: str
    purpose: str
    argv: list[str]


class ScanGap(Contract):
    path: str
    reason: str


class GitProfile(Contract):
    branch: str | None
    commit: str | None
    dirty: bool | None
    status_counts: dict[str, int]


class RepositoryProfile(Contract):
    file_count: int
    file_types: dict[str, int]
    languages: dict[str, int]
    build_systems: list[str]
    modules: list[ModuleProfile]
    multi_module: bool
    module_dependencies: list[ModuleEdge]
    build_files: list[str]
    test_files: list[str]
    config_files: list[str]
    dependency_files: list[str]
    entrypoints: list[str]
    service_candidates: list[ServiceCandidate]
    command_candidates: list[CommandCandidate]
    git: GitProfile
    scan_complete: bool
    gaps: list[ScanGap]

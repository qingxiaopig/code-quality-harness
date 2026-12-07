from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import Field

from code_quality_harness.domain.models import Contract
from code_quality_harness.domain.profile import ProfileRequest
from code_quality_harness.domain.semantic import SemanticReport

AuditStatus = Literal[
    "COMPLETED",
    "PARTIAL",
    "MISSING",
    "BLOCKED",
    "NOT_APPLICABLE",
    "ERROR",
    "TIMEOUT",
    "CANCELLED",
]


class StaticCheckOptions(Contract):
    configuration_aliases: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    optional_environment: frozenset[str] = frozenset()
    environment_conditions: dict[str, str] = Field(default_factory=dict)
    python_dependency_aliases: dict[str, str] = Field(default_factory=dict)
    externally_managed_imports: frozenset[str] = frozenset()


class AuditRequest(ProfileRequest):
    timeout_seconds: float = Field(default=30, gt=0, le=600)
    advisory_file: Path | None = None
    static_checks: StaticCheckOptions = Field(default_factory=StaticCheckOptions)


class Finding(Contract):
    scanner: str
    rule_id: str
    path: str | None = None
    line: int | None = Field(default=None, ge=1)
    related_path: str | None = None
    related_line: int | None = Field(default=None, ge=1)
    summary: str


class AuditRun(Contract):
    scanner: str
    tool_version: str | None = None
    invocation_sha256: str | None = None
    exit_code: int | None = None
    started_at: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    status: AuditStatus
    reason: str | None = None
    findings: list[Finding] = Field(default_factory=list)


class AuditReport(Contract):
    runs: list[AuditRun]
    input_gaps: dict[str, str]
    languages: list[str]
    semantic: SemanticReport | None = None


@dataclass(frozen=True)
class AuditInput:
    paths: frozenset[str]
    texts: dict[str, str]
    languages: frozenset[str]
    gaps: dict[str, str]

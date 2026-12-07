from datetime import datetime
from typing import Literal

from pydantic import Field

from code_quality_harness.domain.models import Contract

Stage = Literal["BASELINE", "AFTER"]
Result = Literal["PASS", "FAIL", "BLOCKED", "ERROR", "TIMEOUT"]
Category = Literal["build", "unit", "static", "security", "license", "regression"]


class VerificationFinding(Contract):
    rule_id: str
    path: str | None = None
    line: int | None = Field(default=None, ge=1)


class VerificationEvidence(Contract):
    evidence_id: str
    stage: Stage
    check_id: str
    category: Category
    tool_name: str
    tool_version: str | None = None
    command: tuple[str, ...]
    exit_code: int | None = None
    start_time: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    result: Result
    artifact_path: str
    reason: str | None = None
    observed_tests: int | None = None
    observed_test_ids: tuple[str, ...] = ()
    findings: tuple[VerificationFinding, ...] = ()


class FindingDelta(Contract):
    rule_id: str
    path: str | None = None
    count: int = Field(ge=1)


class Comparison(Contract):
    check_id: str
    category: Category
    baseline_evidence_id: str
    after_evidence_id: str
    baseline_result: Result
    after_result: Result
    comparable: bool
    reason: str | None = None
    introduced: tuple[FindingDelta, ...] = ()
    resolved: tuple[FindingDelta, ...] = ()


class VerificationReport(Contract):
    evidence: tuple[VerificationEvidence, ...]
    comparisons: tuple[Comparison, ...]

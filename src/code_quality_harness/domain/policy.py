from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from code_quality_harness.domain.models import Contract, Digest, Identifier

Text = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
RuleId = Annotated[
    str, StringConstraints(pattern=r"^[A-Z]{3}-[A-Z0-9][A-Z0-9-]{0,63}$")
]
Version = Annotated[
    str,
    StringConstraints(pattern=r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"),
]
Category = Literal[
    "LIC",
    "SEC",
    "PRI",
    "GEN",
    "CFG",
    "ARC",
    "NAM",
    "QUA",
    "DEP",
    "TST",
    "DOC",
    "REL",
    "ERR",
    "PERF",
    "RMV",
    "BND",
]
Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Layer(StrEnum):
    COMMON = "common"
    LANGUAGE = "language"
    FRAMEWORK = "framework"
    REPOSITORY = "repository"
    PROJECT_OVERRIDE = "project_override"


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    rule_id: RuleId
    name: Text
    category: Category
    severity: Severity
    blocking: bool
    description: Text
    scope: list[Text]
    check_method: Text
    tool: Text
    auto_fix: Text
    remediation: Text
    verification: Text
    references: list[Text]
    enabled: bool = True
    waivable: bool = False


class RuleInheritance(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    rule_id: RuleId
    extends: RuleId
    overrides: dict[str, object] = Field(default_factory=dict)


class PolicyException(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    exception_id: Identifier
    rule_id: RuleId
    target_id: Identifier
    scope: list[Text] = Field(min_length=1)
    reason: Text
    approver: Identifier
    approval_id: Identifier
    starts_at: AwareDatetime
    expires_at: AwareDatetime


class PolicyDocument(Contract):
    model_config = ConfigDict(
        json_schema_extra={"$schema": "https://json-schema.org/draft/2020-12/schema"}
    )
    schema_version: Literal["1"]
    policy_id: Identifier
    version: Version
    layer: Layer
    target_id: Identifier | None = None
    rules: list[Rule | RuleInheritance]
    exceptions: list[PolicyException] = Field(default_factory=list)


class PolicySource(Contract):
    policy_id: Identifier
    version: Version
    layer: Layer
    sha256: Digest
    location: str


class RuleOrigin(Contract):
    source: PolicySource
    rule_id: RuleId
    inherited_from: RuleId | None = None


class PolicyBundle(Contract):
    bundle_id: Digest
    target_id: str | None
    resolved_at: datetime
    sources: list[PolicySource]
    rules: list[Rule]
    provenance: dict[str, list[RuleOrigin]]
    exceptions: list[PolicyException]

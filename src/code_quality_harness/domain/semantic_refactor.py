from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field

from code_quality_harness.domain.models import Contract, Digest


class Strategy(StrEnum):
    SPLIT_FUNCTION = "split_function"
    SEPARATE_MODULE = "separate_module"
    ABSTRACT_CUSTOMIZATION = "abstract_customization"
    ADAPTER = "adapter"
    PLUGIN = "plugin"
    ABSTRACT_INTERFACE = "abstract_interface"
    NORMALIZE_EXCEPTIONS = "normalize_exceptions"
    NORMALIZE_LOGGING = "normalize_logging"
    DEDUPLICATE = "deduplicate"


Impact = Literal["CORE_ALGORITHM", "PUBLIC_API", "DATABASE_SCHEMA", "BUSINESS_BEHAVIOR"]


class CallSite(Contract):
    path: str
    caller: str
    callee: str
    line: int = Field(ge=1)
    target_path: str | None = None
    target_line: int | None = Field(default=None, ge=1)


class SemanticChangePlan(Contract):
    task_id: str
    strategy: Strategy
    issue_ids: tuple[str, ...]
    baseline_commit: str
    file_sha256: dict[str, Digest | None]
    editable_paths: tuple[str, ...]
    call_chain: tuple[CallSite, ...]
    coverage_notes: tuple[str, ...]
    steps: tuple[str, ...]
    verification_ids: tuple[str, ...] = Field(min_length=1)


class SemanticDraft(Contract):
    rationale: str = Field(min_length=1, max_length=2000)
    replacements: dict[str, str] = Field(min_length=1)
    declared_impacts: frozenset[Impact] = frozenset()


class SemanticProposal(Contract):
    proposal_id: Digest
    plan: SemanticChangePlan
    patch_id: Digest
    changed_paths: tuple[str, ...]
    impacts: tuple[Impact, ...]
    rationale: str


class SemanticApproval(Contract):
    proposal_id: Digest
    patch_id: Digest
    baseline_commit: str
    actor: str = Field(min_length=1)
    workspace_id: str = Field(min_length=1)
    allowed_paths: frozenset[str] = Field(min_length=1)
    confirmed_impacts: frozenset[Impact] = frozenset()
    verification_ids: tuple[str, ...] = Field(min_length=1)


class LocalCheckEvidence(Contract):
    check_id: str
    command_sha256: Digest
    exit_code: int
    started_at: datetime
    duration_ms: int = Field(ge=0)
    observed_cases: int = Field(ge=0)
    behavior_sha256: Digest | None = None


class SemanticExecution(Contract):
    patch_id: Digest
    status: Literal["APPLIED", "BASELINE_FAILED", "ROLLED_BACK", "RECOVERY_REQUIRED"]
    before: tuple[LocalCheckEvidence, ...] = ()
    after: tuple[LocalCheckEvidence, ...] = ()
    reason: str | None = None

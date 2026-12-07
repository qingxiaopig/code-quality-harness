from collections.abc import Collection, Mapping, Sequence
from pathlib import Path

from code_quality_harness.domain.policy import PolicyBundle
from code_quality_harness.policy.resolver import resolve


class PolicyRuleLoader:
    def execute(
        self,
        trusted_sources: Sequence[Path],
        *,
        target_id: str | None = None,
        version_pins: Mapping[str, str] | None = None,
        approved_override_hashes: Collection[str] = (),
        approved_exception_ids: Collection[str] = (),
    ) -> PolicyBundle:
        return resolve(
            trusted_sources,
            target_id=target_id,
            version_pins=version_pins,
            approved_override_hashes=approved_override_hashes,
            approved_exception_ids=approved_exception_ids,
        )

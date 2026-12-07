"""Fixed, read-only scanner entry points. Policy metadata is never executable."""

from types import MappingProxyType

from code_quality_harness.adapters.configuration_consistency import (
    ConfigurationConsistencyChecker,
)
from code_quality_harness.adapters.dependency_completeness import (
    DependencyCompletenessChecker,
)

STATIC_CHECKS = MappingProxyType(
    {
        "configuration-consistency": ConfigurationConsistencyChecker().scan,
        "dependency-completeness": DependencyCompletenessChecker().scan,
    }
)

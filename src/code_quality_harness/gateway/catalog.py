from code_quality_harness.domain.errors import PermissionDenied
from code_quality_harness.domain.models import (
    Capability,
    CapabilityContext,
    ToolRequest,
)


def authorize(request: ToolRequest, context: CapabilityContext) -> None:
    read_stages = {
        ("AUDIT", "PROFILING"),
        ("AUDIT", "AUDITING"),
        ("REFACTOR", "APPLYING"),
        ("VERIFICATION", "VERIFYING"),
    }
    if (
        request.tool_id != "file.sha256"
        or request.resource_id != context.resource_id
        or Capability.READ not in context.grants
        or (context.role, context.stage) not in read_stages
    ):
        raise PermissionDenied("Tool action is outside the granted capability")

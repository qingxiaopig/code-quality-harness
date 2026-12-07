import hashlib
from datetime import UTC, datetime
from pathlib import PurePosixPath
from time import monotonic
from uuid import uuid4

from code_quality_harness.domain.errors import PermissionDenied, ToolError
from code_quality_harness.domain.models import CapabilityContext, ToolRequest, ToolRun
from code_quality_harness.gateway.catalog import authorize


class ToolGateway:
    def __init__(self, max_read_bytes: int) -> None:
        self.max_read_bytes = max_read_bytes

    def dispatch(self, request: ToolRequest, context: CapabilityContext) -> ToolRun:
        """Read a bounded file in a private, immutable, controller-owned snapshot."""
        authorize(request, context)
        relative = PurePosixPath(request.relative_path)
        if (
            relative.is_absolute()
            or not relative.parts
            or "\\" in request.relative_path
            or ":" in request.relative_path
            or "\0" in request.relative_path
            or ".." in relative.parts
        ):
            raise PermissionDenied("Invalid snapshot path")
        started_at = datetime.now(UTC)
        start = monotonic()
        try:
            root = context.root.resolve(strict=True)
            candidate = root.joinpath(*relative.parts)
            path = candidate.resolve(strict=True)
            if not path.is_relative_to(root) or path != candidate:
                raise PermissionDenied("Snapshot path uses redirection")
            if not path.is_file() or path.stat().st_nlink != 1:
                raise PermissionDenied("Snapshot path is not a private regular file")
            with path.open("rb") as source:
                data = source.read(self.max_read_bytes + 1)
        except (OSError, RuntimeError, ValueError):
            raise ToolError("Could not read snapshot file") from None
        if len(data) > self.max_read_bytes:
            raise ToolError("Snapshot file exceeds the read limit")
        return ToolRun(
            run_id=uuid4().hex,
            tool_id=request.tool_id,
            resource_id=request.resource_id,
            started_at=started_at,
            duration_ms=int((monotonic() - start) * 1000),
            sha256=hashlib.sha256(data).hexdigest(),
            size_bytes=len(data),
        )

from collections.abc import Callable

from code_quality_harness.domain.control import (
    VerificationAgentRequest,
    VerificationAgentResult,
)
from code_quality_harness.skills.test_security_runner import TestSecurityRunner


class VerificationAgent:
    def __init__(self, runner: TestSecurityRunner) -> None:
        self.runner = runner

    def execute(
        self,
        request: VerificationAgentRequest,
        *,
        checkpoint: Callable[[], None] | None = None,
    ) -> VerificationAgentResult:
        report = self.runner.execute(
            request.baseline,
            request.after,
            request.output,
            check_ids=request.check_ids,
            timeout_seconds=request.timeout_seconds,
            select_rules=request.select_rules,
            scope_paths=request.scope_paths,
            checkpoint=checkpoint,
        )
        return VerificationAgentResult(output=request.output.resolve(), report=report)

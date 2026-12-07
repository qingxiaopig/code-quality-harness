from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from uuid import uuid4
from xml.etree.ElementTree import ParseError

from code_quality_harness.adapters.verification_results import (
    executed_test_ids,
    interpret,
    version_for,
)
from code_quality_harness.domain.errors import ConfigurationError
from code_quality_harness.domain.repository import EXCLUDED
from code_quality_harness.domain.verification import (
    Comparison,
    FindingDelta,
    Stage,
    VerificationEvidence,
    VerificationReport,
)
from code_quality_harness.gateway.repository import RepositoryReader
from code_quality_harness.gateway.verification_executor import (
    CheckOutput,
    VerificationBackend,
)
from code_quality_harness.gateway.verification_tools import CATALOG, VerificationTool

PYTHON = {
    "python-package",
    "pytest",
    "ruff",
    "mypy",
    "bandit",
    "dependency",
    "regression-core",
    "regression-configuration",
    "regression-api",
}
MAVEN = {"maven-build", "maven-surefire", "checkstyle", "spotbugs"}


def indexed_paths(root: Path) -> set[str]:
    reader = RepositoryReader(root, 1024)
    return {path for path, gap in reader.walk(EXCLUDED | {".cqh"}, 20) if gap is None}


def present(tool: VerificationTool, paths: set[str]) -> bool:
    if tool.check_id == "python-package":
        return bool(paths.intersection({"pyproject.toml", "setup.py", "setup.cfg"}))
    marker = tool.marker
    return (
        marker is None
        or marker in paths
        or any(path.startswith(marker + "/") for path in paths)
    )


def delta(
    after: Counter[tuple[str, str | None]],
    before: Counter[tuple[str, str | None]],
) -> tuple[FindingDelta, ...]:
    return tuple(
        FindingDelta(rule_id=rule, path=path, count=count)
        for (rule, path), count in sorted(
            (after - before).items(), key=lambda item: (item[0][0], item[0][1] or "")
        )
    )


def compare(before: VerificationEvidence, after: VerificationEvidence) -> Comparison:
    reason = None
    if any(
        entry.result not in {"PASS", "FAIL"}
        or not entry.tool_version
        or entry.exit_code is None
        or entry.reason == "scanner_coverage_incomplete"
        for entry in (before, after)
    ):
        reason = "incomplete_execution_evidence"
    elif before.tool_version != after.tool_version or before.command != after.command:
        reason = "tool_version_or_command_changed"
    elif before.category in {"unit", "regression"} and (
        not before.observed_test_ids
        or not after.observed_test_ids
        or Counter(before.observed_test_ids) - Counter(after.observed_test_ids)
    ):
        reason = "baseline_test_cases_missing_after_change"
    counts = [
        Counter((item.rule_id, item.path) for item in entry.findings)
        for entry in (before, after)
    ]
    return Comparison(
        check_id=before.check_id,
        category=before.category,
        baseline_evidence_id=before.evidence_id,
        after_evidence_id=after.evidence_id,
        baseline_result=before.result,
        after_result=after.result,
        comparable=reason is None,
        reason=reason,
        introduced=delta(counts[1], counts[0]) if reason is None else (),
        resolved=delta(counts[0], counts[1]) if reason is None else (),
    )


class TestSecurityRunner:
    __test__ = False

    def __init__(self, backend: VerificationBackend | None) -> None:
        self.backend = backend

    def check(
        self,
        tool: VerificationTool,
        source: Path,
        paths: set[str],
        stage: Stage,
        evidence_dir: Path,
        timeout: float,
        command: tuple[str, ...] | None = None,
    ) -> VerificationEvidence:
        if command is not None:
            # Run (and record) a scoped variant of the catalog command while
            # keeping every other tool attribute identical.
            tool = replace(tool, command=command)
        started = None
        elapsed = None
        if not present(tool, paths):
            outcome = CheckOutput(blocked="required_project_input_missing")
        elif self.backend is None:
            outcome = CheckOutput(blocked="isolated_backend_not_configured")
        else:
            started, start = datetime.now(UTC), monotonic()
            try:
                outcome = self.backend.run(source, tool, timeout)
            except (OSError, RuntimeError):
                outcome = CheckOutput(error="verification_backend_error")
            elapsed = int((monotonic() - start) * 1000)
        version = version_for(tool, outcome)
        test_ids: tuple[str, ...] = ()
        try:
            result, reason, observed, findings = interpret(tool, outcome)
            if tool.parser in {"junit", "surefire"} and observed:
                test_ids = executed_test_ids(outcome)
        except (
            ValueError,
            TypeError,
            LookupError,
            ParseError,
            RecursionError,
            AttributeError,
        ):
            result, reason, observed, findings = (
                "ERROR",
                "invalid_tool_artifact",
                None,
                (),
            )
        if result == "PASS" and (
            not version or started is None or outcome.exit_code != 0
        ):
            result, reason = "ERROR", "insufficient_proof_of_execution"
        identifier = uuid4().hex
        artifact = evidence_dir / f"{identifier}.json"
        value = VerificationEvidence(
            evidence_id=identifier,
            stage=stage,
            check_id=tool.check_id,
            category=tool.category,
            tool_name=tool.tool,
            tool_version=version,
            command=tool.command,
            exit_code=outcome.exit_code,
            start_time=started,
            duration_ms=elapsed,
            result=result,
            artifact_path=f"{evidence_dir.name}/{artifact.name}",
            reason=reason,
            observed_tests=observed,
            observed_test_ids=test_ids,
            findings=findings,
        )
        artifact.write_text(value.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return value

    def execute(
        self,
        baseline: Path,
        after: Path,
        output: Path,
        *,
        check_ids: tuple[str, ...] = (),
        timeout_seconds: float = 120,
        select_rules: frozenset[str] = frozenset(),
        scope_paths: tuple[str, ...] = (),
        checkpoint: Callable[[], None] | None = None,
    ) -> VerificationReport:
        if not (0 < timeout_seconds <= 1800):
            raise ConfigurationError(
                "Verification timeout must be between 0 and 1800 seconds"
            )
        if len(set(check_ids)) != len(check_ids) or set(check_ids) - CATALOG.keys():
            raise ConfigurationError("Verification requires unique known check IDs")
        # Inventory also validates input trees before any tool starts.
        initial_paths, final_paths = indexed_paths(baseline), indexed_paths(after)
        output = output.resolve()
        if output.is_relative_to(baseline) or output.is_relative_to(after):
            raise ConfigurationError(
                "Verification outputs must be outside input worktrees"
            )
        if output.exists():
            raise ConfigurationError("Verification output already exists")
        evidence_dir = output.with_name(output.stem + ".evidence")
        combined = initial_paths | final_paths
        if not check_ids:
            python = any(path.endswith(".py") for path in combined)
            java = "pom.xml" in combined or any(
                path.endswith(".java") for path in combined
            )
            check_ids = tuple(
                key
                for key in CATALOG
                if key != "ort"
                and (key not in PYTHON or python)
                and (key not in MAVEN or java)
            )
        try:
            evidence_dir.mkdir()
            evidence: list[VerificationEvidence] = []
            comparisons = []
            # A scoped ruff run: catalog command without the trailing "." plus
            # --select <rules> and the changed files present in both trees, so
            # the baseline and after commands are identical. Fall back to the
            # full catalog scan when nothing meaningful is scoped.
            ruff_command: tuple[str, ...] | None = None
            if "ruff" in check_ids and select_rules and scope_paths:
                files = tuple(
                    path
                    for path in scope_paths
                    if path in initial_paths and path in final_paths
                )
                if files:
                    ruff_command = (
                        *CATALOG["ruff"].command[:-1],
                        "--select",
                        ",".join(sorted(select_rules)),
                        *files,
                    )
            for check_id in check_ids:
                tool = CATALOG[check_id]
                command = ruff_command if check_id == "ruff" else None
                if checkpoint is not None:
                    checkpoint()
                first = self.check(
                    tool,
                    baseline,
                    initial_paths,
                    "BASELINE",
                    evidence_dir,
                    timeout_seconds,
                    command,
                )
                if checkpoint is not None:
                    checkpoint()
                second = self.check(
                    tool,
                    after,
                    final_paths,
                    "AFTER",
                    evidence_dir,
                    timeout_seconds,
                    command,
                )
                evidence.extend((first, second))
                comparisons.append(compare(first, second))
            report = VerificationReport(
                evidence=tuple(evidence), comparisons=tuple(comparisons)
            )
            with output.open("x", encoding="utf-8") as stream:
                stream.write(report.model_dump_json(indent=2) + "\n")
        except OSError:
            raise ConfigurationError(
                "Verification evidence or report could not be stored"
            ) from None
        return report

import json
import tempfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path, PurePosixPath
from threading import Event
from time import monotonic
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from code_quality_harness.adapters import audit_builtin as builtin
from code_quality_harness.adapters.audit_external import parse_findings
from code_quality_harness.adapters.fastapi_routes import fastapi_findings
from code_quality_harness.domain.audit import (
    AuditInput,
    AuditReport,
    AuditRequest,
    AuditRun,
    Finding,
)
from code_quality_harness.domain.repository import EXCLUDED, LANGUAGES
from code_quality_harness.gateway.audit_tools import (
    OUTPUT_LIMIT,
    TOOLS,
    AuditToolGateway,
    ExternalTool,
    OutputLimit,
    command_digest,
    tool_version,
)
from code_quality_harness.gateway.repository import RepositoryReader
from code_quality_harness.gateway.static_checks import STATIC_CHECKS

SCANNERS = (
    "secret",
    "hardcode",
    "configuration",
    "license",
    "dependency",
    "quality",
    "architecture",
    "documentation",
)
TEXT_SUFFIXES = {
    *LANGUAGES,
    ".md",
    ".rst",
    ".txt",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".properties",
    ".gradle",
    ".kts",
    ".lock",
    ".sum",
}
TEXT_NAMES = {"pipfile", "go.mod", "go.work", ".npmrc", "dockerfile", "makefile"}
TOTAL_BYTES = 32 * 1024 * 1024
ADVISORY_ADAPTER = TypeAdapter(list[builtin.Advisory])


class ScanStopped(Exception):
    def __init__(self, status: Literal["TIMEOUT", "CANCELLED"]) -> None:
        super().__init__(status)
        self.status = status


class ReportAnomaly(Exception):
    """A scanner report file is missing or malformed while the tool exited cleanly."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def checkpoint_until(deadline: float, cancelled: Event) -> Callable[[], None]:
    def checkpoint() -> None:
        if cancelled.is_set():
            raise ScanStopped("CANCELLED")
        if monotonic() >= deadline:
            raise ScanStopped("TIMEOUT")

    return checkpoint


def read_input(
    request: AuditRequest, reader: RepositoryReader, checkpoint: Callable[[], None]
) -> AuditInput:
    paths: set[str] = set()
    languages: set[str] = set()
    texts: dict[str, str] = {}
    gaps: dict[str, str] = {}
    used = 0
    allowed = {language.casefold() for language in request.include_languages}
    excluded = EXCLUDED | {name.casefold() for name in request.exclude_dirs}
    try:
        for relative, gap in reader.walk(excluded, request.max_depth):
            checkpoint()
            if gap:
                gaps[relative] = gap
                continue
            path = PurePosixPath(relative)
            suffix = path.suffix.lower()
            name = path.name.lower()
            language = LANGUAGES.get(suffix)
            if language and allowed and language.casefold() not in allowed:
                continue
            paths.add(relative)
            if language:
                languages.add(language)
            if not (
                suffix in TEXT_SUFFIXES
                or name in TEXT_NAMES
                or name.startswith((".env", "license", "copying", "notice"))
            ):
                continue
            if used >= TOTAL_BYTES:
                gaps[relative] = "aggregate_read_limit"
                continue
            text, problem = reader.read(relative)
            if text is None:
                gaps[relative] = problem or "file_unreadable"
                continue
            size = len(text.encode())
            if used + size > TOTAL_BYTES:
                gaps[relative] = "aggregate_read_limit"
                continue
            used += size
            texts[relative] = text
    except ScanStopped as error:
        gaps["."] = "inventory_" + error.status.lower()
    except KeyboardInterrupt:
        gaps["."] = "inventory_cancelled"
    return AuditInput(
        frozenset(paths), dict(sorted(texts.items())), frozenset(languages), gaps
    )


def load_advisories(path: Path | None, limit: int) -> list[builtin.Advisory]:
    if path is None:
        return []
    with path.open("rb") as file:
        raw = file.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Advisory file exceeds read limit")
    return ADVISORY_ADAPTER.validate_json(raw)


class CodeAuditor:
    def __init__(self, max_read_bytes: int = 1024 * 1024) -> None:
        self.max_read_bytes = max_read_bytes
        self.gateway = AuditToolGateway()

    def execute(
        self, request: AuditRequest, *, cancelled: Event | None = None
    ) -> AuditReport:
        token = cancelled if cancelled is not None else Event()
        report, _ = self.scan(request, cancelled=token)
        return report

    def scan(
        self, request: AuditRequest, *, cancelled: Event
    ) -> tuple[AuditReport, AuditInput]:
        token = cancelled
        reader = RepositoryReader(request.repository_path, self.max_read_bytes)
        data = read_input(
            request,
            reader,
            checkpoint_until(monotonic() + request.timeout_seconds, token),
        )
        if data.gaps.get(".") == "inventory_cancelled":
            token.set()
        runs = [self.builtin_run(name, data, request, token) for name in SCANNERS]
        runs.extend(self.external_run(tool, data, request, token) for tool in TOOLS)
        report = AuditReport(
            runs=runs, input_gaps=data.gaps, languages=sorted(data.languages)
        )
        return report, data

    def builtin_run(
        self, name: str, data: AuditInput, request: AuditRequest, token: Event
    ) -> AuditRun:
        if token.is_set():
            return AuditRun(scanner=name, status="CANCELLED", reason="cancel_requested")
        if name == "quality" and "Python" not in data.languages:
            coverage = "builtin_scanner_supports_python"
            return AuditRun(scanner=name, status="NOT_APPLICABLE", reason=coverage)
        if (
            name == "architecture"
            and "Python" not in data.languages
            and not any(
                PurePosixPath(path).name.lower() == "pom.xml" for path in data.paths
            )
        ):
            return AuditRun(
                scanner=name, status="NOT_APPLICABLE", reason="python_or_maven_required"
            )
        started, start = datetime.now(UTC), monotonic()
        check = checkpoint_until(start + request.timeout_seconds, token)
        findings: list[Finding] = []
        status: Literal["COMPLETED", "PARTIAL", "ERROR", "TIMEOUT", "CANCELLED"] = (
            "COMPLETED"
        )
        reason = None
        try:
            scan: Iterator[Finding]
            if name in {"secret", "hardcode", "configuration"}:
                scan = builtin.line_scan(name, data, check)
                if name == "configuration":
                    scan = chain(
                        scan,
                        STATIC_CHECKS["configuration-consistency"](
                            data, request.static_checks, check
                        ),
                    )
            elif name == "license":
                scan = builtin.licenses(data, check)
                status, reason = (
                    "PARTIAL",
                    "third_party_license_inventory_requires_additional_evidence",
                )
            elif name == "dependency":
                advisories = load_advisories(request.advisory_file, self.max_read_bytes)
                scan = chain(
                    builtin.dependencies(data, check, advisories),
                    STATIC_CHECKS["dependency-completeness"](
                        data, request.static_checks, check
                    ),
                )
                status, reason = (
                    "PARTIAL",
                    (
                        "local_advisories_cover_only_python_exact_pins"
                        if request.advisory_file
                        else "vulnerability_advisory_source_not_configured"
                    ),
                )
            elif name in {"quality", "architecture"}:
                trees, failed = builtin.parse_python(data, check)
                if failed or data.languages - {"Python"}:
                    status, reason = "PARTIAL", "python_parse_or_language_coverage_gap"
                scan = (
                    builtin.quality(data, trees, check)
                    if name == "quality"
                    else chain(
                        builtin.architecture(trees, check),
                        fastapi_findings(trees, check),
                        builtin.maven_architecture(data, check),
                    )
                )
            else:
                scan = builtin.documentation(data, check)
            for finding in scan:
                findings.append(finding)
            check()
            if data.gaps and status == "COMPLETED":
                status, reason = "PARTIAL", "repository_input_incomplete"
        except ScanStopped as error:
            status, reason = error.status, "scan_interrupted"
        except KeyboardInterrupt:
            token.set()
            status, reason = "CANCELLED", "cancel_requested"
        except (OSError, ValueError, ValidationError, RecursionError):
            status, reason = "ERROR", "deterministic_check_failed"
        return AuditRun(
            scanner=name,
            status=status,
            reason=reason,
            tool_version="builtin/1",
            invocation_sha256=command_digest(("builtin", name, "1")),
            started_at=started,
            duration_ms=int((monotonic() - start) * 1000),
            findings=findings,
        )

    def external_run(
        self, tool: ExternalTool, data: AuditInput, request: AuditRequest, token: Event
    ) -> AuditRun:
        if token.is_set():
            return AuditRun(
                scanner=tool.name, status="CANCELLED", reason="cancel_requested"
            )
        if tool.scope and tool.scope not in data.languages:
            return AuditRun(
                scanner=tool.name,
                status="NOT_APPLICABLE",
                reason="language_not_selected",
            )
        executable = self.gateway.executable(tool.executable, request.repository_path)
        if executable is None:
            return AuditRun(
                scanner=tool.name,
                status="MISSING",
                reason="trusted_executable_unavailable",
            )
        module_root = (
            self.gateway.module_root(tool.module, request.repository_path.resolve())
            if tool.module
            else None
        )
        if tool.module and module_root is None:
            return AuditRun(
                scanner=tool.name,
                status="MISSING",
                reason="trusted_python_module_unavailable",
            )
        prefix = ("-P", "-s", "-m", tool.module) if tool.module else ()
        if tool.command is None:
            return AuditRun(
                scanner=tool.name, status="BLOCKED", reason=tool.blocked_reason
            )
        if not data.texts:
            return AuditRun(
                scanner=tool.name, status="BLOCKED", reason="no_eligible_files"
            )
        temp = Path(tempfile.gettempdir()).resolve()
        if temp.is_relative_to(request.repository_path):
            return AuditRun(
                scanner=tool.name,
                status="BLOCKED",
                reason="private_temp_directory_unavailable",
            )
        started, start = datetime.now(UTC), monotonic()
        check = checkpoint_until(start + request.timeout_seconds, token)
        version = None
        exit_code = None
        digest = None
        findings: list[Finding] = []
        status: Literal["COMPLETED", "PARTIAL", "ERROR", "TIMEOUT", "CANCELLED"] = (
            "ERROR"
        )
        reason = None
        try:
            with tempfile.TemporaryDirectory(
                prefix="cqh-audit-", dir=temp
            ) as directory:
                workspace = Path(directory)
                permitted: set[str] = set()
                (workspace / "input").mkdir()
                (workspace / "empty-ignore").touch()
                for path, content in data.texts.items():
                    check()
                    if tool.scope == "Python" and not path.endswith(".py"):
                        continue
                    # A scanner must not see repository-controlled ignore/config files.
                    if tool.name == "gitleaks" and PurePosixPath(
                        path
                    ).name.lower().startswith(".gitleaks"):
                        continue
                    target = workspace / "input" / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(content.encode("utf-8"))
                    permitted.add(path)
                version_code, version_raw = self.gateway.run(
                    executable,
                    (*prefix, *tool.version_args),
                    workspace,
                    check,
                    module_root=module_root,
                )
                version = tool_version(version_raw) if version_code == 0 else None
                digest = command_digest(
                    ("python", *prefix, *tool.command)
                    if prefix
                    else (tool.name, *tool.command)
                )
                exit_code, raw = self.gateway.run(
                    executable,
                    (*prefix, *tool.command),
                    workspace,
                    check,
                    module_root=module_root,
                )
                if exit_code in (0, 1):
                    if tool.report_file:
                        report_path = workspace / tool.report_file
                        if report_path.is_file():
                            with report_path.open("rb") as stream:
                                raw = stream.read(OUTPUT_LIMIT + 1)
                            if len(raw) > OUTPUT_LIMIT:
                                raise OutputLimit
                        elif tool.name == "gitleaks" and exit_code == 0:
                            # Gitleaks writes no report file when it finds nothing.
                            raw = b"[]"
                        else:
                            raise ReportAnomaly("scanner_report_missing")
                    try:
                        findings, partial = parse_findings(
                            tool.name, raw, workspace, permitted
                        )
                    except (ValueError, json.JSONDecodeError):
                        raise ReportAnomaly("scanner_report_invalid") from None
                    if exit_code == 1 and not findings:
                        status, reason = "ERROR", "scanner_exit_without_findings"
                    elif partial or data.gaps or not version:
                        status, reason = (
                            "PARTIAL",
                            "scanner_output_or_input_coverage_gap",
                        )
                    else:
                        status = "COMPLETED"
                else:
                    reason = "scanner_exited_with_error"
        except ScanStopped as error:
            status, reason = error.status, "scan_interrupted"
        except KeyboardInterrupt:
            token.set()
            status, reason = "CANCELLED", "cancel_requested"
        except ReportAnomaly as error:
            reason = error.reason
        except OutputLimit:
            reason = "scanner_output_limit"
        except (OSError, ValueError, RecursionError):
            reason = "scanner_execution_or_output_error"
        return AuditRun(
            scanner=tool.name,
            tool_version=version,
            invocation_sha256=digest,
            exit_code=exit_code,
            started_at=started,
            duration_ms=int((monotonic() - start) * 1000),
            status=status,
            reason=reason,
            findings=findings,
        )

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path

OUTPUT_LIMIT = 8 * 1024 * 1024
Checkpoint = Callable[[], None]


@dataclass(frozen=True)
class ExternalTool:
    name: str
    executable: str
    scope: str | None
    command: tuple[str, ...] | None
    version_args: tuple[str, ...] = ("--version",)
    blocked_reason: str = "isolation_backend_required"
    module: str | None = None
    report_file: str | None = None


TOOLS = (
    ExternalTool(
        "ruff",
        "ruff",
        "Python",
        (
            "check",
            "--isolated",
            "--no-cache",
            # noqa comments are honored so reviewed suppressions (e.g.
            # BLE001 boundary handlers) carry explicit per-site rationale.
            # Keep the default rule set and add the deterministic safe-fix
            # recipes (SAFE_FIX_RECIPES) so they carry audit evidence for
            # AUTO planning without dropping default findings.
            "--extend-select=I001,W291,W292,W293",
            "--output-format=json",
            "input",
        ),
    ),
    ExternalTool(
        "bandit",
        sys.executable,
        "Python",
        (
            "-r",
            "input",
            "-f",
            "json",
            "-o",
            "report.json",
        ),
        module="bandit",
        report_file="report.json",
    ),
    ExternalTool(
        "gitleaks",
        "gitleaks",
        None,
        (
            "dir",
            "input",
            "--redact=100",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--gitleaks-ignore-path",
            "empty-ignore",
            "--report-format",
            "json",
            "--report-path",
            "findings.json",
            "--exit-code",
            "1",
        ),
        ("version",),
        report_file="findings.json",
    ),
    ExternalTool("semgrep", "semgrep", None, None),
    ExternalTool(
        "pip-audit",
        "pip-audit",
        "Python",
        None,
        blocked_reason="offline_advisory_or_isolated_network_required",
    ),
    ExternalTool("maven", "mvn", "Java", None),
    ExternalTool("spotbugs", "spotbugs", "Java", None),
    ExternalTool("checkstyle", "checkstyle", "Java", None),
    ExternalTool("scancode", "scancode", None, None),
)


def command_digest(command: tuple[str, ...]) -> str:
    return hashlib.sha256(
        json.dumps(command, separators=(",", ":")).encode()
    ).hexdigest()


class OutputLimit(Exception):
    pass


class AuditToolGateway:
    """Run fixed standalone tool commands against copied source in a private directory."""

    def run(
        self,
        executable: Path,
        args: tuple[str, ...],
        cwd: Path,
        checkpoint: Checkpoint,
        *,
        module_root: Path | None = None,
    ) -> tuple[int, bytes]:
        environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"}
        }
        environment.update(
            HOME=str(cwd),
            USERPROFILE=str(cwd),
            XDG_CONFIG_HOME=str(cwd),
            TEMP=str(cwd),
            TMP=str(cwd),
            PYTHONNOUSERSITE="1",
        )
        if module_root is not None:
            environment["PYTHONPATH"] = str(module_root)
        checkpoint()
        with tempfile.TemporaryFile(dir=cwd) as output:
            process = subprocess.Popen(
                [str(executable), *args],
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.DEVNULL,
            )
            try:
                while process.poll() is None:
                    checkpoint()
                    if os.fstat(output.fileno()).st_size > OUTPUT_LIMIT:
                        raise OutputLimit
                    try:
                        process.wait(timeout=0.05)
                    except subprocess.TimeoutExpired:
                        continue
                output.seek(0)
                data = output.read(OUTPUT_LIMIT + 1)
                if len(data) > OUTPUT_LIMIT:
                    raise OutputLimit
                return process.returncode, data
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def executable(self, name: str, source: Path) -> Path | None:
        candidate = shutil.which(name)
        if candidate is None:
            return None
        path = Path(candidate).resolve()
        if path.is_relative_to(source) or path.suffix.lower() in {
            ".bat",
            ".cmd",
            ".ps1",
        }:
            return None
        return path

    def module_root(self, name: str, source: Path) -> Path | None:
        spec = find_spec(name)
        if (
            spec is None
            or spec.origin is None
            or spec.submodule_search_locations is None
        ):
            return None
        origin = Path(spec.origin).resolve()
        if (
            origin.is_relative_to(source)
            or origin.parent.parent == Path.cwd().resolve()
        ):
            return None
        return origin.parent.parent


def tool_version(raw: bytes) -> str | None:
    match = re.search(rb"\b\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]{1,30})?", raw[:1024])
    return match.group().decode("ascii") if match else None

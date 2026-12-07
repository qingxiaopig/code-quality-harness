import base64
import binascii
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from code_quality_harness.gateway.verification_tools import VerificationTool

LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class CheckOutput:
    version: bytes = b""
    stdout: bytes = b""
    reports: tuple[bytes, ...] = ()
    exit_code: int | None = None
    blocked: str | None = None
    error: str | None = None
    timed_out: bool = False


class VerificationBackend(Protocol):
    def run(
        self, root: Path, tool: VerificationTool, timeout: float
    ) -> CheckOutput: ...


BOOTSTRAP = r"""
import base64, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
limit = 2 * 1024 * 1024
version, command, parser = json.loads(sys.argv[1])
def encode(raw):
    return base64.b64encode(raw).decode('ascii')
def run(args):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(args, stdout=output, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, check=False)
        output.seek(0)
        raw = output.read(limit + 1)
    return result.returncode, raw
def send(**data):
    print(json.dumps(data))
    raise SystemExit(0)
if not shutil.which(version[0]):
    send(blocked='tool_unavailable')
code, version_output = run(version)
if code != 0:
    send(blocked='version_probe_failed')
if len(version_output) > limit:
    send(error='version_output_limit')
source=Path('/source')
workspace=Path('/work/source')
ignore = shutil.ignore_patterns('.git', '.cqh', '.dev-deps', 'target', '.venv', 'venv', 'node_modules',
                                '__pycache__', '.pytest_cache', '.ruff_cache', '.mypy_cache',
                                '.gitleaks.toml', '.gitleaksignore', '.semgrepignore', '.bandit')
shutil.copytree(source, workspace, ignore=ignore, symlinks=True)
if command[0] == 'mvn' and Path('/opt/cqh/maven-repository').is_dir():
    shutil.copytree('/opt/cqh/maven-repository', '/work/maven-repository', symlinks=True)
os.chdir(workspace)
Path('/tmp/cqh-empty-ignore').touch()
code, raw = run(command)
if len(raw) > limit:
    send(version=encode(version_output), exit_code=code, error='tool_output_limit')
if parser == 'surefire':
    files = sorted(workspace.glob('**/target/surefire-reports/TEST-*.xml'))
elif parser == 'spotbugs':
    files = sorted(workspace.glob('**/target/spotbugsXml.xml'))
elif parser in {'junit','gitleaks','bandit','scancode'}:
    files = [Path('/tmp/cqh-tool-report')]
elif parser == 'ort':
    files = sorted(Path('/tmp/cqh-ort').glob('analyzer-result.*'))
else:
    files = []
reports = []
total = 0
for report in files:
    if not report.is_file():
        continue
    if report.is_symlink() or not report.resolve().is_relative_to(Path('/work') if parser in {'surefire','spotbugs'} else Path('/tmp')):
        send(version=encode(version_output), exit_code=code, error='untrusted_tool_artifact')
    with report.open('rb') as stream:
        data = stream.read(limit - total + 1)
    total += len(data)
    if total > limit or len(reports) >= 200:
        send(version=encode(version_output), exit_code=code, error='tool_artifact_limit')
    reports.append(encode(data))
send(version=encode(version_output), stdout=encode(raw), reports=reports, exit_code=code)
"""


IGNORED_FOR_COPY = (
    ".git",
    ".cqh",
    ".dev-deps",
    "target",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".gitleaks.toml",
    ".gitleaksignore",
    ".semgrepignore",
    ".bandit",
)

VIRTUAL_PATHS = ("/tmp/cqh-tool-report", "/tmp/cqh-empty-ignore")


def _local_argv(
    args: tuple[str, ...], executable: str, mapping: dict[str, str]
) -> list[str]:
    rewritten: list[str] = []
    for item in args:
        for virtual in VIRTUAL_PATHS:
            if item == virtual or item.endswith("=" + virtual):
                item = item[: -len(virtual)] + mapping[virtual]
                break
        if item in {"python3", "python"}:
            item = executable
        rewritten.append(item)
    return rewritten


def _local_reports(
    parser: str, workspace: Path, mapping: dict[str, str]
) -> tuple[bytes, ...]:
    if parser in {"surefire", "spotbugs"}:
        pattern = (
            "**/target/surefire-reports/TEST-*.xml"
            if parser == "surefire"
            else "**/target/spotbugsXml.xml"
        )
        files = sorted(workspace.glob(pattern))
    elif parser in {"junit", "gitleaks", "bandit", "scancode", "semgrep"}:
        report = Path(mapping["/tmp/cqh-tool-report"])
        files = [report] if report.is_file() else []
    elif parser == "ort":
        files = sorted(Path(mapping["/tmp/cqh-ort"]).glob("analyzer-result.*"))
    else:
        files = []
    collected: list[bytes] = []
    total = 0
    for report in files:
        if report.is_symlink():
            continue
        try:
            with report.open("rb") as stream:
                data = stream.read(LIMIT - total + 1)
        except OSError:
            continue
        total += len(data)
        if total > LIMIT or len(collected) >= 200:
            return (b"tool_artifact_limit",)
        collected.append(data)
    return tuple(collected)


class LocalVerificationBackend:
    """Run the fixed tool catalog on a private copy of the source tree.

    Provides the no-Docker verification path. The source tree is copied to a
    temporary directory (excluding VCS/build/virtual-env noise) and every
    command from the catalog is executed there unchanged, so the semantics of
    the Docker bootstrap (fixed commands, ignored paths, report collection)
    are preserved on the host.
    """

    def __init__(self, *, root: Path | None = None) -> None:
        self.workspace_root = (
            Path(tempfile.mkdtemp(prefix="cqh-local-verify-"))
            if root is None
            else root
        )
        self.executable = sys.executable

    def run(self, root: Path, tool: VerificationTool, timeout: float) -> CheckOutput:
        if "," in str(root) or not root.is_absolute() or root.resolve() != root:
            return CheckOutput(blocked="unsupported_source_path")
        workspace = Path(tempfile.mkdtemp(dir=self.workspace_root, prefix="tree-"))
        target = workspace / "worktree"
        try:
            shutil.copytree(
                root,
                target,
                ignore=shutil.ignore_patterns(*IGNORED_FOR_COPY),
                symlinks=True,
            )
        except OSError:
            return CheckOutput(blocked="local_copy_failed")
        mapping = {
            "/tmp/cqh-tool-report": str(workspace / "tool-report"),
            "/tmp/cqh-empty-ignore": str(workspace / "empty-ignore"),
        }
        version = _local_argv(tool.version, self.executable, mapping)
        command = _local_argv(tool.command, self.executable, mapping)

        def run(args: list[str]) -> tuple[int, bytes]:
            with tempfile.TemporaryFile() as output:
                try:
                    result = subprocess.run(
                        args,
                        cwd=target,
                        stdin=subprocess.DEVNULL,
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        timeout=timeout,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    return -1, b""
                except OSError:
                    return -2, b""
                output.seek(0)
                return result.returncode, output.read(LIMIT + 1)

        code, version_output = run(version)
        if code == -1:
            return CheckOutput(timed_out=True)
        if code == -2 or code != 0:
            return CheckOutput(blocked="tool_unavailable")
        if len(version_output) > LIMIT:
            return CheckOutput(error="version_output_limit")
        if not Path(mapping["/tmp/cqh-empty-ignore"]).exists():
            Path(mapping["/tmp/cqh-empty-ignore"]).touch()
        code, raw = run(command)
        if code == -1:
            return CheckOutput(timed_out=True)
        if code == -2:
            return CheckOutput(blocked="tool_launch_failed")
        if len(raw) > LIMIT:
            return CheckOutput(
                version=version_output, exit_code=code, error="tool_output_limit"
            )
        reports = _local_reports(tool.parser, target, mapping)
        if reports == (b"tool_artifact_limit",):
            return CheckOutput(
                version=version_output, exit_code=code, error="tool_artifact_limit"
            )
        return CheckOutput(
            version=version_output,
            stdout=raw,
            reports=reports,
            exit_code=code,
        )


class DockerVerificationBackend:
    """Execute fixed catalog commands in a preloaded, explicitly trusted image."""

    def __init__(self, image_id: str) -> None:
        if re.fullmatch(r"sha256:[a-f0-9]{64}", image_id) is None:
            raise ValueError(
                "Verification image must be a local immutable sha256 image ID"
            )
        self.image_id = image_id
        self.docker = shutil.which("docker")
        self.host = (
            "npipe:////./pipe/docker_engine"
            if os.name == "nt"
            else "unix:///var/run/docker.sock"
        )
        self.environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper()
            in {"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TEMP", "TMP"}
        }

    def run(self, root: Path, tool: VerificationTool, timeout: float) -> CheckOutput:
        if self.docker is None:
            return CheckOutput(blocked="docker_unavailable")
        if "," in str(root) or not root.is_absolute() or root.resolve() != root:
            return CheckOutput(blocked="unsupported_source_path")
        executable = Path(self.docker).resolve()
        if executable.is_relative_to(root) or executable.suffix.lower() in {
            ".bat",
            ".cmd",
            ".ps1",
        }:
            return CheckOutput(blocked="untrusted_docker_executable")
        name = f"cqh-verify-{uuid4().hex}"
        command = [
            str(executable),
            "--host",
            self.host,
            "run",
            "--rm",
            "--name",
            name,
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=256",
            "--memory=2g",
            "--cpus=2",
            "--user",
            "65534:65534",
            "--env",
            "HOME=/tmp",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--tmpfs",
            "/work:rw,exec,nosuid,nodev,size=1g",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,size=256m",
            "--mount",
            f"type=bind,source={root},target=/source,readonly",
            "--workdir",
            "/tmp",
            "--entrypoint",
            "python3",
            self.image_id,
            "-I",
            "-c",
            BOOTSTRAP,
            json.dumps([tool.version, tool.command, tool.parser]),
        ]
        try:
            result = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
                cwd=executable.parent,
                env=self.environment,
            )
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(
                    [str(executable), "--host", self.host, "rm", "-f", name],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                    check=False,
                    cwd=executable.parent,
                    env=self.environment,
                )
            except (subprocess.SubprocessError, OSError):
                return CheckOutput(timed_out=True, error="container_cleanup_unverified")
            return CheckOutput(timed_out=True)
        except OSError:
            return CheckOutput(blocked="docker_launch_failed")
        if result.returncode:
            return CheckOutput(blocked="docker_image_or_backend_unavailable")
        try:
            envelope = json.loads(result.stdout)
            return CheckOutput(
                version=base64.b64decode(envelope.get("version", ""), validate=True),
                stdout=base64.b64decode(envelope.get("stdout", ""), validate=True),
                reports=tuple(
                    base64.b64decode(item, validate=True)
                    for item in envelope.get("reports", [])
                ),
                exit_code=envelope.get("exit_code"),
                blocked=envelope.get("blocked"),
                error=envelope.get("error"),
            )
        except (ValueError, TypeError, AttributeError, binascii.Error):
            return CheckOutput(error="invalid_backend_envelope")

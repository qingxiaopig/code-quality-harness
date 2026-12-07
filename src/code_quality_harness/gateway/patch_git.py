import os
import re
import shutil
import subprocess
from pathlib import Path

from code_quality_harness.domain.errors import PermissionDenied, ToolError
from code_quality_harness.gateway.repository import redirected


class PatchGit:
    def __init__(self) -> None:
        executable = shutil.which("git")
        if executable is None:
            raise ToolError("Git CLI unavailable")
        self.executable = Path(executable).resolve()
        self.environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper()
            in {"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TEMP", "TMP"}
        }
        self.environment.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_ALLOW_PROTOCOL="",
            GIT_OPTIONAL_LOCKS="0",
            GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1",
        )

    def _run(self, directory: Path, *args: str, allow_file: bool = False) -> bytes:
        if self.executable.is_relative_to(
            directory
        ) or self.executable.suffix.lower() in {".cmd", ".bat", ".ps1"}:
            raise PermissionDenied("Untrusted Git executable location")
        try:
            return subprocess.run(
                [
                    str(self.executable),
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    "-c",
                    "core.autocrlf=false",
                    "-c",
                    "gc.auto=0",
                    *args,
                ],
                cwd=directory,
                env={
                    **self.environment,
                    "GIT_ALLOW_PROTOCOL": "file" if allow_file else "",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=90,
                check=True,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            raise ToolError("Local Git operation failed") from None

    def inspect(self, source: Path) -> tuple[str, dict[str, int]]:
        marker = source / ".git"
        try:
            if (
                not marker.is_dir()
                or redirected(marker.lstat())
                or marker.resolve() != marker
            ):
                raise PermissionDenied(
                    "A standard Git root with local metadata is required"
                )
            for name in ("config", "objects", "objects/info"):
                entry = marker / name
                if redirected(entry.lstat()) or entry.resolve() != entry:
                    raise PermissionDenied("Git metadata redirection is unsupported")
            if (marker / "objects/info/alternates").exists():
                raise PermissionDenied("Git alternate object storage is unsupported")
        except (OSError, RuntimeError):
            raise PermissionDenied("Git metadata could not be inspected") from None
        config = self._run(
            source, "config", "--local", "--no-includes", "--null", "--list"
        )
        keys = [item.partition(b"\n")[0].lower() for item in config.split(b"\0")]
        if any(
            key.startswith(
                (
                    b"filter.",
                    b"include.",
                    b"includeif.",
                    b"extensions.",
                    b"core.worktree",
                )
            )
            or key.endswith((b".promisor", b".partialclonefilter"))
            for key in keys
        ):
            raise PermissionDenied(
                "Git configuration requires unsupported filters or metadata"
            )
        commit = self.head(source)
        counts: dict[str, int] = {}
        for status, _path in self.status_entries(source):
            counts[status] = counts.get(status, 0) + 1
        return commit, counts

    def status_entries(
        self, root: Path, *, include_ignored: bool = False
    ) -> tuple[tuple[str, str], ...]:
        flags = ("--ignored=matching",) if include_ignored else ()
        raw = self._run(
            root,
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=all",
            "--no-renames",
            *flags,
        )
        try:
            return tuple(
                (item[:2].decode("ascii"), item[3:].decode("utf-8"))
                for item in raw.split(b"\0")
                if item
            )
        except UnicodeError:
            raise ToolError("Git returned an unsupported path encoding") from None

    def head(self, root: Path) -> str:
        raw = self._run(root, "rev-parse", "--verify", "HEAD").strip()
        if not re.fullmatch(rb"[a-f0-9]{40}|[a-f0-9]{64}", raw):
            raise ToolError("Git returned an invalid baseline")
        return raw.decode("ascii")

    def create_worktree(self, source: Path, session: Path, commit: str) -> Path:
        # A private copy owns the linked worktree metadata and leaves the source .git untouched.
        clone = session / "repository"
        if self.executable.is_relative_to(source):
            raise PermissionDenied(
                "Git executable cannot come from the target repository"
            )
        self._run(
            session,
            "clone",
            "--local",
            "--no-hardlinks",
            "--no-checkout",
            "--no-tags",
            "--",
            str(source),
            str(clone),
            allow_file=True,
        )
        workspace = session / "worktree"
        self._run(clone, "worktree", "add", "--detach", "--", str(workspace), commit)
        if self.head(workspace) != commit:
            raise ToolError(
                "Detached worktree baseline does not match the source commit"
            )
        return workspace

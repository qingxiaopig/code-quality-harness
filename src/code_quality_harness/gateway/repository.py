"""Bounded, read-only repository inspection primitives."""

import os
import shutil
import stat
import subprocess
from collections.abc import Iterator
from pathlib import Path

from code_quality_harness.domain.errors import ToolError


def redirected(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


class RepositoryReader:
    def __init__(self, root: Path, max_read_bytes: int) -> None:
        try:
            if (
                redirected(root.lstat())
                or root.resolve(strict=True) != root
                or not root.is_dir()
            ):
                raise ToolError("Repository must be a canonical local directory")
        except (OSError, RuntimeError):
            raise ToolError("Repository directory is unavailable") from None
        self.root = root
        self.max_read_bytes = max_read_bytes

    def walk(
        self, excluded: set[str], max_depth: int
    ) -> Iterator[tuple[str, str | None]]:
        pending = [(self.root, 0)]
        while pending:
            directory, depth = pending.pop()
            try:
                if redirected(directory.lstat()) or directory.resolve() != directory:
                    yield directory.relative_to(self.root).as_posix(), "redirected_path"
                    continue
                entries = sorted(directory.iterdir(), reverse=True)
            except (OSError, RuntimeError):
                yield (
                    directory.relative_to(self.root).as_posix(),
                    "directory_unreadable",
                )
                continue
            for path in entries:
                relative = path.relative_to(self.root).as_posix()
                if path.name.casefold() == ".git":
                    continue
                try:
                    info = path.lstat()
                except OSError:
                    yield relative, "entry_unreadable"
                    continue
                if redirected(info):
                    yield relative, "redirected_path"
                elif stat.S_ISDIR(info.st_mode):
                    if path.name.casefold() in excluded:
                        continue
                    if depth == max_depth:
                        yield relative, "depth_limit"
                    else:
                        pending.append((path, depth + 1))
                elif stat.S_ISREG(info.st_mode):
                    yield relative, None

    def read(self, relative: str) -> tuple[str | None, str | None]:
        path = self.root / relative
        try:
            if not path.is_relative_to(self.root) or path.resolve(strict=True) != path:
                return None, "redirected_path"
            before = path.lstat()
            if (
                redirected(before)
                or not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
            ):
                return None, "unsafe_file"
            if before.st_size > self.max_read_bytes:
                return None, "file_size_limit"
            with path.open("rb") as stream:
                current = os.fstat(stream.fileno())
                if (
                    not os.path.samestat(before, current)
                    or not stat.S_ISREG(current.st_mode)
                    or path.resolve(strict=True) != path
                ):
                    return None, "file_changed"
                content = stream.read(self.max_read_bytes + 1)
            if len(content) > self.max_read_bytes:
                return None, "file_size_limit"
            return content.decode("utf-8-sig"), None
        except (OSError, UnicodeError, RuntimeError, ValueError):
            return None, "file_unreadable"

    def git(
        self,
    ) -> tuple[str | None, str | None, bool | None, dict[str, int], str | None]:
        marker = self.root / ".git"
        try:
            info = marker.lstat()
        except FileNotFoundError:
            return None, None, None, {}, None
        except OSError:
            return None, None, None, {}, "git_metadata_unreadable"
        git = shutil.which("git")
        if not git or redirected(info) or not stat.S_ISDIR(info.st_mode):
            return None, None, None, {}, "git_unavailable_or_redirected"
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.upper().startswith("GIT_")
        }
        env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_OPTIONAL_LOCKS="0",
            GIT_TERMINAL_PROMPT="0",
        )

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    git,
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    *args,
                ],
                cwd=self.root,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )

        try:
            branch_result = run("symbolic-ref", "--quiet", "--short", "HEAD")
            commit_result = run("rev-parse", "--verify", "HEAD")
            branch = (
                branch_result.stdout.strip() if branch_result.returncode == 0 else None
            )
            commit = (
                commit_result.stdout.strip() if commit_result.returncode == 0 else None
            )
            local = run("config", "--local", "--no-includes", "--null", "--list")
            keys = [
                item.partition("\n")[0].lower() for item in local.stdout.split("\0")
            ]
            if local.returncode or any(
                key.startswith(("filter.", "include.", "includeif.", "core.worktree"))
                or key == "extensions.worktreeconfig"
                for key in keys
            ):
                return branch, commit, None, {}, "git_status_unsafe_configuration"
            status = run(
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=normal",
                "--ignore-submodules=all",
                "--no-renames",
            )
            if status.returncode:
                return branch, commit, None, {}, "git_status_unavailable"
            counts: dict[str, int] = {}
            for entry in status.stdout.split("\0"):
                if entry:
                    code = entry[:2]
                    counts[code] = counts.get(code, 0) + 1
            return branch, commit, bool(counts), counts, None
        except (OSError, subprocess.TimeoutExpired):
            return None, None, None, {}, "git_read_failed"

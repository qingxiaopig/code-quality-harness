import hashlib
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from difflib import unified_diff
from pathlib import Path

from code_quality_harness.domain.errors import (
    PermissionDenied,
    StateConflict,
    ToolError,
)
from code_quality_harness.domain.patch import FileChange, FileImage
from code_quality_harness.gateway.repository import redirected

MAX_FILE_BYTES = 1024 * 1024
PORTABLE_PART = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]*|\.[A-Za-z0-9_-][A-Za-z0-9_.-]*"
)
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)", re.I)


def patch_path(path: str) -> str:
    parts = path.split("/")
    if any(
        not PORTABLE_PART.fullmatch(part)
        or part.casefold() == ".git"
        or part.endswith(".")
        or WINDOWS_DEVICE.match(part)
        for part in parts
    ):
        raise PermissionDenied("Patch path is not a supported repository-relative path")
    return path


def checked_path(root: Path, relative: str) -> Path:
    parts = patch_path(relative).split("/")
    path = root
    try:
        for part in parts[:-1]:
            path /= part
            info = path.lstat()
            if redirected(info) or not stat.S_ISDIR(info.st_mode):
                raise PermissionDenied(
                    "Patch paths cannot traverse links or special files"
                )
        if path.resolve(strict=True) != path:
            raise PermissionDenied("Patch path cannot be redirected")
        return path / parts[-1]
    except (OSError, RuntimeError):
        raise PermissionDenied(
            "Patch paths require an existing safe parent directory"
        ) from None


def read_image(root: Path, relative: str) -> FileImage:
    path = checked_path(root, relative)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return FileImage.capture(None)
    if redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PermissionDenied("Patch can access only private regular files")
    if info.st_size > MAX_FILE_BYTES:
        raise ToolError("Patch file exceeds the size limit")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or path.resolve(strict=True) != path:
            raise StateConflict("Patch file changed while being opened")
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ToolError("Patch file exceeds the size limit")
    return FileImage.capture(data, stat.S_IMODE(info.st_mode))


def replace_bytes(path: Path, data: bytes, mode: int) -> None:
    descriptor, filename = tempfile.mkstemp(prefix=".cqh-write-", dir=path.parent)
    temp = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temp.chmod(mode)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def write_image(root: Path, relative: str, before: FileImage, after: FileImage) -> None:
    path = checked_path(root, relative)
    if read_image(root, relative) != before:
        raise StateConflict("Workspace file no longer matches its expected image")
    content = after.bytes()
    if content is None:
        if before.content is not None:
            path.unlink()
    elif after.mode is not None:
        replace_bytes(path, content, after.mode)
    else:
        raise ToolError("Patch image is missing file mode")


def text_lines(data: bytes | None) -> list[str]:
    if data is None:
        return []
    if len(data) > MAX_FILE_BYTES or b"\0" in data:
        raise ToolError("Patch supports bounded UTF-8 text only")
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise ToolError("Patch supports bounded UTF-8 text only") from None
    parts = text.split("\n")
    return [line + "\n" for line in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def blob_id(data: bytes | None) -> str:
    if data is None:
        return "0" * 40
    return hashlib.sha1(
        f"blob {len(data)}\0".encode() + data, usedforsecurity=False
    ).hexdigest()


def diff_for(change: FileChange) -> Iterator[str]:
    old, new = change.before.bytes(), change.after.bytes()
    path = change.path
    yield f"diff --git a/{path} b/{path}\n"
    if old is None:
        yield "new file mode 100644\n"
    elif new is None:
        yield (
            "deleted file mode "
            + ("100755" if (change.before.mode or 0) & 0o111 else "100644")
            + "\n"
        )
    if old is None or new is None:
        yield f"index {blob_id(old)}..{blob_id(new)}\n"
    for line in unified_diff(
        text_lines(old),
        text_lines(new),
        fromfile="/dev/null" if old is None else f"a/{path}",
        tofile="/dev/null" if new is None else f"b/{path}",
    ):
        yield line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"

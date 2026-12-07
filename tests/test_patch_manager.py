import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from code_quality_harness.domain.errors import (
    PermissionDenied,
    StateConflict,
    ToolError,
)
from code_quality_harness.gateway import patch_workspace
from code_quality_harness.skills.code_refactor import PatchManager

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None, reason="Git CLI unavailable"
)


def git(root: Path, *args: str) -> bytes:
    return subprocess.run(
        [
            "git",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.hooksPath=" + str(root / "no-hooks"),
            *args,
        ],
        cwd=root,
        check=True,
        capture_output=True,
    ).stdout


@pytest.fixture
def repository(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "source"
    state = tmp_path / "state"
    source.mkdir()
    state.mkdir()
    git(source, "init")
    (source / "first.txt").write_bytes(b"first\n")
    (source / "second.txt").write_bytes(b"second without newline")
    git(source, "add", "first.txt", "second.txt")
    git(
        source,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "-m",
        "base",
    )
    return source, state


def test_patch_lifecycle_preserves_source_and_records_diff(
    repository: tuple[Path, Path],
) -> None:
    source, state = repository
    (source / "first.txt").write_bytes(b"user edits\n")
    (source / "untracked.txt").write_bytes(b"user file\n")
    original_index = (source / ".git" / "index").read_bytes()
    commit = git(source, "rev-parse", "HEAD").decode().strip()
    manager = PatchManager.start(
        source, state, {"first.txt", "second.txt", "created.txt"}
    )
    assert manager.metadata().baseline_commit == commit
    assert manager.metadata().source_status == {" M": 1, "??": 1}
    assert (manager.root / "first.txt").read_bytes() == b"first\n"
    assert (manager.root / ".git").is_file()
    draft = manager.create(
        {"first.txt": b"new first\n", "second.txt": None, "created.txt": b"added\n"}
    )
    assert manager.inspect(draft.patch_id) == draft
    assert "No newline at end of file" in draft.diff
    diff_file = manager.session / "inspection.patch"
    diff_file.write_bytes(draft.diff.encode())
    git(manager.root, "apply", "--check", str(diff_file))
    with pytest.raises(PermissionDenied):
        manager.apply(draft.patch_id, approved_digest="wrong")
    manager.apply(draft.patch_id, approved_digest=draft.patch_id)
    records = {record.path: record for record in manager.change_records(draft.patch_id)}
    assert records["first.txt"].before_sha256 != records["first.txt"].after_sha256
    assert records["second.txt"].after_sha256 is None
    assert records["created.txt"].before_sha256 is None
    assert (manager.root / "first.txt").read_bytes() == b"new first\n"
    assert not (manager.root / "second.txt").exists()
    assert (manager.root / "created.txt").read_bytes() == b"added\n"
    assert manager.metadata().states[draft.patch_id] == "APPLIED"
    manager.rollback(draft.patch_id, approved_digest=draft.patch_id)
    assert manager.metadata().states[draft.patch_id] == "ROLLED_BACK"
    assert (manager.root / "second.txt").read_bytes() == b"second without newline"
    assert not (manager.root / "created.txt").exists()
    assert (source / "first.txt").read_bytes() == b"user edits\n"
    assert (source / "untracked.txt").read_bytes() == b"user file\n"
    assert (source / ".git" / "index").read_bytes() == original_index
    assert not (source / ".git" / "worktrees").exists()


def test_denials_and_reverse_order(repository: tuple[Path, Path]) -> None:
    source, state = repository
    with pytest.raises(PermissionDenied):
        PatchManager.start(source, state, {"../../escape"})
    with pytest.raises(PermissionDenied):
        PatchManager.start(source, source, {"first.txt"})
    manager = PatchManager.start(source, state, {"first.txt", "new.txt"})
    with pytest.raises(PermissionDenied):
        manager.create({"second.txt": None})
    first = manager.create({"first.txt": b"first edit\n"})
    manager.apply(first.patch_id, approved_digest=first.patch_id)
    second = manager.create({"new.txt": b"ours\n"})
    (manager.root / "new.txt").write_bytes(b"unknown\n")
    with pytest.raises(StateConflict):
        manager.apply(second.patch_id, approved_digest=second.patch_id)
    assert (manager.root / "new.txt").read_bytes() == b"unknown\n"
    (manager.root / "new.txt").unlink()
    manager.apply(second.patch_id, approved_digest=second.patch_id)
    with pytest.raises(StateConflict):
        manager.rollback(first.patch_id, approved_digest=first.patch_id)
    (manager.root / "new.txt").write_bytes(b"another user\n")
    with pytest.raises(StateConflict):
        manager.rollback(second.patch_id, approved_digest=second.patch_id)
    assert (manager.root / "new.txt").read_bytes() == b"another user\n"


def test_failed_write_and_reopen_recovery(
    repository: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    source, state = repository
    manager = PatchManager.start(source, state, {"first.txt", "second.txt"})
    draft = manager.create({"first.txt": b"new first\n", "second.txt": b"new second\n"})
    write = patch_workspace.write_image

    def fail(root, path, before, after):
        if path == "second.txt":
            raise OSError("fixture")
        write(root, path, before, after)

    with monkeypatch.context() as patch:
        patch.setattr(patch_workspace, "write_image", fail)
        with pytest.raises(ToolError, match="prior state was restored"):
            manager.apply(draft.patch_id, approved_digest=draft.patch_id)
    assert (manager.root / "first.txt").read_bytes() == b"first\n"

    def interrupt(root, path, before, after):
        if path == "second.txt":
            raise KeyboardInterrupt
        write(root, path, before, after)

    with monkeypatch.context() as patch:
        patch.setattr(patch_workspace, "write_image", interrupt)
        with pytest.raises(KeyboardInterrupt):
            manager.apply(draft.patch_id, approved_digest=draft.patch_id)
    reopened = PatchManager(manager.session)
    assert reopened.metadata().states[draft.patch_id] == "APPLYING"
    assert reopened.recover()
    assert reopened.metadata().states[draft.patch_id] == "DRAFT"
    assert (reopened.root / "first.txt").read_bytes() == b"first\n"
    assert not reopened.recover()
    with sqlite3.connect(reopened.session / "writer.sqlite3") as lock:
        lock.execute("BEGIN IMMEDIATE")
        with pytest.raises(StateConflict, match="already has a writer"):
            reopened.metadata()


def test_empty_file_patch_and_hardlink_rejection(repository: tuple[Path, Path]) -> None:
    source, state = repository
    manager = PatchManager.start(source, state, {"empty.txt", "new.txt"})
    patch = manager.create({"empty.txt": b""})
    diff_file = manager.session / "empty.patch"
    diff_file.write_bytes(patch.diff.encode())
    git(manager.root, "apply", "--check", str(diff_file))
    manager.apply(patch.patch_id, approved_digest=patch.patch_id)
    assert (manager.root / "empty.txt").read_bytes() == b""
    os.link(source / "first.txt", manager.root / "new.txt")
    with pytest.raises(PermissionDenied):
        manager.create({"new.txt": b"should not write"})
    assert (source / "first.txt").read_bytes() == b"first\n"


def test_repo_filters_are_rejected_before_checkout(
    repository: tuple[Path, Path],
) -> None:
    source, state = repository
    git(source, "config", "filter.untrusted.clean", "forbidden-filter")
    with pytest.raises(PermissionDenied, match="unsupported filters"):
        PatchManager.start(source, state, {"first.txt"})
    assert not list(state.iterdir())


def test_non_git_source_is_isolated_by_copy(tmp_path: Path) -> None:
    source = tmp_path / "plain"
    state = tmp_path / "state"
    source.mkdir()
    state.mkdir()
    (source / "app.txt").write_bytes(b"original\n")
    (source / "__pycache__").mkdir()
    (source / "__pycache__" / "app.pyc").write_bytes(b"ignored")
    manager = PatchManager.start(source, state, {"app.txt", "created.txt"})
    assert manager.metadata().baseline_commit.startswith("nogit:")
    assert manager.metadata().source_status == {}
    assert (manager.root / "app.txt").read_bytes() == b"original\n"
    assert not (manager.root / "__pycache__").exists()
    draft = manager.create({"app.txt": b"patched\n", "created.txt": b"new\n"})
    manager.apply(draft.patch_id, approved_digest=draft.patch_id)
    assert (manager.root / "app.txt").read_bytes() == b"patched\n"
    manager.rollback(draft.patch_id, approved_digest=draft.patch_id)
    assert (manager.root / "app.txt").read_bytes() == b"original\n"
    assert not (manager.root / "created.txt").exists()
    assert (source / "app.txt").read_bytes() == b"original\n"

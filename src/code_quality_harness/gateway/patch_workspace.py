import hashlib
import os
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from code_quality_harness.domain.errors import (
    PermissionDenied,
    StateConflict,
    ToolError,
)
from code_quality_harness.domain.patch import (
    ChangeRecord,
    FileChange,
    FileImage,
    PatchRecord,
    PatchSession,
    PatchState,
)
from code_quality_harness.gateway.patch_files import (
    MAX_FILE_BYTES,
    diff_for,
    patch_path,
    read_image,
    replace_bytes,
    write_image,
)
from code_quality_harness.gateway.patch_git import PatchGit

MAX_PATCH_FILES = 64
MAX_PATCH_BYTES = 8 * 1024 * 1024

# Non-Git sources are isolated by copying the tree; their baseline is a synthetic
# tree token instead of a commit SHA.
NON_GIT_PREFIX = "nogit:"
_IGNORED_TREE_NAMES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest-tmp",
    ".tox",
    ".eggs",
    ".idea",
    ".vscode",
    "target",
    "node_modules",
    "dist",
    "build",
}
_IGNORED_TREE_SUFFIXES = (".egg-info",)


def _ignored(parts: tuple[str, ...]) -> bool:
    return any(
        part in _IGNORED_TREE_NAMES or part.endswith(_IGNORED_TREE_SUFFIXES)
        for part in parts
    )


def tree_token(directory: Path) -> str:
    """Stable fingerprint of a directory tree, used as a non-Git baseline."""
    digest = hashlib.sha256()
    base = directory.resolve()
    for path in sorted(
        base.rglob("*"), key=lambda item: item.relative_to(base).as_posix()
    ):
        if not path.is_file():
            continue
        relative = path.relative_to(base)
        if _ignored(relative.parts):
            continue
        digest.update(relative.as_posix().encode())
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return NON_GIT_PREFIX + digest.hexdigest()


def _copy_tree(source: Path, destination: Path) -> None:
    def ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if _ignored((name,))}

    shutil.copytree(source, destination, ignore=ignore, symlinks=False)


def make_record(changes: tuple[FileChange, ...]) -> PatchRecord:
    diff = "".join(line for change in changes for line in diff_for(change))
    digest = hashlib.sha256()
    digest.update(diff.encode())
    for change in changes:
        digest.update(change.model_dump_json().encode())
    return PatchRecord(patch_id=digest.hexdigest(), changes=changes, diff=diff)


class PatchWorkspace:
    def __init__(
        self,
        session: Path,
        *,
        max_files: int = MAX_PATCH_FILES,
        max_bytes: int = MAX_PATCH_BYTES,
    ) -> None:
        if (
            not session.is_absolute()
            or session.resolve() != session
            or not session.is_dir()
        ):
            raise PermissionDenied(
                "Patch session must be an isolated canonical directory"
            )
        self.session = session
        self.max_files = max_files
        self.max_bytes = max_bytes
        self.root = session / "worktree"
        if self.root.resolve() != self.root or not self.root.is_dir():
            raise PermissionDenied("Patch worktree is missing or redirected")

    @classmethod
    def start(
        cls,
        source: Path,
        state_root: Path,
        whitelist: set[str],
        *,
        max_files: int = MAX_PATCH_FILES,
        max_bytes: int = MAX_PATCH_BYTES,
    ) -> "PatchWorkspace":
        if (
            not source.is_absolute()
            or source.drive.startswith("\\\\")
            or source.resolve() != source
            or not source.is_dir()
        ):
            raise PermissionDenied("Source must be a canonical repository directory")
        if (
            not state_root.is_absolute()
            or state_root.drive.startswith("\\\\")
            or state_root.resolve() != state_root
            or state_root.is_relative_to(source)
            or not state_root.is_dir()
        ):
            raise PermissionDenied(
                "State root must be an existing canonical directory outside the source"
            )
        allowed = {patch_path(path) for path in whitelist}
        if (
            not allowed
            or len(allowed) > max_files
            or len({p.casefold() for p in allowed}) != len(allowed)
        ):
            raise PermissionDenied(
                "Patch whitelist is empty, ambiguous or exceeds the file limit"
            )
        try:
            git: PatchGit | None = PatchGit()
        except ToolError:
            git = None
        if git is not None and (source / ".git").is_dir():
            # Any PermissionDenied from a hostile/incompatible Git root must propagate.
            commit, status = git.inspect(source)
            session = Path(tempfile.mkdtemp(prefix="cqh-patch-", dir=state_root))
            workspace = git.create_worktree(source, session, commit)
        else:
            # Non-Git source (or no Git CLI): isolate a private copy of the tree.
            commit, status = None, {}
            session = Path(tempfile.mkdtemp(prefix="cqh-patch-", dir=state_root))
            workspace = session / "worktree"
            _copy_tree(source, workspace)
            commit = tree_token(source)
        result = cls(session, max_files=max_files, max_bytes=max_bytes)
        baseline = {path: read_image(workspace, path) for path in sorted(allowed)}
        if (
            sum(len(image.content or "") for image in baseline.values())
            > max_bytes
        ):
            raise ToolError("Patch backup exceeds the aggregate size limit")
        result._save(
            PatchSession(
                source=str(source),
                baseline_commit=commit,
                source_status=status,
                baseline=baseline,
            )
        )
        return result

    @contextmanager
    def _lock(self) -> Iterator[None]:
        db = self.session / "writer.sqlite3"
        try:
            connection = sqlite3.connect(db, timeout=0, isolation_level=None)
            try:
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                connection.close()
                raise StateConflict("Patch worktree already has a writer") from None
        except sqlite3.Error:
            raise ToolError("Patch lock is unavailable") from None
        try:
            yield
        finally:
            connection.close()

    def _save(self, state: PatchSession) -> None:
        replace_bytes(
            self.session / "journal.json", state.model_dump_json().encode(), 0o600
        )

    def _load(self) -> PatchSession:
        state = PatchSession.model_validate_json(
            (self.session / "journal.json").read_bytes()
        )
        if (
            self.root.is_relative_to(Path(state.source))
            or self.root.resolve() != self.root
        ):
            raise PermissionDenied(
                "Patch worktree overlaps the source or was redirected"
            )
        if not state.baseline_commit.startswith(
            NON_GIT_PREFIX
        ) and PatchGit().head(self.root) != state.baseline_commit:
            raise StateConflict("Worktree HEAD no longer matches its original commit")
        return state

    def metadata(self) -> PatchSession:
        with self._lock():
            return self._load()

    def validate_candidate(self) -> tuple[str, ...]:
        with self._lock():
            state = self._load()
            if self._pending(state):
                raise StateConflict("Recover the pending workspace operation first")
            expected = self._expected(state)
            self._check_paths(expected)
            allowed = {
                path
                for path, image in expected.items()
                if image != state.baseline[path]
            }
            if state.baseline_commit.startswith(NON_GIT_PREFIX):
                return state.applied
            changed = {
                path
                for _, path in PatchGit().status_entries(
                    self.root, include_ignored=True
                )
            }
            if not changed.issubset(allowed):
                raise StateConflict(
                    "Candidate contains changes outside the approved patch history"
                )
            return state.applied

    def _find(self, state: PatchSession, patch_id: str) -> PatchRecord:
        record = next(
            (patch for patch in state.patches if patch.patch_id == patch_id), None
        )
        if record is None or record != make_record(record.changes):
            raise StateConflict(
                "Patch is missing or its diff does not match its approved digest"
            )
        if not {item.path for item in record.changes}.issubset(state.baseline):
            raise PermissionDenied(
                "Patch contains paths outside the workspace whitelist"
            )
        return record

    def _expected(self, state: PatchSession) -> dict[str, FileImage]:
        expected = dict(state.baseline)
        for patch_id in state.applied:
            expected.update(
                {item.path: item.after for item in self._find(state, patch_id).changes}
            )
        return expected

    def _check_paths(self, images: Mapping[str, FileImage]) -> None:
        for path, image in images.items():
            if read_image(self.root, path) != image:
                raise StateConflict(
                    "Workspace has changes outside the managed patch history"
                )

    @staticmethod
    def _pending(state: PatchSession) -> list[str]:
        return [
            key
            for key, status in state.states.items()
            if status in {"APPLYING", "ROLLING_BACK"}
        ]

    def read_files(self, paths: set[str]) -> dict[str, FileImage]:
        with self._lock():
            state = self._load()
            if self._pending(state):
                raise StateConflict("Recover the pending workspace operation first")
            if not paths.issubset(state.baseline):
                raise PermissionDenied(
                    "Read request contains paths outside the workspace whitelist"
                )
            expected = self._expected(state)
            images = {path: expected[path] for path in sorted(paths)}
            self._check_paths(images)
            return images

    def create(
        self,
        replacements: Mapping[str, bytes | None],
        *,
        expected_images: Mapping[str, FileImage] | None = None,
    ) -> PatchRecord:
        with self._lock():
            state = self._load()
            if self._pending(state):
                raise StateConflict(
                    "Recover the pending change before generating a new patch"
                )
            if not set(replacements).issubset(state.baseline):
                raise PermissionDenied(
                    "Patch contains paths outside the workspace whitelist"
                )
            if (
                sum(len(data or b"") for data in replacements.values())
                > self.max_bytes
            ):
                raise ToolError("Patch exceeds the aggregate size limit")
            expected = self._expected(state)
            if expected_images is not None and (
                set(expected_images) != set(replacements)
                or any(
                    expected[path] != image for path, image in expected_images.items()
                )
            ):
                raise StateConflict("Patch inputs changed since they were read")
            self._check_paths({path: expected[path] for path in replacements})
            changes = []
            for path, data in sorted(replacements.items()):
                before = expected[path]
                if data is not None and len(data) > MAX_FILE_BYTES:
                    raise ToolError("Patch file exceeds the size limit")
                mode = (
                    None
                    if data is None
                    else before.mode or (0o666 if os.name == "nt" else 0o644)
                )
                after = FileImage.capture(data, mode)
                if before != after:
                    changes.append(FileChange(path=path, before=before, after=after))
            if not changes:
                raise ToolError("Patch contains no changes")
            record = make_record(tuple(changes))
            if record.patch_id not in state.states:
                self._save(
                    state.model_copy(
                        update={
                            "patches": (*state.patches, record),
                            "states": {**state.states, record.patch_id: "DRAFT"},
                        }
                    )
                )
            return record

    def inspect(self, patch_id: str) -> PatchRecord:
        with self._lock():
            return self._find(self._load(), patch_id)

    def change_records(self, patch_id: str) -> tuple[ChangeRecord, ...]:
        with self._lock():
            state = self._load()
            patch = self._find(state, patch_id)
            return tuple(
                ChangeRecord(
                    path=change.path,
                    patch_id=patch_id,
                    status=state.states[patch_id],
                    before_sha256=change.before.digest(),
                    after_sha256=change.after.digest(),
                )
                for change in patch.changes
            )

    def apply(self, patch_id: str, *, approved_digest: str) -> None:
        self._change(patch_id, approved_digest, rollback=False)

    def rollback(self, patch_id: str, *, approved_digest: str) -> None:
        self._change(patch_id, approved_digest, rollback=True)

    def apply_verified(
        self,
        patch_id: str,
        *,
        approved_digest: str,
        before: Callable[[], None],
        after: Callable[[], None],
        expected_sha256: Mapping[str, str | None],
    ) -> None:
        self._change(
            patch_id,
            approved_digest,
            rollback=False,
            before=before,
            after=after,
            expected_sha256=expected_sha256,
        )

    def _change(
        self,
        patch_id: str,
        approved_digest: str,
        *,
        rollback: bool,
        before: Callable[[], None] | None = None,
        after: Callable[[], None] | None = None,
        expected_sha256: Mapping[str, str | None] | None = None,
    ) -> None:
        if patch_id != approved_digest:
            raise PermissionDenied("Approval must match the exact patch digest")
        with self._lock():
            state = self._load()
            if self._pending(state):
                raise StateConflict("Recover the pending workspace operation first")
            record = self._find(state, patch_id)
            if rollback:
                if not state.applied or state.applied[-1] != patch_id:
                    raise StateConflict(
                        "Only the latest applied patch can be rolled back"
                    )
            elif state.states[patch_id] not in {"DRAFT", "ROLLED_BACK"}:
                raise StateConflict("Patch is already applied")
            old = {
                change.path: change.after if rollback else change.before
                for change in record.changes
            }
            new = {
                change.path: change.before if rollback else change.after
                for change in record.changes
            }
            expected = self._expected(state)
            if any(expected[path] != image for path, image in old.items()):
                raise StateConflict("Patch does not match the current managed baseline")
            self._check_paths(old)
            if expected_sha256 is not None:
                for path, digest in expected_sha256.items():
                    if (
                        path not in expected
                        or read_image(self.root, path).digest() != digest
                    ):
                        raise StateConflict(
                            "Semantic analysis inputs changed before execution"
                        )
            if before is not None:
                before()
                self._check_paths(old)
            intermediate: PatchState = "ROLLING_BACK" if rollback else "APPLYING"
            completed: PatchState = "ROLLED_BACK" if rollback else "APPLIED"
            retry_state = state.model_copy(
                update={
                    "states": {**state.states, patch_id: intermediate},
                    "pending_previous": state.states[patch_id],
                }
            )
            self._save(retry_state)
            try:
                for path in old:
                    write_image(self.root, path, old[path], new[path])
                self._check_paths(new)
                if after is not None:
                    after()
                    self._check_paths(new)
                self._save(
                    state.model_copy(
                        update={
                            "states": {**state.states, patch_id: completed},
                            "applied": state.applied[:-1]
                            if rollback
                            else (*state.applied, patch_id),
                        }
                    )
                )
            except Exception:
                self._restore(retry_state, patch_id)
                raise ToolError(
                    "Patch operation failed and its prior state was restored"
                ) from None

    def recover(self) -> bool:
        with self._lock():
            state = self._load()
            pending = self._pending(state)
            if not pending:
                return False
            if len(pending) != 1:
                raise StateConflict("Patch journal has conflicting pending operations")
            self._restore(state, pending[0])
            return True

    def _restore(self, state: PatchSession, patch_id: str) -> None:
        record = self._find(state, patch_id)
        rolling_back = state.states[patch_id] == "ROLLING_BACK"
        original = {
            change.path: change.after if rolling_back else change.before
            for change in record.changes
        }
        changed = {
            change.path: change.before if rolling_back else change.after
            for change in record.changes
        }
        current = {path: read_image(self.root, path) for path in original}
        if any(
            image not in (original[path], changed[path])
            for path, image in current.items()
        ):
            raise StateConflict(
                "Recovery found unknown changes; journal retained for review"
            )
        for path in reversed(tuple(original)):
            if current[path] != original[path]:
                write_image(self.root, path, current[path], original[path])
        self._check_paths(original)
        previous = state.pending_previous
        if previous not in ({"APPLIED"} if rolling_back else {"DRAFT", "ROLLED_BACK"}):
            raise StateConflict("Patch journal is missing its previous state")
        self._save(
            state.model_copy(
                update={
                    "states": {**state.states, patch_id: previous},
                    "pending_previous": None,
                }
            )
        )

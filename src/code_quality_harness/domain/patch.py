import base64
import hashlib
from typing import Literal

from code_quality_harness.domain.models import Contract, Digest

PatchState = Literal["DRAFT", "APPLYING", "APPLIED", "ROLLING_BACK", "ROLLED_BACK"]


class FileImage(Contract):
    content: str | None
    mode: int | None

    @classmethod
    def capture(cls, content: bytes | None, mode: int | None = None) -> "FileImage":
        return cls(
            content=base64.b64encode(content).decode("ascii")
            if content is not None
            else None,
            mode=mode,
        )

    def bytes(self) -> bytes | None:
        return (
            base64.b64decode(self.content, validate=True)
            if self.content is not None
            else None
        )

    def digest(self) -> str | None:
        data = self.bytes()
        return hashlib.sha256(data).hexdigest() if data is not None else None


class FileChange(Contract):
    path: str
    before: FileImage
    after: FileImage


class PatchRecord(Contract):
    patch_id: Digest
    changes: tuple[FileChange, ...]
    diff: str


class ChangeRecord(Contract):
    path: str
    patch_id: Digest
    status: PatchState
    before_sha256: Digest | None
    after_sha256: Digest | None


class PatchSession(Contract):
    source: str
    baseline_commit: str
    source_status: dict[str, int]
    baseline: dict[str, FileImage]
    patches: tuple[PatchRecord, ...] = ()
    states: dict[str, PatchState] = {}
    applied: tuple[Digest, ...] = ()
    pending_previous: PatchState | None = None

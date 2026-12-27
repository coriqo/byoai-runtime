"""An approval is good for one call.

A human's decision reaches the gate as ``{request_id: "approved"}``, and the
request id is the same for an identical call. So the host writes each use down,
and the next identical call gets a new request id that needs its own decision.

The record is an append-only file under ``BYOAI_RECORDER_DIR`` (default
``~/.byoai/recorder``), so it survives a restart and is shared by processes on
the host. It is local: hosts that do not share the directory each honour the
approval once. A use that cannot be recorded does not let the call run.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows: one process is still covered
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger(__name__)

FILE_NAME = "approval_uses.jsonl"
_thread_lock = threading.Lock()


def default_path() -> Path:
    base = os.getenv("BYOAI_RECORDER_DIR") or str(Path.home() / ".byoai" / "recorder")
    return Path(base) / FILE_NAME


def nth_request_id(base_id: str, uses: int) -> str:
    """The request id for a call that has used ``uses`` approvals already."""
    if uses == 0:
        return base_id
    return hashlib.sha256(f"{base_id}:{uses}".encode()).hexdigest()[:32]


class ApprovalUses:
    def __init__(self, path: str | Path | None = None) -> None:
        self._path = None if path is None else Path(path)

    @property
    def path(self) -> Path:
        return self._path or default_path()

    def count(self, agent_id: str | None, base_id: str) -> int | None:
        """Approvals already used for this call. ``None``: the record cannot
        be read, so no approval may be honoured."""
        try:
            if not self.path.exists():
                return 0
            with self._locked() as handle:
                return _count(handle, _line(agent_id, base_id))
        except OSError:
            log.exception("coriqo: cannot read the approval use record %s", self.path)
            return None

    def claim(self, agent_id: str | None, base_id: str, uses: int) -> bool:
        """Record use number ``uses + 1``. False if another caller took it
        first or it could not be made durable."""
        line = _line(agent_id, base_id)
        try:
            with self._locked() as handle:
                if _count(handle, line) != uses:
                    return False
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size:
                    handle.seek(size - 1)
                    if handle.read(1) != b"\n":
                        line = b"\n" + line  # a torn earlier write
                handle.write(line + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            return True
        except OSError:
            log.exception("coriqo: cannot record an approval use in %s", self.path)
            return False

    @contextlib.contextmanager
    def _locked(self) -> Iterator[IO[Any]]:
        with _thread_lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a+b") as handle:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_EX)
                yield handle


def _line(agent_id: str | None, base_id: str) -> bytes:
    return json.dumps([agent_id or "", base_id]).encode()


def _count(handle: IO[Any], line: bytes) -> int:
    handle.seek(0)
    return sum(1 for row in handle if row.rstrip(b"\n") == line)

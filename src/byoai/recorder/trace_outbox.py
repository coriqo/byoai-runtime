"""Runs waiting to be published to Coriqo, kept on disk until Coriqo has them.

``publish_session`` writes a run here before its first request. If the process
stops or Coriqo cannot be reached, the next publish sends the same bodies to
the same trajectory. Coriqo records a step of a trajectory once, so
``(trajectory_id, step_index)`` is each trace's idempotency key: a resend of
steps it already holds is refused as a duplicate, not recorded twice.

One gap remains: if the answer to opening the trajectory is lost, the retry
opens another one and the first stays empty.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .receipts import _lock_for

try:  # POSIX only; elsewhere the in-process lock is the only guard.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

PENDING, DONE, REJECTED = "pending", "done", "rejected"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    destination TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    trajectory_id TEXT,
    payload_mode TEXT NOT NULL,
    bodies TEXT NOT NULL,
    opening TEXT NOT NULL,
    ended_at TEXT,
    sent INTEGER NOT NULL DEFAULT 0,
    recorded INTEGER NOT NULL DEFAULT 0,
    flagged INTEGER NOT NULL DEFAULT 0
)
"""


@dataclass(frozen=True, slots=True)
class QueuedRun:
    id: int
    agent_id: str
    session_id: str
    #: The server and tenant the run was prepared for; it is sent nowhere else.
    destination: str
    state: str
    trajectory_id: str | None
    payload_mode: str
    bodies: list[dict[str, Any]]
    #: The arguments ``open_trajectory`` is called with.
    opening: dict[str, Any]
    ended_at: str | None
    #: How many of ``bodies`` Coriqo has answered for.
    sent: int
    recorded: int
    flagged: int


def outbox_path_for(ledger_path: str | Path) -> Path:
    p = Path(ledger_path)
    return p.with_name(p.name + ".traces.db")


class TraceOutbox:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = _lock_for(self.path)
        os.makedirs(self.path.parent, exist_ok=True)
        # A run holds its final output as published: keep the file to its owner.
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        with self._db() as db:
            db.execute(_SCHEMA)

    @classmethod
    def for_ledger(cls, ledger: Any) -> TraceOutbox:
        return cls(outbox_path_for(ledger.path))

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        try:
            with conn:  # commits, or rolls back on error
                yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def publishing(self) -> Iterator[None]:
        """Held for one publish, so two publishers never send one run at once."""
        with self._lock:
            if fcntl is None:
                yield
                return
            with open(self.path.with_name(self.path.name + ".lock"), "a") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                yield

    def add(
        self, agent_id: str, session_id: str, *, destination: str, payload_mode: str,
        bodies: list[dict[str, Any]], opening: dict[str, Any], ended_at: str | None,
    ) -> QueuedRun:
        with self._db() as db:
            db.execute(
                "INSERT INTO runs (agent_id, session_id, destination, payload_mode, bodies, "
                "opening, ended_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (agent_id, session_id, destination, payload_mode, json.dumps(bodies, default=str),
                 json.dumps(opening), ended_at),
            )
        run = self.latest(agent_id, session_id, destination)
        assert run is not None
        return run

    def latest(self, agent_id: str, session_id: str, destination: str) -> QueuedRun | None:
        """The newest run of this session there that Coriqo did not refuse."""
        found = self._select("WHERE agent_id = ? AND session_id = ? AND destination = ? "
                             "AND state != 'rejected' ORDER BY id DESC LIMIT 1",
                             (agent_id, session_id, destination))
        return found[0] if found else None

    def pending(self) -> list[QueuedRun]:
        return self._select("WHERE state = ? ORDER BY id", (PENDING,))

    def _select(self, where: str, params: tuple[Any, ...]) -> list[QueuedRun]:
        with self._db() as db:
            rows = db.execute(
                "SELECT id, agent_id, session_id, destination, state, trajectory_id, payload_mode, bodies, "
                f"opening, ended_at, sent, recorded, flagged FROM runs {where}", params,
            ).fetchall()
        return [
            QueuedRun(*r[:7], json.loads(r[7]), json.loads(r[8]), *r[9:])  # type: ignore[arg-type]
            for r in rows
        ]

    def opened(self, run_id: int, trajectory_id: str) -> None:
        self._update(run_id, trajectory_id=trajectory_id)

    def progress(self, run_id: int, *, sent: int, recorded: int, flagged: int) -> None:
        self._update(run_id, sent=sent, recorded=recorded, flagged=flagged)

    def finish(self, run_id: int, state: str) -> None:
        self._update(run_id, state=state)

    def _update(self, run_id: int, **values: Any) -> None:
        columns = ", ".join(f"{name} = ?" for name in values)
        with self._db() as db:
            db.execute(f"UPDATE runs SET {columns} WHERE id = ?", (*values.values(), run_id))

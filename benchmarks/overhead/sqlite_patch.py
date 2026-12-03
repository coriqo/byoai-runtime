"""Benchmark-only: change the SQLite ``synchronous`` level the ledger asks for.

The shipped ledger hard-codes ``PRAGMA synchronous=NORMAL`` (ledger.py) and has
no setting for it. To measure what a stronger setting would cost, this module
swaps the ``sqlite3.connect`` the ledger calls for one whose connection rewrites
exactly that pragma. It is NOT part of byoai-runtime and changes nothing else.
Active only when ``BENCH_SQLITE_SYNCHRONOUS`` is NORMAL, FULL or EXTRA.
"""

from __future__ import annotations

import os
import sqlite3

LEVELS = {"OFF", "NORMAL", "FULL", "EXTRA"}


def install(level: str | None = None) -> str | None:
    level = (level or os.environ.get("BENCH_SQLITE_SYNCHRONOUS") or "").upper() or None
    if level is None:
        return None
    if level not in LEVELS:
        raise SystemExit(f"BENCH_SQLITE_SYNCHRONOUS={level!r} is not one of {sorted(LEVELS)}")
    real_connect = sqlite3.connect

    class _Conn(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):  # type: ignore[override]
            if isinstance(sql, str) and sql.strip().upper().replace(" ", "") == "PRAGMASYNCHRONOUS=NORMAL":
                sql = f"PRAGMA synchronous={level}"
            return super().execute(sql, *args, **kwargs)

    def connect(*args, **kwargs):
        kwargs.setdefault("factory", _Conn)
        return real_connect(*args, **kwargs)

    sqlite3.connect = connect  # type: ignore[assignment]
    return level

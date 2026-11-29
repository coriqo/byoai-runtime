"""Instrumentation hook: an agent framework reports that a tool it ran finished.

For agents that call tools outside MCP, where the interposer sees nothing. One
call after the tool returns::

    from byoai.integrations.shield_instrument import report_tool_executed
    report_tool_executed("lookup_order", app="my-agent")

writes one ``tool.reported`` row to the local Shield ledger. Shield shows it as
**"Reported by the app"**. It is the app's own word: it never raises the
"confirmed run" counter, which counts only calls the MCP interposer saw the
child server answer. The row holds the tool name, a call id and a yes/no
outcome. Arguments and results are not parameters, so they cannot be written.

Local only, and no network: the hook appends to the ledger file, so it is
authenticated the way every other local writer is, by who can write that file.
It refuses (``PermissionError``) when the ledger's directory is not owned by
the caller or is writable by group or others, or when the ledger is a symlink.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
import uuid
from pathlib import Path

__all__ = ["report_tool_executed"]

_TOOL = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_CALL = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _ledger(ledger: str | Path | None) -> Path:
    if ledger is not None:
        return Path(ledger)
    from .shield import DATA_DIR
    return Path(os.environ.get("BYOAI_SHIELD_LEDGER") or DATA_DIR / "captures.jsonl")


def _check_writer(path: Path) -> None:
    """Fail closed unless ``path`` sits where only this user can write."""
    parent = path.parent
    try:
        pst = parent.stat()
    except OSError as exc:
        raise PermissionError(f"Shield directory not usable: {parent}") from exc
    if hasattr(os, "geteuid"):
        if pst.st_uid != os.geteuid():
            raise PermissionError("Shield directory is not owned by this user")
        if pst.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise PermissionError("Shield directory is writable by other users")
    if path.is_symlink():
        raise PermissionError("Shield ledger is a symlink")


def report_tool_executed(tool: str, *, call_id: str | None = None, ok: bool = True,
                         app: str | None = None, ledger: str | Path | None = None) -> str:
    """Report "``tool`` executed, result received" to the local Shield.

    ``ok=False`` reports that it ran and failed. ``app`` names the reporting
    agent (letters, digits and ``_.:-``, at most 48). Returns the call id used
    (generated when ``call_id`` is not given). Raises ``ValueError`` for a name
    or id that does not fit, ``PermissionError`` as above. Nothing else about
    the call is accepted or stored.
    """
    if not (isinstance(tool, str) and _TOOL.fullmatch(tool)):
        raise ValueError("tool must be 1-48 characters of letters, digits and _.:-")
    cid = call_id if call_id is not None else "rep-" + uuid.uuid4().hex[:12]
    if not (isinstance(cid, str) and _CALL.fullmatch(cid)):
        raise ValueError("call_id must be 1-64 characters of letters, digits, _ and -")
    row: dict = {"kind": "tool.reported", "wall_clock": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "tool": tool, "call_id": cid, "reported_by": "app", "ok": bool(ok)}
    if app is not None:
        if not (isinstance(app, str) and _TOOL.fullmatch(app)):
            raise ValueError("app must be 1-48 characters of letters, digits and _.:-")
        row["identity"] = {"client_name": app}
    path = _ledger(ledger)
    _check_writer(path)
    line = (json.dumps(row, sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return cid

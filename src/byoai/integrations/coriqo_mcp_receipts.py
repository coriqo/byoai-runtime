"""coriqo-mcp device receipts: tool rows sealed by Shield, sent after the run.

Off unless ``--shield-dir`` is given. For each ``tools/call`` the gate decides,
this writes (1) for an allowed call, a ``tool_use`` ledger event that holds only
the tool name and the arguments' digest, so the step Coriqo gets has an
``args_hash``; and (2) for every call, allowed or not, a Shield ``tool.call``
row carrying that digest as ``payload_hash`` and the gate's decision as
``mandate_verdict``, sealed by a :class:`~byoai.integrations.shield.SealChain`
that signs with the recorder's own device key. Raw arguments are written
nowhere, whatever the payload mode.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ..recorder.verdicts import tool_use_payload_hash

log = logging.getLogger("byoai.coriqo_mcp")

__all__ = ["ReceiptSink", "describe_answer"]


def describe_answer(message: Any) -> tuple[str, int, str]:
    """``(child_status, chars, sha256)`` for the child server's answer to a call.

    ``child_status`` is ``ok``, ``tool_error`` (the tool ran and reported its own
    failure: ``result.isError``) or ``rpc_error`` (a JSON-RPC error: the server
    refused or never got to run it). The size and hash cover the answer's
    ``result`` or ``error`` member serialised as JSON. The text itself is never
    returned, so nothing that reaches a ledger row can carry it.
    """
    msg = message if isinstance(message, dict) else {}
    if "error" in msg:
        status, body = "rpc_error", msg["error"]
    else:
        body = msg.get("result")
        status = "tool_error" if isinstance(body, dict) and body.get("isError") is True else "ok"
    try:
        raw = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        raw = ""
    return status, len(raw), hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


class ReceiptSink:
    def __init__(self, verdicts: Any, *, shield_dir: Path | str, key_dir: Path | str) -> None:
        from .shield import Feed, ShieldConfig

        base = Path(shield_dir)
        base.mkdir(parents=True, exist_ok=True)
        cfg = ShieldConfig(
            ledger=base / "ledger.jsonl",
            seal_path=base / "seal.json",
            key_dir=Path(key_dir),
        )
        self._verdicts = verdicts
        self.feed = Feed(cfg)
        self.feed.scan_initial()
        self._lock = threading.Lock()
        #: Sessions that had at least one call, in order; published at close.
        self.sessions: dict[str, None] = {}

    def note(self, session_id: str, tool: str, arguments_sha256: str, verdict: Any) -> str | None:
        """Record one decided call; the call id of the rows, or None. Never raises."""
        try:
            word = verdict.verdict
            digest = tool_use_payload_hash(tool, arguments_sha256)
            if getattr(verdict, "allowed", False):
                self._verdicts.record_tool_use(tool, arguments_sha256, session_id=session_id)
            call_id = uuid.uuid4().hex[:12]
            wall = time.strftime("%Y-%m-%d %H:%M:%S")
            common = {"wall_clock": wall, "call_id": call_id, "tool": tool,
                      "identity": {"client_name": "coriqo-mcp"}}
            rows = [{"kind": "tool.call", **common, "chars": 0,
                     "payload_hash": digest, "mandate_verdict": word}]
            if getattr(verdict, "allowed", False):
                rows.append({"kind": "tool.result", **common})
            else:
                rows.append({"kind": "tool.error", **common,
                             "error_type": f"mandate_{word}"})
            with self._lock:
                self.sessions[session_id] = None
                with self.feed.cfg.ledger.open("a", encoding="utf-8") as fh:
                    for row in rows:
                        fh.write(json.dumps(row, sort_keys=True) + "\n")
                self.feed.poll()
            return call_id
        except Exception:  # noqa: BLE001 - recording never breaks a call
            log.exception("coriqo-mcp: could not write a receipt row")
            return None

    def note_answer(self, call_id: str, tool: str, answer: Any = None) -> None:
        """Record that the child server answered an allowed call (``answer`` is its
        JSON-RPC response), or, with ``answer=None``, that it did not. The row holds
        the tool name, the call id, the status and the answer's size and hash:
        never arguments, never result text. Never raises."""
        try:
            if answer is None:
                status, chars, digest = "no_answer", 0, hashlib.sha256(b"").hexdigest()
            else:
                status, chars, digest = describe_answer(answer)
            row = {"kind": "tool.answered", "wall_clock": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "call_id": call_id, "tool": tool, "child_status": status,
                   "response_chars": chars, "response_sha256": digest,
                   "identity": {"client_name": "coriqo-mcp"}}
            with self._lock:
                with self.feed.cfg.ledger.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, sort_keys=True) + "\n")
                self.feed.poll()
        except Exception:  # noqa: BLE001 - recording never breaks a call
            log.exception("coriqo-mcp: could not write an answer row")

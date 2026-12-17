"""Fallback for Claude Code sessions whose hooks never reached Shield.

Reads what Claude Code appends to its own session files
(``~/.claude/projects/<project>/<session>.jsonl``) and records that a prompt or a tool
call happened: rule names, lengths, tool names; never the text. It only looks on after the
fact, so it can stop nothing: its rows carry the verdict ``observe`` whatever the policy says.

Never the past: a file that exists when Shield starts is read from its end, and a line
stamped before the file was last read is history copied into it (a resumed or forked
session). Never twice: every row waits ``GRACE_S``, then is dropped when a hook has
reported for that session, or when the capture proxy recorded an Anthropic call around it.

The file format is Claude Code's own and not documented, so every line is optional.
``BYOAI_SHIELD_CLAUDE_TRANSCRIPTS=off`` switches this off.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from byoai.integrations.shield_claude_hook import APP, HookSessions, row, tool_row

VIA = "claude_transcript"
POLL_S = 5.0
GRACE_S = 10.0
CLOCK_SLACK_S = 60.0  # a line can be written a while after its own timestamp
MAX_READ = 4 * 1024 * 1024     # per file and poll; a longer line is skipped
MAX_FILES = 20_000
MAX_WAITING = 2_000
PROXY_BEFORE_S, PROXY_AFTER_S = 120, 10
_LEDGER_TAIL = 256 * 1024
#: Lines Claude Code writes as a user turn that no person wrote to the model.
_NOT_A_PROMPT = ("<command-", "<local-command", "<task-notification", "[Request interrupted")


def enabled(env: Mapping[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    return env.get("BYOAI_SHIELD_CLAUDE_TRANSCRIPTS", "").strip().lower() not in ("off", "0", "false", "no")


def projects_dir(env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"


def _when(line: Mapping[str, Any]) -> float | None:
    try:
        return datetime.fromisoformat(str(line.get("timestamp")).replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _prompt_text(line: Mapping[str, Any], content: Any) -> str | None:
    if line.get("isMeta") or line.get("isSidechain") or line.get("isCompactSummary"):
        return None
    if isinstance(content, list):
        if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
            return None
        content = "\n".join(b["text"] for b in content if isinstance(b, dict)
                            and b.get("type") == "text" and isinstance(b.get("text"), str))
    if not isinstance(content, str) or not content.strip() or content.startswith(_NOT_A_PROMPT):
        return None
    return content.encode("utf-8", "replace").decode()


class TranscriptReader:
    """One poll reads only appended whole lines. ``policy`` gives the effective policy."""

    def __init__(self, ledger: Path, policy: Callable[[], dict], sessions: HookSessions,
                 root: Path | None = None, *, clock: Callable[[], float] = time.time) -> None:
        self.ledger, self.policy, self.sessions = ledger, policy, sessions
        self.root = projects_dir() if root is None else root
        self._clock = clock
        # path -> (bytes read, when it was last read to its end)
        self._files: dict[str, tuple[int, float]] = {
            p: (size, clock()) for p, size in self._list()}
        self._scanned_at = clock()
        self._tools: OrderedDict[str, str] = OrderedDict()  # call id -> tool name
        self._waiting: deque[tuple[float, str, float, dict]] = deque(maxlen=MAX_WAITING)

    def _list(self) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []
        try:
            with os.scandir(self.root) as projects:
                folders = [p.path for p in projects if p.is_dir(follow_symlinks=False)]
        except OSError:
            return out
        for folder in folders:
            try:
                with os.scandir(folder) as files:
                    for f in files:
                        if f.name.endswith(".jsonl") and f.is_file(follow_symlinks=False):
                            out.append((f.path, f.stat(follow_symlinks=False).st_size))
                            if len(out) >= MAX_FILES:
                                return out
            except OSError:
                continue
        return out

    def poll(self) -> int:
        """Read what was appended, then write the rows whose wait is over."""
        now = self._clock()
        policy: dict | None = None
        files: dict[str, tuple[int, float]] = {}
        for path, size in self._list():
            offset, read_at = self._files.get(path, (0, self._scanned_at))
            if size < offset:  # rotated or rewritten: go on from its new end
                offset, read_at = size, now
            elif size > offset:
                try:
                    with open(path, "rb") as fh:
                        fh.seek(offset)
                        chunk = fh.read(MAX_READ)
                except OSError:
                    files[path] = (offset, read_at)
                    continue
                end = chunk.rfind(b"\n") + 1
                if end == 0 and len(chunk) == MAX_READ:
                    end = len(chunk)  # one enormous line: step over it, its tail won't parse
                policy = policy or self.policy()
                if (policy.get("apps") or {}).get(APP):
                    for raw in chunk[:end].splitlines():
                        self._take(raw, Path(path).stem, read_at - CLOCK_SLACK_S, now, policy)
                offset += end
                if offset >= size or end < len(chunk):
                    read_at = now
            files[path] = (offset, read_at)
        self._files, self._scanned_at = files, now
        return self._release(now)

    def _take(self, raw: bytes, stem: str, since: float, now: float, policy: dict) -> None:
        # The lines that matter name one of these; the rest (often large) is never parsed.
        if b'"user"' not in raw and b'"tool_use"' not in raw:
            return
        try:
            line = json.loads(raw)
            msg = line.get("message")
            if line.get("type") not in ("user", "assistant") or not isinstance(msg, dict):
                return
            at = _when(line)
            if at is None or at < since:
                return
            session = line.get("sessionId") if isinstance(line.get("sessionId"), str) else stem
            for r in self._rows(line, msg.get("content"), at, policy):
                self._waiting.append((now + GRACE_S, session, at, r))
        except Exception:  # noqa: BLE001 - one odd line must not stop the rest
            return

    def _rows(self, line: Mapping[str, Any], content: Any, at: float, policy: dict) -> list[dict]:
        wall = datetime.fromtimestamp(at).strftime("%Y-%m-%d %H:%M:%S")
        blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
        rows: list[dict] = []
        if line["type"] == "assistant":
            for b in blocks:
                if b.get("type") != "tool_use" or not isinstance(b.get("id"), str):
                    continue
                r = tool_row("tool.call", VIA, b.get("name"), b["id"], wall,
                             chars=min(len(json.dumps(b.get("input"), ensure_ascii=False)), 9999999))
                self._tools[b["id"]] = r["tool"]
                if len(self._tools) > 1000:
                    self._tools.popitem(last=False)
                rows.append(r)
            return rows
        for b in blocks:
            name = self._tools.pop(b["tool_use_id"], None) if b.get("type") == "tool_result" \
                and isinstance(b.get("tool_use_id"), str) else None
            if name:
                rows.append(tool_row("tool.reported", VIA, name, b["tool_use_id"], wall,
                                     ok=b.get("is_error") is not True))
        text = _prompt_text(line, content)
        if text is not None:
            from byoai.integrations.shield import (
                apply_register,
                flag_of,
                flags_for,
                inspect_text,
                records_for,
            )
            found = flags_for(text, replies=False, policy=policy)
            facts = inspect_text(text, policy, flags=found, records=records_for(policy, APP))
            _, listed = apply_register("log", [], policy, APP)
            facts["flags"] = list(dict.fromkeys([*facts["flags"], *map(flag_of, listed)]))
            rows.append(row("desktop.chat.request", VIA, wall, app=APP, verdict="observe",
                            redactions=[], **facts))
        return rows

    def _release(self, now: float) -> int:
        from byoai.integrations.shield import append_row
        written, calls = 0, None
        while self._waiting and self._waiting[0][0] <= now:
            _, session, at, r = self._waiting.popleft()
            if self.sessions.seen(session):
                continue
            if calls is None:
                calls = self._proxy_calls()
            if any(at - PROXY_BEFORE_S <= c <= at + PROXY_AFTER_S for c in calls):
                continue
            append_row(self.ledger, r)
            written += 1
        return written

    def _proxy_calls(self) -> list[float]:
        """When the running capture proxy last recorded calls to Anthropic's API. One of them
        next to a transcript line is this session's own traffic, already in the record."""
        from byoai.integrations.shield import read_proxy_alive
        if read_proxy_alive(self.ledger) is None:
            return []
        try:
            with open(self.ledger, "rb") as fh:
                fh.seek(max(0, fh.seek(0, 2) - _LEDGER_TAIL))
                lines = fh.read().splitlines()
        except OSError:
            return []
        out = []
        for raw in lines:
            if b"anthropic.com" not in raw:
                continue
            try:
                r = json.loads(raw)
                if r.get("kind") in ("desktop.chat.request", "desktop.verdict.denied") \
                        and str(r.get("target")).endswith("anthropic.com"):
                    out.append(datetime.strptime(r["wall_clock"], "%Y-%m-%d %H:%M:%S").timestamp())
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
        return out


def start(ledger: Path, policy: Callable[[], dict], sessions: HookSessions,
          root: Path | None = None) -> threading.Thread | None:
    """Run the reader in the background, unless it is switched off."""
    if not enabled():
        return None

    def run() -> None:
        reader = TranscriptReader(ledger, policy, sessions, root)
        while True:
            time.sleep(POLL_S)
            try:
                reader.poll()
            except Exception:  # noqa: BLE001 - try again at the next tick
                pass

    thread = threading.Thread(target=run, daemon=True, name="shield-claude-transcripts")
    thread.start()
    return thread

"""Claude Code capture through its own hooks: no proxy, no certificate.

``byoai-shield hook claude-code`` is the command Claude Code runs on SessionStart,
UserPromptSubmit, PreToolUse and PostToolUse (https://code.claude.com/docs/en/hooks).
It reads the hook's JSON on stdin, asks the local Shield (``POST /api/agent-hook``) and
prints the hook output. The port can be held by another user of the computer, so what
goes over it, both ways, is sealed with ``~/.byoai/shield/hook.key``, which only this user
can read: whoever else listens, or passes it on, learns that a call was made and its size. It runs on every prompt and tool call, so the command half of
this module imports only the standard library, and it fails open: with Shield stopped,
slow or answering nonsense it prints nothing and exits 0.

Tool arguments and results never leave this process: only the tool's name, its call id,
the size of the arguments and "failed or not" are sent to Shield. The prompt is sent
over loopback, checked in memory and never stored.

A hook cannot rewrite a prompt, so the policy's actions become:

* ``block``  the prompt is stopped;
* ``redact`` depends on how sure and how serious the hit is, because stopping every email
  address would stop ordinary coding. Card numbers, IBANs, SSNs and ``BULK_EMAILS`` or more
  addresses stop the prompt. A loose email address, phone number or wallet address is sent,
  and the person is told it was. When the prompt goes on through the capture proxy, that
  redacts it;
* ``warn``   the prompt is sent and the person is told; the row says ``action: warn``;
* ``log``    recorded only.

``--install-managed`` / ``--remove-managed`` (run as administrator by the installers) add
and remove Shield's own drop-in file in Claude Code's managed settings.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse")
PATH = "/api/agent-hook"
#: A web page can't send this without a CORS preflight, which Shield never approves.
HEADER = "X-Shield-Hook"
KEY_FILE = "hook.key"  # 32 random bytes, mode 0600, made by Shield
MAX_STDIN = 32 * 1024 * 1024
MAX_BODY = 4 * 1024 * 1024
MAX_SEALED = MAX_BODY * 4 // 3 + 1024  # the same, as base64 in a sealed message
FRESH_S = 10  # a sealed call older than this is refused
#: The command gives up (and lets Claude Code go on) after this long. Shield stops
#: claiming a block a little earlier, so a late answer is never recorded as a stop.
DEADLINE_S = 3.0
ENFORCE_WITHIN_S = 2.0
#: A running Shield on this computer accepts at once. Windows takes 2 seconds to refuse a
#: connection to a port nobody listens on, which would slow down every prompt and tool call.
CONNECT_S = 0.3
#: Claude Code's own limit for the command (seconds), in the managed settings.
HOOK_TIMEOUT_S = 10

APP = "claude"  # the same app the capture proxy records Claude Code's API calls under
CLIENT = "claude-code"
API_HOST = "api.anthropic.com"
CUT = 400_000  # characters kept from each end of a prompt too large to send whole
VIA = "claude_hook"
#: Personal details that are common in code and weakly matched: under ``redact`` the person is
#: told instead of stopped. A policy that says ``block`` still blocks them.
LOOSE = frozenset({"emails", "phone_numbers", "wallets"})
BULK_EMAILS = 5  # this many different addresses is a list of people, not a mention
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,64}")
_TOOL = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_CALL = re.compile(r"[A-Za-z0-9_-]{1,64}")


# ------------------------------------------------------------------ the command

def _port(env: Mapping[str, str]) -> int:
    try:
        port = int(env.get("BYOAI_SHIELD_PORT") or 17831)
    except ValueError:
        return 17831
    return port if 1 <= port <= 65535 else 17831


def seal(key: bytes, label: str, data: bytes) -> bytes:
    """Encrypt, then authenticate, with the standard library only (this runs on every tool call,
    and importing a crypto package would cost more than the call). SHAKE-256 keyed by prefix is
    the stream, HMAC-SHA256 the tag, each under its own key; the 16-byte nonce is random.
    ``label`` says which way a message goes and, for an answer, which call it answers."""
    nonce = secrets.token_bytes(16)
    body = _stream(key, nonce, data)
    return json.dumps({"v": 1, "n": nonce.hex(), "c": base64.b64encode(body).decode(),
                       "t": _tag(key, label, nonce, body)}).encode()


def unseal(key: bytes, label: str, message: Any) -> tuple[bytes, str] | None:
    """(data, nonce) of a parsed sealed message, or None when it wasn't sealed with this key."""
    try:
        nonce, body = bytes.fromhex(message["n"]), base64.b64decode(message["c"], validate=True)
        tag = message["t"].encode()
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    if len(nonce) != 16 or not hmac.compare_digest(tag, _tag(key, label, nonce, body).encode()):
        return None
    return _stream(key, nonce, body), nonce.hex()


def _subkey(key: bytes, use: bytes) -> bytes:
    return hmac.new(key, b"shield-hook/1 " + use, hashlib.sha256).digest()


def _stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    pad = hashlib.shake_256(_subkey(key, b"stream") + nonce).digest(len(data))
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(data), "big")


def _tag(key: bytes, label: str, nonce: bytes, body: bytes) -> str:
    head = label.encode() + b"\0" + nonce
    return hmac.new(_subkey(key, b"tag"), head + body, hashlib.sha256).hexdigest()


def read_key(path: Path) -> bytes | None:
    try:
        key = path.read_bytes()
    except OSError:
        return None
    return key if len(key) == 32 else None


def proxy_port(env: Mapping[str, str]) -> int | None:
    """The loopback proxy port this Claude Code sends its Anthropic calls through, or None.
    The command inherits Claude Code's environment, so this is what that session uses."""
    if any(env.get(k) for k in ("ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK",
                                "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")):
        return None  # not the host the capture proxy reads
    for entry in re.split(r"[,\s]+", (env.get("no_proxy") or env.get("NO_PROXY") or "").lower()):
        name = entry.split(":")[0].removeprefix("*").removeprefix(".")
        if entry == "*" or (name and f".{API_HOST}".endswith(f".{name}")):
            return None
    m = re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):(\d{1,5})/?",
                     env.get("https_proxy") or env.get("HTTPS_PROXY") or "")
    return int(m.group(1)) if m else None


def message_for_shield(hook: Any, env: Mapping[str, str]) -> bytes | None:
    """What Shield is told about one hook call, or None for nothing."""
    if not isinstance(hook, dict) or hook.get("hook_event_name") not in EVENTS:
        return None
    event = hook["hook_event_name"]
    out: dict[str, Any] = {"event": event, "session_id": hook.get("session_id"),
                           "proxy_port": proxy_port(env)}
    if event == "UserPromptSubmit":
        prompt = hook.get("prompt")
        if not isinstance(prompt, str):
            return None
        out["chars"] = len(prompt)
        out["prompt"] = prompt.encode("utf-8", "replace").decode()  # no lone surrogates
    elif event in ("PreToolUse", "PostToolUse"):
        out["tool"], out["call_id"] = hook.get("tool_name"), hook.get("tool_use_id")
        if event == "PreToolUse":
            out["chars"] = len(json.dumps(hook.get("tool_input"), ensure_ascii=False))
        else:
            res = hook.get("tool_response")
            out["ok"] = not (isinstance(res, dict)
                             and (res.get("isError") is True or res.get("is_error") is True))
    body = json.dumps(out, ensure_ascii=False).encode("utf-8", "replace")
    if len(body) > MAX_BODY:
        # Too large to send whole: both ends are checked, and the row says it was oversize.
        out["cut"] = True
        if "prompt" in out:
            out["prompt"] = out["prompt"][:CUT] + "\n" + out["prompt"][-CUT:]
        body = json.dumps(out, ensure_ascii=False).encode("utf-8", "replace")
        if len(body) > MAX_BODY:
            out.pop("prompt", None)
            body = json.dumps(out).encode()
    return body


def ask_shield(body: bytes, port: int, key: bytes, timeout: float = DEADLINE_S) -> Any:
    """Shield's answer, or None when what came back isn't this user's Shield answering this
    call. http.client ignores HTTPS_PROXY and friends, as it must here."""
    from http.client import HTTPConnection
    sealed = seal(key, f"call {port}", stamp() + body)
    conn = HTTPConnection("127.0.0.1", port, timeout=min(CONNECT_S, timeout))
    try:
        conn.connect()
        conn.sock.settimeout(timeout)
        conn.request("POST", PATH, sealed, {"Content-Type": "application/json", HEADER: "1"})
        res = conn.getresponse()
        if res.status != 200:
            return None
        answer = unseal(key, "answer " + json.loads(sealed)["n"], json.loads(res.read(65536)))
        return json.loads(answer[0]) if answer else None
    finally:
        conn.close()


def stamp(wall: float | None = None, steady: float | None = None) -> bytes:
    """When a call was made. The steady clock is the computer's own, the same in every process and
    never set back; it starts again at a reboot, which the wall clock tells apart."""
    return (f"{time.time() if wall is None else wall!r} "  # repr: every digit, so never before the true time
            f"{time.monotonic() if steady is None else steady!r} ").encode()


class Calls:
    """Shield's side of the seal: opens each call made to this port once."""

    def __init__(self, key: bytes, port: int = 0, wall: Callable[[], float] = time.time,
                 steady: Callable[[], float] = time.monotonic) -> None:
        self._key, self.port, self._wall, self._steady = key, port, wall, steady
        self._lock = threading.Lock()
        self._started = steady()
        self._seen: OrderedDict[str, float] = OrderedDict()

    def start(self) -> None:
        """Shield holds the port from now on: a call made before went to someone else, or to nobody."""
        self._started = self._steady()

    def open(self, message: Any) -> tuple[Any, str, float] | None:
        """(the call, its nonce, how many seconds ago it was made), or None: not sealed with this key
        for this port, stale, or seen before. A call from before this Shield started is stale too,
        since what was seen then is forgotten."""
        got = unseal(self._key, f"call {self.port}", message)
        if got is None:
            return None
        try:
            wall, steady, body = got[0].split(b" ", 2)
            made_wall, made = float(wall), float(steady)
        except ValueError:
            return None
        now = self._steady()
        age = now - made
        if not (made >= self._started and 0 <= age <= FRESH_S
                and abs(self._wall() - made_wall) <= 2 * FRESH_S):
            return None
        with self._lock:
            while self._seen and next(iter(self._seen.values())) < now - 2 * FRESH_S:
                self._seen.popitem(last=False)
            if got[1] in self._seen:
                return None
            self._seen[got[1]] = now
        try:
            return json.loads(body), got[1], max(age, 0.0)
        except (ValueError, RecursionError):
            return None

    def answer(self, nonce: str, answer: dict) -> bytes:
        return seal(self._key, "answer " + nonce, json.dumps(answer).encode())


def hook_output(event: Any, answer: Any) -> dict | None:
    """Claude Code's hook output for Shield's answer; None prints nothing (go on)."""
    if event != "UserPromptSubmit" or not isinstance(answer, dict):
        return None
    text = answer.get("message")
    if not isinstance(text, str) or not text:
        return None
    if answer.get("action") == "block":
        return {"decision": "block", "reason": text,
                "hookSpecificOutput": {"hookEventName": event, "suppressOriginalPrompt": True}}
    return {"systemMessage": text} if answer.get("action") == "warn" else None


def run_hook(stdin: Any = None, env: Mapping[str, str] | None = None,
             deadline: float = DEADLINE_S, key_path: Path | None = None) -> str:
    """One hook call: what to print, "" for nothing. Never raises, never outlives ``deadline``."""
    env = os.environ if env is None else env
    out: list[str] = []

    def work() -> None:
        try:
            raw = (stdin or sys.stdin.buffer).read(MAX_STDIN + 1)
            if len(raw) > MAX_STDIN:
                return
            hook = json.loads(raw)
            key = read_key(key_path or Path.home() / ".byoai" / "shield" / KEY_FILE)
            body = message_for_shield(hook, env) if key else None
            if key is None or body is None:
                return  # no key: this user has no Shield running, so nobody here may have the prompt
            answer = hook_output(hook["hook_event_name"], ask_shield(body, _port(env), key, deadline))
            if answer:
                out.append(json.dumps(answer))
        except Exception:  # noqa: BLE001 - fail open, and say nothing about the input
            return

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(deadline)
    return out[0] if out else ""


def main(argv: list[str]) -> None:
    """``byoai-shield hook claude-code [--install-managed | --remove-managed]``."""
    if argv == ["claude-code"]:
        try:
            text = run_hook()
            if text:
                sys.stdout.write(text)
                sys.stdout.flush()
        finally:
            os._exit(0)  # a worker still waiting on the socket must not hold Claude Code up
    if argv in (["claude-code", "--install-managed"], ["claude-code", "--remove-managed"]):
        raise SystemExit(run_managed(install=argv[1] == "--install-managed"))
    # Not exit code 2: Claude Code reads that as "block".
    print("usage: byoai-shield hook claude-code [--install-managed | --remove-managed]",
          file=sys.stderr)
    raise SystemExit(1)


# ------------------------------------------------------------------ inside Shield

class HookSessions:
    """Claude Code sessions whose hooks have reported to this Shield (bounded). The
    transcript reader leaves these alone."""

    def __init__(self, limit: int = 1000) -> None:
        self._ids: OrderedDict[str, None] = OrderedDict()
        self._limit = limit
        self._lock = threading.Lock()

    def note(self, session: object) -> bool:
        """Remember a session; True the first time."""
        if not (isinstance(session, str) and _SESSION.fullmatch(session)):
            return False
        with self._lock:
            new = session not in self._ids
            self._ids[session] = None
            self._ids.move_to_end(session)
            if len(self._ids) > self._limit:
                self._ids.popitem(last=False)
            return new

    def seen(self, session: object) -> bool:
        with self._lock:
            return session in self._ids


def row(kind: str, via: str, wall_clock: str | None = None, **fields: Any) -> dict:
    return {"wall_clock": wall_clock or time.strftime("%Y-%m-%d %H:%M:%S"),
            "kind": kind, "via": via, **fields}


def tool_row(kind: str, via: str, tool: object, call_id: object,
             wall_clock: str | None = None, **fields: Any) -> dict:
    """A ``tool.call`` (asked for) or ``tool.reported`` (the app says it ran) row. A name
    that does not fit the record's rule is replaced, never cut, as the proxy does."""
    if kind == "tool.reported":
        fields["reported_by"] = "app"
    return row(kind, via, wall_clock, identity={"client_name": CLIENT},
               tool=tool if isinstance(tool, str) and _TOOL.fullmatch(tool) else "unnamed_tool",
               call_id=call_id if isinstance(call_id, str) and _CALL.fullmatch(call_id)
               else "hook-" + uuid.uuid4().hex[:12], **fields)


def _size(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return 0
    return min(value, 9999999)


def handle_event(payload: Mapping[str, Any], policy: dict, *, sessions: HookSessions,
                 write: Callable[[dict], None], proxied: bool = False,
                 account_gate: Callable[[], str | None] | None = None,
                 started: float | None = None) -> dict:
    """Shield's side of one hook call: writes the ledger row, returns the answer.

    ``proxied``: this session's API calls go through the running capture proxy, which
    records (and redacts) them itself. Then only a stop is recorded here, since a stopped
    prompt never reaches the proxy; everything else would be counted twice.
    ``account_gate`` returns None, or the message a prompt is stopped with."""
    started = time.monotonic() if started is None else started
    go: dict = {"action": "allow"}
    event = payload.get("event")
    # A session that says it is proxied is left to the transcript reader as well: it drops what the
    # proxy really recorded, so a false claim (the environment is the person's) still leaves a record.
    first = not proxied and sessions.note(payload.get("session_id"))
    on = bool((policy.get("apps") or {}).get(APP))
    if event == "UserPromptSubmit":
        return _prompt(payload, policy, write, proxied=proxied, on=on,
                       account_gate=account_gate, started=started)
    if not on or proxied:
        return go
    if event == "SessionStart" and first:
        write(row("desktop.meta", VIA, app=APP))
    elif event == "PreToolUse":
        write(tool_row("tool.call", VIA, payload.get("tool"), payload.get("call_id"),
                       chars=_size(payload.get("chars"))))
    elif event == "PostToolUse":
        write(tool_row("tool.reported", VIA, payload.get("tool"), payload.get("call_id"),
                       ok=payload.get("ok") is not False))
    return go


def _many(pattern: re.Pattern[str], text: str) -> bool:
    """``BULK_EMAILS`` different matches; stops reading at the last one needed."""
    found: set[str] = set()
    for m in pattern.finditer(text[:2_000_000]):
        found.add(m.group(0).lower())
        if len(found) >= BULK_EMAILS:
            return True
    return False


def _prompt(payload: Mapping[str, Any], policy: dict, write: Callable[[dict], None], *,
            proxied: bool, on: bool, account_gate: Callable[[], str | None] | None,
            started: float) -> dict:
    from byoai.integrations.shield import (
        PII_RULES,
        action_for,
        apply_register,
        evaluate,
        flag_of,
        flags_for,
        inspect_text,
        label_of,
        records_for,
        register_for,
    )
    from byoai.integrations.shield_blocked_apps import RULE, is_blocked
    if is_blocked(policy, APP):
        # An administrator blocked this app: stopped in every mode, whatever the text holds and
        # whatever ``apps`` says, as the capture proxy does. The text is not looked at.
        from byoai.integrations.shield_proxy import BLOCKED_APP_MESSAGE
        if time.monotonic() - started < ENFORCE_WITHIN_S:
            write(row("desktop.verdict.denied", VIA, app=APP, verdict="blocked",
                      chars=_size(payload.get("chars")), flags=[f"flag:{RULE}"]))
            return {"action": "block", "message": BLOCKED_APP_MESSAGE}
    refusal = None
    if account_gate is not None:
        try:
            refusal = account_gate()
        except Exception:  # noqa: BLE001 - a broken gate fails open like the rest of the hook
            refusal = None
        refusal = refusal if isinstance(refusal, str) and refusal else None
    if not on and refusal is None:
        return {"action": "allow"}

    text = payload.get("prompt")
    facts: dict[str, Any]
    if isinstance(text, str):
        found = flags_for(text, replies=False, policy=policy)
        action, rules = evaluate(text, policy, flags=found)
        facts = inspect_text(text, policy, flags=found, records=records_for(policy, APP))
    else:  # too large for the hook even cut down: no rules ran, and the row says so by having no flags
        action, rules, facts = "log", [], {"chars": _size(payload.get("chars"))}
    action, rules = apply_register(action, rules, policy, APP)
    extra = ([flag_of(r) for r in rules] + (["flag:account_gate"] if refusal else [])
             + (["flag:oversize"] if payload.get("cut") is True and isinstance(text, str) else []))
    if "flags" in facts or extra:
        facts["flags"] = list(dict.fromkeys([*facts.get("flags", []), *extra]))

    def acts(rule: str) -> str:
        reg = register_for(policy, APP) if rule == "register_app" else None
        return reg[1]["action"] if reg else action_for(rule, policy)

    def names(*actions: str) -> str:
        return ", ".join(dict.fromkeys(label_of(r, policy) for r in rules if acts(r) in actions))

    if action == "redact" and not proxied and isinstance(text, str):
        hit = {r for r in rules if acts(r) == "redact"}
        if hit <= LOOSE and not ("emails" in hit and _many(dict(PII_RULES)["emails"], text)):
            action = "warn"

    message = refusal
    if message is None and action == "block":
        message = f"Stopped on this computer by Coriqo Shield: {names('block')}."
    elif message is None and action == "redact" and not proxied:
        message = (f"Stopped on this computer by Coriqo Shield: {names('redact')}. Shield can't take "
                   "this out of a Claude Code prompt for you. Remove it and send the prompt again.")
    # Past this point the command has given up and the prompt went: never record a stop.
    if message is not None and time.monotonic() - started < ENFORCE_WITHIN_S:
        write(row("desktop.verdict.denied", VIA, app=APP, verdict="blocked", **facts))
        return {"action": "block", "message": message}
    if proxied:
        return {"action": "allow"}
    # "oversize" is Shield's own limit: past it only the two ends were read, as for a cut prompt.
    unread = policy.get("mode") != "observe" and (
        payload.get("cut") is True or not isinstance(text, str) or "flag:oversize" in facts.get("flags", []))
    warned = {"action": "warn"} if action == "warn" or unread else {}
    write(row("desktop.chat.request", VIA, app=APP, redactions=[], **warned,
              verdict="observe" if message else policy.get("mode"), **facts))
    if warned:
        found_names = names("warn", "redact") if action == "warn" else ""
        parts = ([f"this prompt was sent with {found_names} in it"] if found_names else []) + (
            ["this prompt is too long to check whole, and the part not checked was sent too"] if unread else [])
        return {"action": "warn", "message": f"Coriqo Shield: {'; '.join(parts)}."}
    return {"action": "allow"}


# ------------------------------------------------------------------ managed settings

DROP_IN = "50-coriqo-shield.json"


class ManagedError(RuntimeError):
    """Nothing was written; the message says why."""


def managed_dir(platform: str | None = None, env: Mapping[str, str] | None = None) -> Path:
    """Claude Code's system directory (https://code.claude.com/docs/en/managed-settings)."""
    platform = sys.platform if platform is None else platform
    if platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if platform == "win32":
        env = os.environ if env is None else env
        return Path(env.get("ProgramW6432") or env.get("ProgramFiles") or r"C:\Program Files") / "ClaudeCode"
    return Path("/etc/claude-code")


def hook_command(program: str, platform: str | None = None) -> dict:
    """The handler Claude Code runs. Windows: exec form, so no shell has to quote the path
    (PowerShell would print a quoted one instead of running it). Elsewhere: shell form, which
    every version reads, and which is silent once the program is gone."""
    entry: dict[str, Any] = {"type": "command", "timeout": HOOK_TIMEOUT_S}
    if (sys.platform if platform is None else platform) == "win32":
        return {**entry, "command": program, "args": ["hook", "claude-code"]}
    import shlex
    p = shlex.quote(program)
    return {**entry, "command": f"test ! -x {p} || exec {p} hook claude-code"}


def _ours(handler: Any) -> bool:
    if not isinstance(handler, dict) or not isinstance(handler.get("command"), str):
        return False
    cmd = handler["command"]
    if handler.get("args") is not None:
        return handler["args"] == ["hook", "claude-code"] and "byoai-shield" in cmd
    return "byoai-shield" in cmd and cmd.endswith(" hook claude-code")


def without_ours(doc: dict) -> dict:
    """``doc`` minus Shield's handlers; everything else as it was."""
    hooks = {}
    for event, groups in doc.get("hooks", {}).items():
        kept = []
        for g in groups if isinstance(groups, list) else []:
            handlers = g.get("hooks") if isinstance(g, dict) else None
            if not isinstance(handlers, list) or not any(_ours(h) for h in handlers):
                kept.append(g)
            elif rest := [h for h in handlers if not _ours(h)]:
                kept.append({**g, "hooks": rest})
        if kept or groups == [] or not isinstance(groups, list):
            hooks[event] = kept or groups
    out = {k: v for k, v in doc.items() if k != "hooks"}
    return {**out, "hooks": hooks} if hooks else out


def with_ours(doc: dict, handler: dict) -> dict:
    doc = without_ours(doc)
    hooks = dict(doc.get("hooks", {}))
    for event in EVENTS:
        group: dict[str, Any] = {"hooks": [handler]}
        if event in ("PreToolUse", "PostToolUse"):
            group["matcher"] = "*"
        hooks[event] = [*hooks.get(event, []), group]
    return {**doc, "hooks": hooks}


def _read_settings(path: Path) -> dict:
    """A settings file as an object; missing or empty is ``{}``. Anything else is an error:
    Shield never writes next to, or over, a policy it can't read."""
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise ManagedError(f"cannot read {path} ({type(exc).__name__}); left as it is") from exc
    try:
        doc = json.loads(raw) if raw.strip() else {}
    except ValueError as exc:
        raise ManagedError(f"{path} is not valid JSON; left as it is. Fix it, then run this again") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("hooks", {}), dict):
        raise ManagedError(f"{path} is not a settings object; left as it is")
    return doc


def _secure_dir(path: Path, owner: int | None) -> None:
    """Make ``path`` (0755, owned by ``owner``), or refuse one another user could change:
    whoever can write there decides what runs in everyone's Claude Code."""
    if not path.exists() and not path.is_symlink():
        path.mkdir()
        if owner is not None:
            path.chmod(0o755)
            os.chown(path, owner, -1 if owner else 0)
    if owner is None:
        return  # Windows: Program Files' own permissions are inherited
    st = path.lstat()
    import stat
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
        raise ManagedError(f"{path} is a link, or can be changed by someone other than its "
                           "administrator; nothing written")


def _write_settings(path: Path, doc: dict, owner: int | None) -> None:
    """Atomic. The temporary name is hidden, so Claude Code never reads it."""
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((json.dumps(doc, indent=2) + "\n").encode())
            fh.flush()
            os.fsync(fh.fileno())
        if owner is not None:
            tmp.chmod(0o644)  # whatever the umask: every user's Claude Code must read it
            os.chown(tmp, owner, -1 if owner else 0)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _windows_user_policy() -> bool:
    """Does a signed-in user have Claude Code policy under their own HKCU? Claude Code reads
    it only while no machine-wide policy exists, so Shield's file would switch it off."""
    if sys.platform != "win32":
        return False
    import winreg  # pyright: ignore[reportMissingImports]
    i = 0
    while True:
        try:
            sid = winreg.EnumKey(winreg.HKEY_USERS, i)  # pyright: ignore[reportAttributeAccessIssue]
        except OSError:
            return False
        i += 1
        try:
            with winreg.OpenKey(winreg.HKEY_USERS, sid + r"\SOFTWARE\Policies\ClaudeCode") as key:  # pyright: ignore[reportAttributeAccessIssue]
                winreg.QueryValueEx(key, "Settings")  # pyright: ignore[reportAttributeAccessIssue]
            return True
        except OSError:
            continue


def install_managed(program: str, base: Path, *, owner: int | None,
                    platform: str | None = None,
                    user_policy: Callable[[], bool] = _windows_user_policy) -> bool:
    """Add Shield's hooks as a drop-in file of its own. True when something was written."""
    drop = base / "managed-settings.d"
    _read_settings(base / "managed-settings.json")  # a broken policy is the admin's to fix first
    if not drop.exists() and not (base / "managed-settings.json").exists() and user_policy():
        raise ManagedError("a user on this computer has Claude Code policy in their own registry, "
                           "which a machine-wide file would switch off; nothing written")
    _secure_dir(base, owner)
    _secure_dir(drop, owner)
    path = drop / DROP_IN
    before = _read_settings(path)
    after = with_ours(before, hook_command(program, platform))
    if after == before:
        return False
    _write_settings(path, after, owner)
    return True


def remove_managed(base: Path, *, owner: int | None) -> bool:
    """Take Shield's hooks out again. The file goes when nothing else is in it."""
    path = base / "managed-settings.d" / DROP_IN
    before = _read_settings(path)
    after = without_ours(before)
    if after == before:
        return False
    if after:
        _write_settings(path, after, owner)
        return True
    path.unlink()
    for folder in (path.parent, base):  # only when empty
        try:
            folder.rmdir()
        except OSError:
            break
    return True


def run_managed(*, install: bool) -> int:
    owner = None if os.name == "nt" else 0
    if owner is not None and os.geteuid() != 0:
        print("Run this as an administrator (sudo): it changes settings for every user.", file=sys.stderr)
        return 1
    if install and not getattr(sys, "frozen", False):
        print("--install-managed is for the standalone build (the installers run it): the program "
              "must be one that users can't change.", file=sys.stderr)
        return 1
    try:
        changed = (install_managed(sys.executable, managed_dir(), owner=owner) if install
                   else remove_managed(managed_dir(), owner=owner))
    except (ManagedError, OSError) as exc:
        print(f"Coriqo Shield: Claude Code hooks not {'added' if install else 'removed'}: {exc}",
              file=sys.stderr)
        return 1
    print("Coriqo Shield: Claude Code hooks " + (
        ("added" if install else "removed") if changed else "already " + ("there" if install else "gone")))
    return 0

"""Which Coriqo addresses the extension may link this computer to, and the requests waiting for a person.

The link hand-off sends a one-time token to whatever address the caller names, and this computer then
reports to that server. So a host must be allowed first. Before this module a host not on
``BYOAI_CORIQO_LINK_HOSTS`` was a dead end; now it becomes a *pending request* that a person at this
computer allows or denies.

Threat model. A local process running as the same user is out of scope: it can already write
``coriqo_link_hosts.json`` directly (and send any header it likes to Shield). The threats are web pages
(blind POSTs, no readable answers) and browser extensions (with or without a localhost host permission, and
possibly with declarativeNetRequest ``modifyHeaders``, which can rewrite Origin, Cookie and Sec-Fetch-*).
Any of them can *ask* for a host, so asking only records a request (one per host, at most
:data:`MAX_PENDING` waiting, at most :data:`MAX_NEW_PER_HOUR` new hosts an hour, each expiring after
:data:`PENDING_TTL_S`; a full list refuses new requests and never drops a waiting one). *Allowing* needs a
person at the screen:

- the macOS dialog Shield shows (``osascript display dialog``): only a click by the person answers it;
- ``byoai-shield link-host allow <host>`` in a terminal;
- Allow on Shield's own console page (127.0.0.1:17831/shield). It sends a per-boot secret
  (:func:`console_secret`, in the page on a top-level navigation and in an HttpOnly SameSite=Strict
  cookie) with Origin exactly ``http://<Host>``, and then *also* needs the person to confirm the macOS
  dialog naming the host (:func:`confirm_allow`); with no dialog available it is refused and points to the
  CLI. The secret alone never allows anything, since an extension able to rewrite headers could fetch it.

On a managed computer (``BYOAI_CORIQO_LINK_HOSTS`` set, or ``BYOAI_CORIQO_LINK_HOSTS_LOCKED=1``) the list is
IT's: local Allow is off, the allowed-hosts file is ignored, and the waiting message names the setting.
Every request, allow and deny is written to ``coriqo_link_hosts.log`` (JSON lines) and the Shield log.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from urllib.parse import urlsplit

logger = logging.getLogger("byoai.shield.link_hosts")

PENDING_TTL_S = 24 * 60 * 60
#: A decision the extension can still read (to say "denied"), after which it is forgotten.
DECIDED_TTL_S = 24 * 60 * 60
MAX_PENDING = 5
#: New hosts that may be recorded per rolling hour (recorded in ``coriqo_link_rate.json``).
MAX_NEW_PER_HOUR = 10
RATE_WINDOW_S = 60 * 60
#: The audit log is rotated to ``coriqo_link_hosts.log.1`` past this size (one old file kept).
LOG_MAX_BYTES = 256 * 1024
TOO_MANY = "too many pending requests"
MAX_ALLOWED = 50
SETTING = "BYOAI_CORIQO_LINK_HOSTS"
LOCK_SETTING = "BYOAI_CORIQO_LINK_HOSTS_LOCKED"
LOCAL = ("localhost", "127.0.0.1", "::1")

_lock = threading.RLock()
_lock_log = threading.Lock()


def atomic_write_private(path: Path, text: str) -> None:
    from byoai.integrations.shield import (
        atomic_write_private as write,  # shield imports this module lazily
    )
    write(path, text)


def _open_private_append(path: Path):
    from byoai.integrations.shield import open_private_append  # lazy, as above
    return open_private_append(path)


_SECRET = secrets.token_urlsafe(32)  # per boot of this Shield process


def console_secret() -> str:
    return _SECRET


def allowed_path(key_dir: Path) -> Path:
    return key_dir / "coriqo_link_hosts.json"


def pending_path(key_dir: Path) -> Path:
    return key_dir / "coriqo_link_pending.json"


def log_path(key_dir: Path) -> Path:
    return key_dir / "coriqo_link_hosts.log"


def rate_path(key_dir: Path) -> Path:
    return key_dir / "coriqo_link_rate.json"


def managed(env: Mapping[str, str] | None = None) -> bool:
    """IT owns the list: local Allow is off and only the setting counts."""
    env = os.environ if env is None else env
    return bool(env.get(SETTING, "").strip()) or env.get(LOCK_SETTING, "").strip().lower() in ("1", "true", "yes")


def host_key(base_url: str) -> str | None:
    """``host`` (default port) or ``host:port`` for an address the link may use (https, or http to this
    computer), else None."""
    try:
        parts = urlsplit(str(base_url).strip())
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if not host or parts.username or parts.password:
        return None
    if not (parts.scheme == "https" or (parts.scheme == "http" and host in LOCAL)):
        return None
    return host if port is None else f"{host}:{port}"


def _valid_key(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 260 and host_key(f"https://{value}") == value


def _read(path: Path) -> list:
    try:
        got = json.loads(path.read_text())
    except (OSError, ValueError):
        return []
    return got if isinstance(got, list) else []


def _audit(key_dir: Path, event: str, host: str, **extra) -> None:
    rec = {"at": int(time.time()), "event": event, "host": host, **extra}
    logger.info("coriqo link host %s: %s", event, host)
    path = log_path(key_dir)
    try:
        with _lock_log:
            if path.exists() and path.stat().st_size >= LOG_MAX_BYTES:
                os.replace(path, path.with_name(path.name + ".1"))  # keep one old file
            with _open_private_append(path) as f:
                f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def allowed_hosts(key_dir: Path) -> list[str]:
    """Hosts a person allowed here (ignored on a managed computer by :func:`is_allowed`)."""
    return [h for h in _read(allowed_path(key_dir)) if _valid_key(h)][:MAX_ALLOWED]


def is_allowed(key_dir: Path | None, key: str, env: Mapping[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    listed = {h.strip().lower() for h in env.get(SETTING, "").split(",") if h.strip()}
    if key in listed:
        return True
    return key_dir is not None and not managed(env) and key in allowed_hosts(key_dir)


def _entries(key_dir: Path, now: float) -> list[dict]:
    out = []
    for e in _read(pending_path(key_dir)):
        if not (isinstance(e, dict) and _valid_key(e.get("host")) and isinstance(e.get("at"), (int, float))):
            continue
        state = e.get("state", "pending")
        ttl = PENDING_TTL_S if state == "pending" else DECIDED_TTL_S
        if state not in ("pending", "denied") or not 0 <= now - e["at"] <= ttl:
            continue
        ws = e.get("workspace") if isinstance(e.get("workspace"), str) and len(e["workspace"]) <= 64 else None
        out.append({"host": e["host"], "workspace": ws, "at": int(e["at"]), "state": state,
                    "prompted": e.get("prompted") is True})
    return out


def pending(key_dir: Path, now: float | None = None) -> list[dict]:
    """Requests waiting for a person, oldest first: [{host, workspace, at, expires_at}]."""
    now = time.time() if now is None else now
    return [{"host": e["host"], "workspace": e["workspace"], "at": e["at"], "expires_at": e["at"] + PENDING_TTL_S}
            for e in _entries(key_dir, now) if e["state"] == "pending"]


def state(key_dir: Path, base_url: str, env: Mapping[str, str] | None = None, now: float | None = None) -> dict:
    """Where a host stands for the extension: allowed, pending, denied, managed (IT must add it) or none."""
    key = host_key(base_url)
    if key is None:
        return {"state": "invalid"}
    if is_allowed(key_dir, key, env):
        return {"state": "allowed", "host": key}
    if managed(env):
        return {"state": "managed", "host": key, "setting": SETTING}
    now = time.time() if now is None else now
    e = next((x for x in _entries(key_dir, now) if x["host"] == key), None)
    return {"state": e["state"] if e else "none", "host": key}


def request(key_dir: Path, base_url: str, workspace: str | None = None, env: Mapping[str, str] | None = None,
            now: float | None = None) -> tuple[dict, bool]:
    """Record that the extension wants to link to this host. Returns (state, new): ``new`` is True when a
    fresh request was written. A waiting request is never dropped for a new one: with :data:`MAX_PENDING`
    waiting, or :data:`MAX_NEW_PER_HOUR` new hosts in the last hour, the new one is refused
    (``{"state": "refused", "error": "too many pending requests"}``). A denied host stays denied until its
    decision expires."""
    now = time.time() if now is None else now
    st = state(key_dir, base_url, env, now)
    if st["state"] != "none":
        return st, False
    key = st["host"]
    with _lock:
        entries = _entries(key_dir, now)
        if any(e["host"] == key for e in entries):
            return state(key_dir, base_url, env, now), False
        waiting = [e for e in entries if e["state"] == "pending"]
        recent = [t for t in _read(rate_path(key_dir)) if isinstance(t, (int, float)) and 0 <= now - t < RATE_WINDOW_S]
        if len(waiting) >= MAX_PENDING or len(recent) >= MAX_NEW_PER_HOUR:
            refused = {"state": "refused", "host": key, "error": TOO_MANY}
        else:
            refused = None
            entries.append({"host": key, "workspace": workspace if isinstance(workspace, str) else None,
                            "at": int(now), "state": "pending", "prompted": False})
            key_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_private(rate_path(key_dir), json.dumps(recent + [int(now)]))
            atomic_write_private(pending_path(key_dir), json.dumps(entries))
    if refused:
        _audit(key_dir, "refused", key, reason=TOO_MANY)
        return refused, False
    _audit(key_dir, "requested", key, workspace=workspace)
    return {"state": "pending", "host": key}, True


def _decide(key_dir: Path, host: str, allow: bool, by: str, env: Mapping[str, str] | None) -> bool:
    if managed(env) or not _valid_key(host):
        return False
    now = time.time()
    with _lock:
        entries = _entries(key_dir, now)
        if not any(e["host"] == host and e["state"] == "pending" for e in entries):
            return False
        rest = [e for e in entries if e["host"] != host]
        if allow:
            hosts = [h for h in allowed_hosts(key_dir) if h != host] + [host]
            atomic_write_private(allowed_path(key_dir), json.dumps(hosts[-MAX_ALLOWED:]))
        else:
            rest.append({"host": host, "workspace": None, "at": int(now), "state": "denied"})
        atomic_write_private(pending_path(key_dir), json.dumps(rest))
    _audit(key_dir, "allowed" if allow else "denied", host, by=by)
    return True


def allow(key_dir: Path, host: str, by: str, env: Mapping[str, str] | None = None) -> bool:
    """A person allowed a waiting host. False if it was not waiting, or the computer is managed."""
    return _decide(key_dir, host, True, by, env)


def deny(key_dir: Path, host: str, by: str, env: Mapping[str, str] | None = None) -> bool:
    return _decide(key_dir, host, False, by, env)


def remove_allowed(key_dir: Path, host: str) -> bool:
    with _lock:
        hosts = allowed_hosts(key_dir)
        if host not in hosts:
            return False
        atomic_write_private(allowed_path(key_dir), json.dumps([h for h in hosts if h != host]))
    _audit(key_dir, "removed", host)
    return True


# ---- telling the person --------------------------------------------------------------------------
#: True while a Shield dialog is on screen: one at a time, for requests and console Allow alike.
_dialog_open = False
#: "unshown" means the dialog could not be put on screen (the request stays unprompted).
UNSHOWN = "unshown"


def prompt_available() -> bool:
    """Can Shield put a dialog in front of the person? macOS only, and not with BYOAI_SHIELD_NO_LINK_PROMPT."""
    return sys.platform == "darwin" and os.environ.get("BYOAI_SHIELD_NO_LINK_PROMPT", "").strip().lower() not in (
        "1", "true", "yes")


def _osascript_prompt(host: str, workspace: str | None) -> str | None:
    """Ask with a macOS dialog: 'allow', 'deny', None (shown, then closed or timed out) or
    :data:`UNSHOWN` (no dialog could be shown)."""
    ws = f" (workspace {workspace})" if workspace else ""
    text = (f"A browser extension asks to connect this Mac to the Coriqo server {host}{ws}. "
            "Allow it only if you started this and trust that address.")
    script = ('display dialog ' + json.dumps(text) + ' with title "Coriqo Shield" '
              'buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" giving up after 600')
    try:
        out = subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, text=True, timeout=620)
    except (OSError, subprocess.TimeoutExpired):
        return UNSHOWN
    if "gave up:true" in out.stdout:
        return None
    if out.returncode == 0 and "button returned:Allow" in out.stdout:
        return "allow"
    if out.returncode != 0 and "-128" in out.stderr:
        return "deny"
    return UNSHOWN


#: The dialog function; tests replace it. Called as ``prompt(host, workspace)``.
show_prompt: Callable[[str, str | None], str | None] = _osascript_prompt


def _claim_dialog() -> bool:
    global _dialog_open
    with _lock:
        if _dialog_open:
            return False
        _dialog_open = True
        return True


def _release_dialog() -> None:
    global _dialog_open
    with _lock:
        _dialog_open = False


def _mark_prompted(key_dir: Path, host: str) -> None:
    with _lock:
        entries = _entries(key_dir, time.time())
        for e in entries:
            if e["host"] == host and e["state"] == "pending":
                e["prompted"] = True
        atomic_write_private(pending_path(key_dir), json.dumps(entries))


def _next_unprompted(key_dir: Path) -> dict | None:
    waiting = [e for e in _entries(key_dir, time.time()) if e["state"] == "pending" and not e["prompted"]]
    return min(waiting, key=lambda e: e["at"], default=None)


def notify(key_dir: Path, prompt: Callable[[str, str | None], str | None] | None = None,
           wait: bool = False) -> None:
    """Show the person the oldest waiting request not yet shown, one dialog at a time; when it closes, the
    next one. A request that arrives while a dialog is open waits its turn. An entry is marked prompted only
    once its dialog was on screen. Off with BYOAI_SHIELD_NO_LINK_PROMPT=1 and on other systems (the console
    and the CLI still list requests). ``wait`` runs on this thread (tests)."""
    if prompt is None:
        if not prompt_available():
            return
        prompt = show_prompt
    if not _claim_dialog():
        return

    def run() -> None:
        try:
            while True:
                e = _next_unprompted(key_dir)
                if e is None:
                    return
                try:
                    answer = prompt(e["host"], e["workspace"])
                except Exception:  # a broken dialog must not leave the slot taken
                    logger.exception("link host prompt failed")
                    return
                if answer == UNSHOWN:
                    return  # stays unprompted; the next request tries again
                _mark_prompted(key_dir, e["host"])
                if answer == "allow":
                    allow(key_dir, e["host"], by="macos_prompt")
                elif answer == "deny":
                    deny(key_dir, e["host"], by="macos_prompt")
        finally:
            _release_dialog()
    if wait:
        run()
    else:
        threading.Thread(target=run, name="shield-link-host-prompt", daemon=True).start()


CONFIRM_MESSAGES = {
    "unavailable": ("Allow from this page needs a confirmation dialog on this computer, and none can be shown "
                    "here. Run in a terminal: byoai-shield link-host allow {host}"),
    "busy": "Another Shield dialog is open on this computer. Answer it, then try again.",
    "declined": "{host} was not confirmed in the dialog on this computer, so nothing changed.",
    "not_waiting": "{host} is not waiting; nothing changed.",
}


def confirm_allow(key_dir: Path, host: str, env: Mapping[str, str] | None = None) -> str:
    """Console Allow: takes effect only when the person confirms the OS dialog naming ``host``. Returns
    'allowed', or a key of :data:`CONFIRM_MESSAGES`. Blocks while the dialog is up."""
    e = next((x for x in pending(key_dir) if x["host"] == host), None)
    if managed(env) or e is None:
        return "not_waiting"
    if not prompt_available():
        return "unavailable"
    if not _claim_dialog():
        return "busy"
    try:
        answer = show_prompt(host, e["workspace"])
        if answer != UNSHOWN:
            _mark_prompted(key_dir, host)
    finally:
        _release_dialog()
    if answer == UNSHOWN:
        return "unavailable"
    if answer != "allow":
        return "declined"
    return "allowed" if allow(key_dir, host, by="console+macos_prompt", env=env) else "not_waiting"


# ---- CLI: byoai-shield link-host ------------------------------------------------------------------
def run_cli(argv: list[str], key_dir: Path, out=None) -> int:
    """``byoai-shield link-host`` lists waiting requests; ``allow <host>`` / ``deny <host>`` decide one."""
    out = out or sys.stdout
    if managed():
        print(f"This computer's Coriqo addresses are set by IT ({SETTING}); nothing can be allowed here.", file=out)
        return 1
    if not argv:
        waiting = pending(key_dir)
        if not waiting:
            print("No Coriqo address is waiting to be allowed.", file=out)
            return 0
        print("Waiting (requests expire after 24 hours):", file=out)
        for e in waiting:
            print(f"  {e['host']}" + (f"  workspace {e['workspace']}" if e["workspace"] else ""), file=out)
        print("Allow one with: byoai-shield link-host allow <host>   (or deny <host>)", file=out)
        return 0
    if len(argv) != 2 or argv[0] not in ("allow", "deny"):
        print("usage: byoai-shield link-host [allow|deny <host>]", file=out)
        return 2
    ok = (allow if argv[0] == "allow" else deny)(key_dir, argv[1].strip().lower(), by="cli")
    print((f"{'Allowed' if argv[0] == 'allow' else 'Denied'} {argv[1]}." if ok
           else f"{argv[1]} is not waiting; nothing changed."), file=out)
    return 0 if ok else 1

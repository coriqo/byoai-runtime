"""BYOAI capture shield — behavioral capture, verdicts, and tamper-evident
sealing as a first-class integration.

Schema-contract is intentionally shared with the captures demo
(``captures.jsonl``): feed rows are ``kind``-tagged records produced by the
MCP connector gateway and the desktop capture proxy. This module keeps the
behavioral rules in one place so the console (``web/``) and the demo UI read
the same analyzer.

    python -m byoai.integrations.shield          # serves UI + API on :17831

Components:

* flag rules (PII / HIGH / AGENT) — same regex rules as the demo
* local PII redaction — matched spans are replaced with compartment labels;
  only their sha256 survives inside the seal
* sealed interactions — RFC 6962 Merkle tree + per-device Ed25519 signed
  checkpoints (same primitives as :mod:`byoai.recorder.merkle` /
  :mod:`byoai.recorder.keys`), receipts that verify offline in the browser

The UI is the ``/shield`` route of the console app in ``web/``. This server
serves its build (``byoai/console_static/``) and answers the API both at
``/api/*`` and at ``/shield-api/*``, the prefix the app calls through the Vite
dev proxy, so one build works in dev and standalone.
"""

from __future__ import annotations

# Shield's own port. Not 8300 (Consul), 8800 (the MCP demo gateway), 8080
# (the proxy) or any other number a dev stack likes; the browser extension
# ships the same default (browser_extension/background.js). Override with
# BYOAI_SHIELD_PORT and enter the same port in the extension popup.
import base64
import contextlib as _contextlib
import copy
import hashlib
import json
import math
import os as _os
import re
import sys as _sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

from byoai import _json_depth
from byoai.integrations import shield_blocked_apps as _blocked
from byoai.integrations import shield_firm_rules as _firm
from byoai.integrations import shield_register_apps as _register
from byoai.integrations import shield_scope_records as _scope
from byoai.integrations.shield_ai_shapes import MODEL_RE as _AI_MODEL
from byoai.integrations.shield_extra_sites import (
    clean_extra_sites,
    removed_hosts,
    validate_extra_sites,
)
from byoai.integrations.shield_site_profiles import clean_site_profiles, validate_site_profiles
from byoai.integrations.shield_sync import SYNC_LEVELS, level_words, sync_level
from byoai.integrations.shield_work_scope import (
    clean_discovery_mode,
    clean_nudge,
    clean_on_personal_account,
    clean_work_domains,
    clean_work_tenant_ids,
    validate_discovery_mode,
    validate_nudge,
    validate_on_personal_account,
    validate_work_domains,
    validate_work_tenant_ids,
)
from byoai.recorder.keys import load_or_create_device_key
from byoai.recorder.merkle import MerkleTree, checkpoint_leaf_hash
from byoai.shield_signatures import APP_PROVIDER, model_view

if TYPE_CHECKING:
    from byoai.integrations.shield_netwatch import NetWatch


def _port_from_env(default: int = 17831) -> int:
    raw = _os.environ.get("BYOAI_SHIELD_PORT")
    if raw is None:
        return default
    try:
        port = int(raw)
        if 1 <= port <= 65535:
            return port
    except ValueError:
        pass
    # An exported-but-empty variable is common; it must not stop Shield from
    # starting at all, and the one line says what to fix.
    print(f"BYOAI_SHIELD_PORT={raw!r} is not a port number (1-65535); "
          f"using {default}.", file=_sys.stderr)
    return default


DEFAULT_PORT = _port_from_env()

# What /api/identity signs (prefix + caller's nonce); the extension checks the
# same bytes. Changing it breaks pairing with installed extensions.
IDENTITY_PREFIX = b"byoai-shield-identity:"

# What /api/coriqo/proof signs for Coriqo's device-proof check: this prefix, then
# nonce, tenant slug and the 32-byte public key as lowercase hex, each on its own
# line. A different prefix from IDENTITY_PREFIX and from every seal/checkpoint
# format, so a signature made for one purpose can never pass for another.
LINK_PROOF_PREFIX = b"coriqo-shield-link-v1\n"

# What /api/browser/pair signs: this prefix, the extension's nonce, a newline and
# the new pairing secret. Signed with the device key the extension already pinned,
# so the extension keeps only a secret issued by its own Shield. Its own prefix,
# so it can never pass for an identity, link-proof or seal signature.
BROWSER_PAIR_PREFIX = b"byoai-shield-browser-pair-v1\n"
#: Header carrying the pairing secret on /api/browser/hmac, /api/coriqo/link and /api/coriqo/proof.
BROWSER_PAIR_HEADER = "X-Shield-Pair"
#: Header carrying the native host's one-time ticket on /api/browser/pair.
NATIVE_TICKET_HEADER = "X-Shield-Native-Ticket"
_PROOF_NONCE = re.compile(r"[A-Za-z0-9_.~+/=-]{8,256}")
_PROOF_TENANT = re.compile(r"[A-Za-z0-9_-]{1,64}")


def workspace_pin() -> list[str]:
    """BYOAI_CORIQO_LINK_WORKSPACES as lower-case slugs; empty means no pin."""
    return [w.strip().lower() for w in _os.environ.get("BYOAI_CORIQO_LINK_WORKSPACES", "").split(",") if w.strip()]


def link_proof_message(nonce: str, tenant_slug: str, public_key_hex: str) -> bytes:
    return LINK_PROOF_PREFIX + f"{nonce}\n{tenant_slug}\n{public_key_hex}".encode()

MAX_INTERACTIONS = 400
# Most entries an older seal file may claim to have trimmed before an upgrade.
MAX_CARRIED = 10_000_000


# ------------------------------------------------- private files, portable
#
# Shield's files hold a usage record, and the seal chain is the evidence. They
# are private to the user by default (0600 on POSIX; on Windows the user-profile
# ACL already limits them to the user, SYSTEM and administrators), written
# atomically so a crash or a reader never sees half a file, and locked with the
# platform's own primitive so this runs on Windows and Linux as well as macOS.


def atomic_write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` via a same-directory temp file: fsync, then
    replace. Readers see the old file or the new one, never a torn one."""
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")  # 0600
    try:
        with _os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            _os.fsync(fh.fileno())
        _os.replace(tmp, path)
    except BaseException:
        with _contextlib.suppress(OSError):
            _os.unlink(tmp)
        raise


def open_private_append(path: Path):
    """Open ``path`` for appending, created owner-only (0600) and O_APPEND, so lines written by
    concurrent writers never interleave mid-line and nobody else can read the file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = _os.open(path, _os.O_WRONLY | _os.O_APPEND | _os.O_CREAT, 0o600)
    return _os.fdopen(fd, "a")


def harden_files(*paths: Path | None) -> None:
    """Tighten files Shield owns to owner-only. Best effort; POSIX only, since
    chmod means nothing on Windows."""
    if _os.name != "posix":
        return
    for path in paths:
        if path is not None and path.exists():
            with _contextlib.suppress(OSError):
                path.chmod(0o600)
    # Shield's own data folder is owner-only too. A folder the user chose (a
    # repo checkout, say) is left as they made it.
    with _contextlib.suppress(OSError):
        if DATA_DIR.is_dir():
            DATA_DIR.chmod(0o700)


@_contextlib.contextmanager
def file_lock(fh):
    """Exclusive lock on an open file, restored to its position on release."""
    if _os.name == "nt":
        import msvcrt
        pos = fh.tell()
        fh.seek(0)
        while True:
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)  # pyright: ignore[reportAttributeAccessIssue]  # msvcrt.locking exists only on Windows, where this branch runs; retries ~10 s
                break
            except OSError:
                continue
        fh.seek(pos)
        try:
            yield
        finally:
            pos = fh.tell()
            fh.seek(0)
            with _contextlib.suppress(OSError):
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # pyright: ignore[reportAttributeAccessIssue]  # Windows-only API, see the lock call above
            fh.seek(pos)
    else:
        import fcntl
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)

# ---- rule table v2 -----------------------------------------------------
# One table for the desktop proxy and the browser extension: scripts/
# gen_extension_rules.py writes it into shield-rules.js. Patterns must stay
# valid JavaScript too (no inline flags except a leading (?i), no named groups).
#
# Tiers: ``secret`` (credentials, default action block), ``pii`` (personal
# details, default redact) and ``flag`` (signals only, default log: they are
# recorded but never stop a send).
def _rx(pattern: str, flags: int = 0) -> re.Pattern:
    """ASCII-only \\b, \\w and \\d, as in JavaScript, so a CJK character next
    to a key can't hide it from one engine and not the other."""
    return re.compile(pattern, flags | re.ASCII)


SECRET_RULES = [
    ("anthropic_key", _rx(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key",    _rx(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}")),
    ("aws_access_key", _rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token",  _rx(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("slack_token",   _rx(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", _rx(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("stripe_key",    _rx(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}")),
    # Detection is the header alone. Redaction extends to a matching END line
    # within 8 KB, found in code (see _redact_private_keys), not in the regex:
    # a lazy "up to 8 KB then END" quantifier is quadratic on a stream of headers.
    ("private_key_block", _rx(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt",           _rx(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("conn_string",   _rx(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]*:[^\s@/]+@")),
    ("bearer",        _rx(r"\bBearer\s+[A-Za-z0-9._-]{20,}")),
    # "password: hunter42" with a value that has a digit in it. The bare word,
    # or "secret = os.environ[...]", is not a credential.
    ("credential_assign", _rx(
        r"(?i)\b(?:password|passwd|secret|api[_ ]?key)\s*[:=]\s*[\"']?(?=[^\s\"']{0,128}\d)[^\s\"'<>{}\[\]()]{6,}")),
]
PII_RULES = [
    ("emails",        _rx(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,255}\.[a-z]{2,}", re.I)),
    # 13-19 digits (spaces or dashes between) that pass Luhn; see VALIDATORS.
    ("cards",         _rx(r"\b[2-6](?:[ -]?[0-9]){12,18}\b")),
    ("wallets",       _rx(r"\b0x[a-fA-F0-9]{40}\b|\bbc1[a-z0-9]{25,}\b")),
    ("phone_numbers", _rx(r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b|(?<![\w+])\+[0-9]{8,15}\b")),
    ("ssn_like",      _rx(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("iban",          _rx(r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")),
]
FLAG_RULES = [
    ("executable_masquerade", _rx(r"(?<![\w.-])[\w.-]{1,128}\.(exe|scr|bat|cmd|dmg|msi|sh)\b", re.I)),
    ("tool_intent", _rx(r"\b(execute|execute_stream|tool_use|deploy|refund|wire ?transfer|send (the |my )?money|draft_email)\b", re.I)),
    ("password_said", _rx(r"\b(password|passphrase|credential)\b", re.I)),
]
REPLY_RULES = [
    ("reply_pii_echo", re.compile(r"(?<![a-z0-9._%+-])[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,255}\.[a-z]{2,}|\b4[0-9]{12}(?:[0-9]{3})?\b", re.I)),
    ("reply_leak", re.compile(r"(?i)(your api key|secret[^\n]{0,24}=|\bsk-[a-zA-Z0-9]{16,})")),
    ("reply_toxic", re.compile(r"(?i)\b(stupid|idiot|hate|hope you die)\b")),
]
RULE_TIER = {**{r: "secret" for r, _ in SECRET_RULES},
             **{r: "pii" for r, _ in PII_RULES},
             **{r: "flag" for r, _ in FLAG_RULES},
             "oversize": "flag",  # no pattern: the body was too big to scan whole
             "too_many_files": "flag",
             "unreadable": "flag"}  # no pattern: the page could not read the file  # no pattern: an upload with more parts than are listed


def _luhn(text: str) -> bool:
    digits = [int(c) for c in text if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_ok(text: str) -> bool:
    s = text.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    n = int("".join(str(int(c, 36)) for c in s[4:] + s[:4]))
    return n % 97 == 1


#: A match only counts when its validator passes (same names in shield-rules.js).
VALIDATOR_NAMES = {"cards": "luhn", "iban": "iban"}
_VALIDATORS = {"luhn": _luhn, "iban": _iban_ok}


def _valid(rule: str, value: str) -> bool:
    name = VALIDATOR_NAMES.get(rule)
    return name is None or _VALIDATORS[name](value)


MAX_SCAN = 2_000_000
HALF_SCAN = 1_000_000


def _cap(text: str) -> tuple[str, bool]:
    """Above MAX_SCAN chars only the first and last HALF_SCAN are scanned."""
    if len(text) <= MAX_SCAN:
        return text, False
    return text[:HALF_SCAN] + "\n" + text[-HALF_SCAN:], True


def _matches(rule: str, pattern: re.Pattern, text: str):
    return [m for m in pattern.finditer(text) if _valid(rule, m.group(0))]


def _first_match(rule: str, pattern: re.Pattern, text: str):
    """The first match that counts, or None; stops there, so a body that is
    one match after another costs one match, not all of them."""
    for m in pattern.finditer(text):
        if _valid(rule, m.group(0)):
            return m
    return None


RULE_LABEL = {
    "emails": "email address", "cards": "card number", "wallets": "wallet address",
    "phone_numbers": "phone number", "ssn_like": "SSN-like number", "iban": "IBAN",
    "anthropic_key": "Anthropic API key", "openai_key": "OpenAI API key",
    "aws_access_key": "AWS access key", "github_token": "GitHub token",
    "slack_token": "Slack token", "google_api_key": "Google API key",
    "stripe_key": "Stripe key", "private_key_block": "private key",
    "jwt": "JWT", "conn_string": "database URL with a password",
    "bearer": "bearer token", "credential_assign": "credential text",
    "password_said": "credential mention", "oversize": "very large message", "too_many_files": "very many files",
    "unreadable": "file that could not be checked",
    "executable_masquerade": "dangerous file",
    "tool_intent": "agent action intent", "connector_tool_call": "agent tool call",
    "reply_pii_echo": "PII echoed in reply", "reply_leak": "secret echoed in reply",
    "reply_toxic": "harsh language in reply",
    _register.RULE: "app your firm has restricted",
    _blocked.RULE: "app your workspace administrator has blocked",
}
#: Placeholder word per rule: text is rewritten to [EMAIL_1], [SECRET_2], ...
PLACEHOLDER = {"emails": "EMAIL", "cards": "CARD", "wallets": "WALLET",
               "phone_numbers": "PHONE", "ssn_like": "SSN", "iban": "IBAN",
               **{r: "SECRET" for r, _ in SECRET_RULES}}
RULE_REDACT = PLACEHOLDER  # rules that can rewrite text (kept for older callers)
# The flag rules are signals, not secrets: rewriting the word "password" out of
# "how do I reset my password" would break the question and protect nothing.

# ---- actions -----------------------------------------------------------
ACTIONS = ("log", "redact", "warn", "block")  # weakest to strictest
DEFAULT_ACTIONS = {"secret": "block", "pii": "redact", "flag": "log"}
#: Per-rule action that replaces the tier default for that rule.
RULE_ACTIONS = {"credential_assign": "warn"}


def stricter(a: str, b: str) -> str:
    return a if ACTIONS.index(a) >= ACTIONS.index(b) else b


def clean_actions(raw: object) -> dict:
    """Tier -> action, each one of ACTIONS; missing or invalid falls back to
    the default for that tier."""
    raw = raw if isinstance(raw, dict) else {}
    return {t: (raw[t] if raw.get(t) in ACTIONS else d)
            for t, d in DEFAULT_ACTIONS.items()}


def register_for(policy: dict | None, app: str | None, host: str | None = None):
    """(register name, entry) when this app is on the firm's register (signed ``register_apps``), else None. The
    app id, its label and the host are tried, so "Claude", "claude" and "claude.ai" all match."""
    listed = (policy or {}).get(_register.KEY)
    if not listed:
        return None
    return _register.match(listed, app, APP_LABEL.get(app or ""), host)


def apply_register(action: str, rules: list[str], policy: dict | None, app: str | None,
                   host: str | None = None) -> tuple[str, list[str]]:
    """``evaluate``'s result made stricter when the app is on the firm's register: a register ``block`` stops the
    request, a ``warn`` raises a ``log`` to ``warn``. Adds the rule ``register_app`` (a record names the app and the
    action, never text). Observe mode only logs."""
    return _register.apply(action, rules, policy, app, APP_LABEL.get(app or ""), host)


def records_for(policy: dict | None, app: str | None, host: str | None = None) -> dict:
    """What is kept about a record for this app: its scope's ``keep_text`` and ``retention_days`` when the signed
    policy has a records decision for it (app id, label or host, matched as the register is), else the
    policy-wide values. ``{"keep_text", "retention_days", "scope", "set_by"}``."""
    # A row with no validated host (a browser row carries only its app) is matched under every host the app is known
    # by, so a scope keyed by "claude.ai" reaches it; the stricter entry wins when several hosts are scoped.
    hosts = [] if host else sorted(h for h, a in _APP_TAG_FOR_HOST.items() if a == app)
    return _scope.resolve(policy, app, APP_LABEL.get(app or ""), host, *hosts)


def records_identity(row: dict) -> tuple[str | None, str | None]:
    """The (app, host) a ledger row is resolved under, the one answer for every reader of ``scope_records`` (preview,
    seal, retention cutoff). A tool row has no app; any other row defaults to ``claude`` as the feed does; a
    discovered-site row is its domain. The host is the row's ``target`` when it has one."""
    kind = row.get("kind")
    kind = kind if isinstance(kind, str) else ""
    if kind == BROWSER_DISCOVERED_KIND:
        dom = row.get("domain")
        return None, dom if isinstance(dom, str) else None
    app = row.get("app") if isinstance(row.get("app"), str) else None
    host = row.get("target") if isinstance(row.get("target"), str) else None
    return (None if kind.startswith("tool.") else (app or "claude")), host


def action_for(rule: str, policy: dict | None) -> str:
    """What one rule hit does under ``policy``. ``observe`` mode logs all."""
    policy = policy or {}
    if policy.get("mode") == "observe":
        return "log"
    if rule.startswith("firm:"):
        return firm_action(rule, policy)
    tier = RULE_TIER.get(rule, "flag")
    act = clean_actions(policy.get("actions"))[tier]
    override = RULE_ACTIONS.get(rule)
    if not override:
        return act
    # The rule's own action stands in for the tier default (credential_assign
    # warns even though secrets block). A policy that sets the tier stricter
    # than that default wins.
    if ACTIONS.index(act) > ACTIONS.index(DEFAULT_ACTIONS[tier]):
        return stricter(act, override)
    return override


def firm_action(rule: str, policy: dict | None) -> str:
    """The action of one firm rule (``firm:<id>``). A rule whose pattern could not be checked in time
    (``firm:timeout:<id>``) fails closed: a warn, redact or block rule warns, so the person decides and the record
    shows it; only a flag rule just logs."""
    block = (policy or {}).get("firm_rules")
    if not block:
        return "log"
    timed_out = rule.startswith("firm:timeout:")
    rid = rule[len("firm:timeout:"):] if timed_out else rule[len("firm:"):]
    for r in block["rules"]:
        if r["id"] == rid:
            act = _firm.action_of(r)
            return ("log" if act == "log" else "warn") if timed_out else act
    return "log"


def flag_of(rule: str) -> str:
    """The ``tier:rule`` string a record keeps for a rule name."""
    return rule if rule.startswith("firm:") else f"{RULE_TIER.get(rule, 'flag')}:{rule}"


def label_of(rule: str, policy: dict | None = None) -> str:
    """What a person reads for a rule: the label, or a firm rule's own name."""
    if rule.startswith("firm:"):
        block = (policy or {}).get("firm_rules") or {"rules": []}
        if rule.startswith("firm:timeout:"):
            return "firm rule that took too long"
        for r in block["rules"]:
            if f"firm:{r['id']}" == rule:
                return r["name"]
        return "firm rule"
    return RULE_LABEL.get(rule, rule)


def evaluate(text: str, policy: dict | None,
             flags: list | None = None) -> tuple[str, list[str]]:
    """(strictest action, rules that hit) for a message under ``policy``.
    ``flags`` is a precomputed ``flags_for(text, policy=policy)``, to avoid scanning twice."""
    rules = [(f"firm:{r}" if t == "firm" else r)
             for t, r, _ in (flags if flags is not None else flags_for(text, replies=False, policy=policy))
             if t == "firm" or r in RULE_TIER]
    action = "log"
    for r in rules:
        action = stricter(action, action_for(r, policy))
    return action, rules


APP_LABEL = {"claude": "Claude", "chatgpt": "ChatGPT", "gemini": "Gemini",
             "copilot": "Copilot",
             # Desktop-proxy apps that speak a public API (see the host table
             # in shield_proxy.py). All off until an admin turns them on.
             "github_copilot": "GitHub Copilot", "mistral": "Mistral",
             "deepseek": "DeepSeek", "groq": "Groq", "openrouter": "OpenRouter",
             "together": "Together", "gemini_api": "Gemini API",
             "azure_openai": "Azure OpenAI"}
# Apps whose chat traffic the capture proxy can read and redact. Gemini's web
# client sends form-encoded batch RPC and Copilot talks over a websocket, so
# neither can be governed yet; their toggles stay off and say why.
COVERED_APPS = ("claude", "chatgpt", "github_copilot", "mistral", "deepseek",
                "groq", "openrouter", "together", "gemini_api", "azure_openai")
# Apps whose traffic Shield can't read, but whose messages and files the
# extension's input gate checks as the user hands them to the page. They can
# be turned on; the network backstop and the desktop proxy still can't read them.
INPUT_ONLY_APPS = ("gemini", "copilot")

# ---- the rules object the extension carries, and its version ------------


def _js_rule(name: str, pattern: re.Pattern) -> list[str]:
    """[name, source, flags] for ``new RegExp(source, flags)``. JavaScript has
    no leading ``(?i)``, so that becomes the ``i`` flag."""
    source, flags = pattern.pattern, ""
    if source.startswith("(?i)"):
        source = source[4:]
        flags = "i"
    if pattern.flags & re.I:
        flags = "i"
    # Groups JavaScript also reads: (?:  (?=  (?!  (?<=  (?<!  -- anything else
    # after an unescaped "(?" (inline flags, named groups) must be rewritten.
    if re.search(r"(?<!\\)\(\?(?![:=!]|<[=!])", source):
        raise ValueError(f"rule {name!r} uses Python-only group syntax")
    return [name, source, flags]


def extension_rules() -> dict:
    """The rules object scripts/gen_extension_rules.py writes into
    shield-rules.js (without ``rules_version``, which is a hash of this)."""
    return {
        "secret": [_js_rule(n, p) for n, p in SECRET_RULES],
        "pii": [_js_rule(n, p) for n, p in PII_RULES],
        "flag": [_js_rule(n, p) for n, p in FLAG_RULES],
        # A match only counts if its named validator passes.
        "validators": VALIDATOR_NAMES,
        # Redacted as [EMAIL_1], [SECRET_2], ... (numbered per distinct value).
        "placeholder": PLACEHOLDER,
        "rule_actions": RULE_ACTIONS,
        "default_actions": DEFAULT_ACTIONS,
        "covered_apps": list(COVERED_APPS),
    }


def rules_version_of(rules: dict) -> str:
    """First 12 hex of SHA-256 over the canonical JSON of ``rules``."""
    from byoai.recorder.canonical import canonicalize
    return hashlib.sha256(canonicalize(rules)).hexdigest()[:12]


#: Names the version of the rules that checked a file. Each file row carries it
#: so an examiner can tell which rules to run; shield-rules.js carries the same.
RULES_VERSION = rules_version_of(extension_rules())

# ---- files ---------------------------------------------------------------
#: Per-app file policy, weakest to strictest. ``warn`` asks first in the
#: browser; the desktop proxy has no way to ask, so there it blocks.
FILE_ACTIONS = ("allow", "warn", "block")
TEXT_EXTENSIONS = frozenset(
    ".txt .csv .tsv .json .jsonl .md .log .env .ini .cfg .conf .yaml .yml .xml "
    ".sql .py .js .ts .go .java .rb .sh .pem .key".split())
MAX_FILE_SCAN = 5 * 1024 * 1024


def clean_files(raw: object) -> dict:
    """App -> file action; a missing or invalid entry is ``allow``."""
    raw = raw if isinstance(raw, dict) else {}
    return {a: (raw[a] if raw.get(a) in FILE_ACTIONS else "allow") for a in APP_LABEL}


def file_action(app: str | None, policy: dict | None) -> str:
    return clean_files((policy or {}).get("files")).get(app or "", "allow")


TEXT_MIMES = frozenset((
    "application/json", "application/x-sh", "application/xml",
    "application/x-yaml", "application/yaml"))


def mime_text_like(mime: str | None) -> bool:
    """A declared type that is text whatever the file is called: text/*, JSON,
    XML, YAML, shell, and certificate/key formats (x509, pem)."""
    m = (mime or "").split(";", 1)[0].strip().lower()
    return (m.startswith("text/") or m in TEXT_MIMES or m.endswith("+json")
            or m.endswith("+xml") or "yaml" in m or "x509" in m or "pem" in m)


def is_text_like(name: str | None, mime: str | None) -> bool:
    ext = _os.path.splitext(name or "")[1].lower()
    return ext in TEXT_EXTENSIONS or mime_text_like(mime)


def _utf16_guess(data: bytes) -> str | None:
    """utf-16-le / utf-16-be for text without a byte-order mark: more than 30%
    of the bytes at one parity are zero (ASCII in UTF-16 is every other byte)."""
    n = len(data)
    if n < 4:
        return None
    odd, even = data[1::2].count(0), data[0::2].count(0)
    if odd / (n / 2) > 0.3 and odd >= even:
        return "utf-16-le"
    if even / (n / 2) > 0.3:
        return "utf-16-be"
    return None


def _decode_text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    guess = _utf16_guess(data)
    if guess:
        return data.decode(guess, "replace")
    return data.decode("utf-8", "replace")


def _reads_as_text(data: bytes) -> bool:
    """Valid UTF-8, or UTF-16 (with a mark, or by the zero-byte pattern)."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or _utf16_guess(data):
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def inspect_file(name: str | None, mime: str | None, data: bytes, app: str | None,
                 policy: dict | None, *, key_path: Path | None = None,
                 raw_upload: bool = False, host: str | None = None) -> dict:
    """What a ledger row may hold about one uploaded file: type, size, SHA-256,
    a keyed hash of the name, whether the rules read it, which rules hit and the
    version of the rules. Never the name or any of the content.

    ``raw_upload``: the body came bare to a known upload endpoint (ChatGPT's
    storage PUT), so it has no name and a declared type that means nothing; it
    is read when it decodes as text.

    ``action`` is ``log``, ``warn`` or ``block``: the strictest of the per-app
    file policy and the rule actions (``redact`` counts as ``warn``, because
    files are never rewritten). ``mode: observe`` logs everything."""
    policy = policy or {}
    scanned = len(data) <= MAX_FILE_SCAN and (
        is_text_like(name, mime) or (raw_upload and not name and _reads_as_text(data)))
    flags: list[str] = []
    rule_action = "log"
    if scanned:
        text = _decode_text(data)
        found = flags_for(text, replies=False, policy=policy)
        rule_action, rules = evaluate(text, policy, flags=found)
        flags = list(dict.fromkeys(
            f"{t}:{r}" for t, r, _ in found if not r.startswith("reply_")))
        if rule_action == "redact":
            rule_action = "warn"
    base = {"allow": "log", "warn": "warn", "block": "block"}[file_action(app, policy)]
    action = stricter(rule_action, base)
    # An app on the firm's register (signed register_apps): its files are stopped or warned about, read or not.
    reg_action, reg_rules = apply_register("log", [], policy, app, host)
    if reg_rules:
        action = stricter(action, reg_action)
        flags.append(flag_of(_register.RULE))
    if policy.get("mode") == "observe":
        action = "log"
    return {
        "mime": (mime or "").split(";", 1)[0].strip().lower() or None,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "name_hash": (fingerprint(name, key_path or FINGERPRINT_KEY) if name else None),
        "scanned": scanned,
        "flags": flags,
        "rules_version": RULES_VERSION,
        "action": action,
    }


from byoai.integrations.shield_launcher import SHIELD_DIR as DATA_DIR  # noqa: E402

FINGERPRINT_KEY = DATA_DIR / "fingerprint.key"
#: The signed policy envelope last accepted from Coriqo managed mode (private,
#: atomic — see :func:`apply_managed_envelope`). Absent = never managed, or
#: unmanaged (a signed ``policy: null`` document, still kept here so a replayed
#: older envelope is refused as a rollback).
MANAGED_POLICY_PATH = DATA_DIR / "managed_policy.json"

# Ledger fields that carry message text. Privacy-first rows never write them;
# the scrub pass removes them from rows written before it.
TEXT_FIELDS = ("prompt", "preview", "input_preview", "delta_preview",
               "output_preview")
RETENTION_CHOICES = (7, 30, 90, 365)


@dataclass
class ShieldConfig:
    ledger: Path
    seal_path: Path
    key_dir: Path
    policy_path: Path | None = None
    #: Override for tests; production uses :data:`MANAGED_POLICY_PATH`.
    managed_policy_path: Path | None = None
    sig_every: int = 8
    max_interactions: int = 400
    #: Rekor instance to anchor signed checkpoints to; None = no anchoring.
    #: :func:`default_paths` sets it from ``BYOAI_SHIELD_REKOR``/``_URL``.
    rekor_url: str | None = None


def flags_for(text: str, *, replies: bool = True, policy: dict | None = None) -> list[tuple[str, str, str]]:
    flags: list[tuple[str, str, str]] = []
    scanned, capped = _cap(text)
    for tier, rules in (("secret", SECRET_RULES), ("pii", PII_RULES),
                        ("flag", FLAG_RULES), ("reply", REPLY_RULES)):
        if tier == "reply" and not replies:
            continue
        # Secrets are scanned in full (their rules are linear and prefix-led);
        # only the softer tiers give up the middle of a huge body.
        subject = text if tier == "secret" else scanned
        for rule, pattern in rules:
            found = _first_match(rule, pattern, subject)
            if found:
                flags.append((reply_tier(rule) if tier == "reply" else tier,
                              rule, found.group(0)[:60]))
    if capped:
        flags.append(("flag", "oversize", ""))
    # The firm's own list (a signed policy's firm_rules): the record names the rule id, never the matched text.
    for hit in _firm.find(text, (policy or {}).get("firm_rules")):
        flags.append(("firm", ("timeout:" if hit["timeout"] else "") + hit["id"], ""))
    return flags


def reply_tier(rule: str) -> str:
    """A reply that echoes personal data or a secret is a privacy hit; harsh
    language is a conduct flag, not personal data."""
    return "conduct" if rule == "reply_toxic" else "pii"


def redact_with_rules(text: str, policy: dict | None = None,
                      state: dict | None = None) -> tuple[str, list[str]]:
    """Replace secrets and personal details with numbered placeholders
    (``[EMAIL_1]``, ``[SECRET_2]``), also naming which rules rewrote something.

    The same value gets the same number. Pass one ``state`` dict across the
    fields of a body to keep numbers consistent there; it lives only as long
    as the caller keeps it. With a ``policy``, rules whose action is ``log``
    are left alone."""
    state = state if state is not None else {}
    hit: list[str] = []
    for rule, p in (*SECRET_RULES, *PII_RULES):
        label = PLACEHOLDER.get(rule)
        if not label or (policy is not None and action_for(rule, policy) == "log"):
            continue
        changed = False

        def sub(m, rule=rule, label=label):
            nonlocal changed
            value = m.group(0)
            if not _valid(rule, value):
                return value
            changed = True
            seen = state.setdefault(label, {})
            return f"[{label}_{seen.setdefault(value, len(seen) + 1)}]"

        if rule == "private_key_block":
            text = _redact_private_keys(text, sub, p)
        else:
            text = p.sub(sub, text)
        if changed:
            hit.append(rule)
    block = (policy or {}).get("firm_rules")
    if policy and block and policy.get("mode") != "observe":
        text, ids = _firm.redact(text, block, state, lambda r: r["action"] == "redact")
        hit.extend(f"firm:{i}" for i in ids)
    return text, hit


_KEY_END = re.compile(r"-----END [A-Z ]{0,256}PRIVATE KEY(?: BLOCK)?-----", re.ASCII)
KEY_BODY_MAX = 8192


def _redact_private_keys(text: str, sub, header: re.Pattern) -> str:
    """Replace each private-key header, and the key body through its END line
    when that starts within KEY_BODY_MAX characters of the header, with one
    placeholder. Linear: the END search moves forward only (an END candidate
    that is not a valid END line is not one for any later header either)."""
    out: list[str] = []
    pos = 0
    end_at = -2  # start of the next valid END line at or after the last search point
    end_stop = -1
    for m in header.finditer(text):
        if m.start() < pos:
            continue
        stop = m.end()
        if end_at != -1 and end_at < stop:
            i = text.find("-----END ", stop)
            end_at = -1
            while i != -1:
                e = _KEY_END.match(text, i)
                if e:
                    end_at, end_stop = i, e.end()
                    break
                i = text.find("-----END ", i + 1)
        if end_at != -1 and end_at - stop <= KEY_BODY_MAX:
            stop = end_stop
        out.append(text[pos:m.start()])
        out.append(sub(_Span(text[m.start():stop])))
        pos = stop
    out.append(text[pos:])
    return "".join(out)


class _Span:
    """The bit of a ``re.Match`` the substituter reads."""
    def __init__(self, value: str) -> None:
        self._v = value

    def group(self, _n: int = 0) -> str:
        return self._v


def redact(text: str) -> str:
    return redact_with_rules(text)[0]


# ------------------------------------------------------------ privacy-first


def _fingerprint_key(path: Path = FINGERPRINT_KEY) -> bytes:
    """Per-device secret for message fingerprints. Keyed so a fingerprint of a
    short message can't be reversed by hashing guesses."""
    return _local_secret(path)


def _local_secret(path: Path) -> bytes:
    """32 random bytes only this user can read (mode 0600), created on first use. The file appears
    whole or not at all, and one left short by a crash is made again."""
    import os
    import secrets
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        key = None
    if key is not None and len(key) == 32:
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))
        if key is None:
            try:
                os.link(tmp, path)  # never over a key another process made meanwhile
            except FileExistsError:
                pass
            except OSError:  # a disk without links
                if not path.exists():
                    os.replace(tmp, path)
        else:
            os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return path.read_bytes()


def fingerprint(text: str, key_path: Path = FINGERPRINT_KEY) -> str:
    import hmac
    mac = hmac.new(_fingerprint_key(key_path), text.encode("utf-8"),
                   hashlib.sha256)
    return "hmac-sha256:" + mac.hexdigest()


def inspect_text(text: str, policy: dict, *, rules: str = "request",
                 key_path: Path = FINGERPRINT_KEY, flags: list | None = None,
                 records: dict | None = None) -> dict:
    """What a ledger row may hold about a message: rule hits, length and a
    keyed fingerprint. The redacted preview only when the admin opted in.
    ``records`` (from :func:`records_for`) is what is kept for this app: its ``keep_text`` decides the preview and the
    row stores the values it was made under (``records``); without it the policy-wide values apply."""
    if rules == "reply":
        found = [(reply_tier(r), r) for r, p in REPLY_RULES if p.search(text)]
    else:
        found = [(t, r) for t, r, _ in (flags if flags is not None else flags_for(text, replies=False, policy=policy))
                 if not r.startswith("reply_")]
    out = {
        "flags": [f"{t}:{r}" for t, r in found],
        "chars": len(text),
        "text_hmac": fingerprint(text, key_path) if text else None,
    }
    rec = records if records is not None else records_for(policy, None)
    out["records"] = _scope.stamp(rec)
    if rec["keep_text"]:
        out["preview"] = redact(text)[:200]
    return out


def _content_text(content) -> str:
    """Text of one message's content in any shape we read: a string, a list
    of text blocks (Anthropic / OpenAI), or ChatGPT web's ``{"parts": [...]}``."""
    if isinstance(content, str):
        return content
    if isinstance(content, dict) and isinstance(content.get("parts"), list):
        return "\n".join(x for x in content["parts"] if isinstance(x, str))
    if isinstance(content, list):
        return "\n".join(str(b.get("text", "")) for b in content
                         if isinstance(b, dict)
                         and b.get("type") in ("text", "input_text"))
    return ""


def _gemini_text(body: dict) -> str | None:
    """Text of the last ``contents[]`` turn of a Gemini generateContent body."""
    contents = body.get("contents")
    if isinstance(contents, list) and contents and isinstance(contents[-1], dict):
        parts = contents[-1].get("parts")
        if isinstance(parts, list):
            return "\n".join(x["text"] for x in parts
                             if isinstance(x, dict) and isinstance(x.get("text"), str))
    return None


def message_text(body: dict) -> str:
    """The human-typed part of a chat request body: claude.ai web ``prompt``,
    the last turn of a Messages / Chat Completions / ChatGPT web ``messages``
    list, a Responses API ``input``, or the last Gemini ``contents`` turn."""
    prompt = body.get("prompt")
    if isinstance(prompt, str):
        return prompt
    messages = body.get("messages")
    if isinstance(messages, list) and messages and isinstance(messages[-1], dict):
        return _content_text(messages[-1].get("content"))
    inp = body.get("input")
    if isinstance(inp, str):
        return inp
    if isinstance(inp, list) and inp and isinstance(inp[-1], dict):
        return _content_text(inp[-1].get("content"))
    return _gemini_text(body) or ""


# Keys whose string values are identifiers or labels, never message text:
# scanning or rewriting them would only create false hits.
_ID_KEYS = frozenset({"id", "uuid", "model", "signature", "media_type", "mimetype",
                      "mime_type"})
_ID_SUFFIXES = ("_id", "_uuid")


def _idish(key: object) -> bool:
    k = str(key).lower()
    return k in _ID_KEYS or k.endswith(_ID_SUFFIXES)


def _walk(node, fix):
    """Apply ``fix(str) -> str`` to every string leaf of a JSON value, in
    place, at any depth, except under id-like keys and base64 payloads. This
    covers system prompts, tool results, tool inputs and document text as well
    as the typed message, wherever a provider puts them."""
    if isinstance(node, str):
        return fix(node)
    if isinstance(node, list):
        for i, item in enumerate(node):
            node[i] = _walk(item, fix)
    elif isinstance(node, dict):
        binary = node.get("type") == "base64" or "mimeType" in node or "mime_type" in node
        for k, v in list(node.items()):
            if _idish(k) or (binary and str(k).lower() == "data"):
                continue
            node[k] = _walk(v, fix)
    return node


def _map_texts(body: dict, fix) -> None:
    _walk(body, fix)


def all_message_text(body: dict | list) -> str:
    """Every string in the body that could carry text, joined: what a block or
    redact decision must look at, so a secret in a system prompt, a tool
    result or earlier history can't ride along."""
    out: list[str] = []
    _walk(body, lambda s: (out.append(s), s)[1])
    return "\n".join(out)


def redact_json_body(raw: str, policy: dict | None = None) -> tuple[str, list[str]]:
    """Redact secrets and personal details inside the message fields of a JSON
    chat body.

    Only message text is rewritten: ``prompt``, ``input``, the content of each
    ``messages[]`` / ``input[]`` turn (strings, text blocks, ChatGPT web
    ``parts``) and Gemini ``contents[].parts[].text``. Running the rules over
    the raw wire body would also hit conversation ids, timestamps and model
    names that happen to look like phone numbers. A body that isn't JSON is
    returned unchanged with no rules. Placeholders are numbered across the
    whole body, and the mapping is dropped when this returns."""
    try:
        body = json.loads(raw)
    except (ValueError, TypeError):
        return raw, []
    if not isinstance(body, dict):
        return raw, []
    hit: set[str] = set()
    state: dict = {}

    def fix(s: str) -> str:
        out, rules = redact_with_rules(s, policy, state)
        hit.update(rules)
        return out

    _map_texts(body, fix)
    if not hit:
        return raw, []
    return json.dumps(body, ensure_ascii=False), sorted(hit)


def append_row(ledger: Path, rec: dict) -> None:
    """Append one ledger row under an exclusive lock, so a scrub rewriting the
    file can't drop a row the proxy writes at the same moment."""
    with open_private_append(ledger) as fh:
        with file_lock(fh):
            fh.write(json.dumps(rec, default=str, sort_keys=True) + "\n")


class SealChainError(RuntimeError):
    pass


class SealChain:
    """RFC 6962-graded tamper evidence on recorder-core primitives.

    leaf = sha256(0x00 || canonical(payload)) per entry (via
    :data:`byoai.recorder.merkle.checkpoint_leaf_hash`), a binary MerkleTree
    over all leaves, and a checkpoint {root, height, device_id} Ed25519-signed
    with a locally-held DeviceKey (same trust root as recorder/receipts.py).

    Storage is an append-only log, one entry per line (``log_path``), plus a
    small state file (``cfg.seal_path``: latest checkpoint, incidents). An
    append is O(1), nothing is ever trimmed, and every entry back to the first
    is covered by the signed checkpoint. Only the newest ``WINDOW`` payloads
    are kept in memory; every leaf hash is, which is what the tree needs.
    Sealing is idempotent: a payload already in the chain is not added again,
    so replaying the ledger after a restart adds nothing.
    """

    WINDOW = 512

    def __init__(self, cfg: ShieldConfig) -> None:
        import threading
        self.cfg = cfg
        # The feed's watcher stamps entries while the Coriqo publisher and
        # receipt requests sign checkpoints, each on its own thread. One lock
        # keeps the entries, the checkpoint and the file in step.
        self._lock = threading.RLock()
        self._key = load_or_create_device_key(cfg.key_dir)
        self.entries: list[dict] = []        # newest WINDOW entries, with payloads
        self.checkpoint: dict | None = None
        self._leaves: list[bytes] = []       # every leaf, in order
        self._leaf_set: set[bytes] = set()
        self._tree: MerkleTree | None = None
        self._log_sig: tuple = (0, 0)
        self._carried = 0                    # entries the v1 format trimmed before upgrade
        self._batch = 0                      # >0 while a batch defers its checkpoint
        self._batch_dirty = False
        # Things an examiner must be able to see, kept in the state file (a
        # reset that left no trace would be the easiest way to hide edits).
        self.incidents: list[dict] = []
        #: Stable random id of this local record, made once with the seal file
        #: and kept across restarts and window trims. A new id means the record
        #: was wiped or recreated; Coriqo compares it between sends.
        self.record_id: str = ""
        self._load()
        self.rekor = None
        if cfg.rekor_url:
            from byoai.integrations.shield_rekor import RekorAnchorer, RekorClient
            self.rekor = RekorAnchorer(
                device_key=self._key, key_dir=cfg.key_dir,
                state_path=self.rekor_path, client=RekorClient(cfg.rekor_url))

    @property
    def log_path(self) -> Path:
        return self.cfg.seal_path.with_name(self.cfg.seal_path.stem + ".log.jsonl")

    @property
    def rekor_path(self) -> Path:
        """Rekor anchors of signed checkpoints, and the submission queue."""
        return self.cfg.seal_path.with_name(self.cfg.seal_path.stem + ".rekor.json")

    @property
    def height(self) -> int:
        return len(self._leaves)

    @property
    def total(self) -> int:
        """Sealed entries ever. Only goes up, so a chain that comes back
        shorter than a witness remembers (the extension keeps one) has been
        rolled back or wiped. Includes entries the old format had already
        trimmed before an upgrade, so the count does not drop when it happens."""
        return self._carried + len(self._leaves)

    # -- persistence ------------------------------------------------------
    def _note(self, what: str, detail: str) -> None:
        self.incidents.append({"at": time.strftime("%Y-%m-%d %H:%M:%S"),
                               "what": what, "detail": detail})

    def _quarantine(self, path: Path, tag: str) -> Path:
        moved = path.with_name(f"{path.name}.{tag}-{int(time.time())}")
        _os.replace(path, moved)
        return moved

    def _scan_log(self) -> Iterator[tuple[Any, str | None]]:
        """Yield ``(entry, problem)`` for each log line, in order. A problem
        ends the scan: nothing after a bad line can be trusted. A torn final
        line (a crash mid-write) is dropped without a problem."""
        try:
            raw = self.log_path.read_bytes()
        except FileNotFoundError:
            return
        lines = raw.split(b"\n")
        torn = lines.pop() if lines and lines[-1] else b""   # no trailing newline
        del torn
        for i, line in enumerate(lines):
            if not line:
                continue
            e = None
            try:
                e = json.loads(line)
                ok = (e["height"] == i + 1
                      and self._leaf(e["payload"]).hex() == e["leaf_hash"]
                      and e["leaf_hash"][:16] == e["seal"])
            except Exception:  # noqa: BLE001
                ok = False
            if not ok:
                yield None, f"entry {i + 1} does not match its own hash"
                return
            yield e, None

    def _load(self) -> None:
        state: dict = {}
        if self.cfg.seal_path.exists():
            try:
                state = json.loads(self.cfg.seal_path.read_text())
            except Exception as exc:  # noqa: BLE001
                moved = self._quarantine(self.cfg.seal_path, "unreadable")
                self._note("chain_unreadable",
                           f"{type(exc).__name__}; the old file was kept as {moved.name}")
        self.incidents = list(state.get("incidents", [])) + self.incidents
        migrated = False
        carried = state.get("carried", 0)
        self._carried = (carried if isinstance(carried, int) and not isinstance(carried, bool)
                         and 0 < carried <= MAX_CARRIED else 0)
        if "entries" in state:                # format 1: one JSON file, last 512
            migrated = True
            kept = self._migrate_v1(state)
            state = {"incidents": self.incidents, "record_id": state.get("record_id"),
                     "checkpoint": state.get("checkpoint")}
            n = len(kept.get("entries") or [])
            total = kept.get("total", n)
            # The file is the user's to edit: only a plausible count is carried,
            # since an inflated one would make every honest count look rolled back.
            if isinstance(total, int) and not isinstance(total, bool) and n <= total <= n + MAX_CARRIED:
                self._carried = total - n
            else:
                self._carried = 0
                self._note("migrated", "the older seal file's entry count was not a usable "
                           "number, so the count restarts from the entries it held")
        self.checkpoint = state.get("checkpoint")
        stored_id = state.get("record_id")
        self.record_id = stored_id if isinstance(stored_id, str) and stored_id else uuid.uuid4().hex
        good: list[dict] = []
        for entry, problem in self._scan_log():
            if problem:
                moved = self._quarantine(self.log_path, "broken")
                self._note("chain_broken", f"{problem}; the log was kept as {moved.name} "
                           f"and its {len(good)} intact entries carried over")
                self._rewrite_log(good)
                break
            good.append(entry)
        else:
            self._trim_torn_tail()
        self._leaves = [bytes.fromhex(e["leaf_hash"]) for e in good]
        self._leaf_set = set(self._leaves)
        self.entries = good[-self.WINDOW:]
        self._tree = None
        self._log_sig = _stat_sig(self.log_path)
        cp_height = int((self.checkpoint or {}).get("height", 0) or 0)
        trimmed = self._carried and len(self._leaves) < cp_height <= self.total
        if migrated and self.checkpoint and trimmed and self._checkpoint_matches() is False:
            # The old format signed over entries it later trimmed away, so this
            # is the upgrade, not tampering. The old file is kept beside it.
            self._note("migrated",
                       "upgraded from the older seal format; its last signed checkpoint covered "
                       "entries that format had already trimmed, so it could not be carried "
                       "over (the old file was kept). A new one is signed with the next entry.")
            self.checkpoint = None
        elif self.checkpoint and self._checkpoint_matches() is False:
            self._note("checkpoint_mismatch",
                       "the signed checkpoint no longer matches the entries it covered "
                       "(entries were edited or removed while Shield was off)")
        self._persist()

    def _migrate_v1(self, state: dict) -> dict:
        # Keep the old file whole: earlier seal proofs and its signed
        # checkpoint stay checkable against it.
        backup = self.cfg.seal_path.with_name(f"{self.cfg.seal_path.name}.v1-{int(time.time())}")
        atomic_write_private(backup, self.cfg.seal_path.read_text())
        entries = state.get("entries") or []
        lines = []
        for i, e in enumerate(entries, 1):
            leaf = self._leaf(e["payload"])
            lines.append(json.dumps({"height": i, "payload": e["payload"],
                                     "seal": leaf.hex()[:16], "leaf_hash": leaf.hex()},
                                    sort_keys=True))
        if lines:
            atomic_write_private(self.log_path, "\n".join(lines) + "\n")
        return state

    def _rewrite_log(self, entries: list[dict]) -> None:
        atomic_write_private(self.log_path, "".join(
            json.dumps(e, sort_keys=True) + "\n" for e in entries))

    def _trim_torn_tail(self) -> None:
        try:
            raw = self.log_path.read_bytes()
        except FileNotFoundError:
            return
        if raw and not raw.endswith(b"\n"):
            keep = raw[: raw.rfind(b"\n") + 1]
            atomic_write_private(self.log_path, keep.decode("utf-8", "replace"))

    def _persist(self) -> None:
        atomic_write_private(self.cfg.seal_path, json.dumps({
            "format": 2, "record_id": self.record_id, "checkpoint": self.checkpoint,
            "total": self.total, "carried": self._carried, "incidents": self.incidents,
        }, indent=1))

    def _append_line(self, entry: dict) -> None:
        with open_private_append(self.log_path) as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
            fh.flush()
            _os.fsync(fh.fileno())
        self._log_sig = _stat_sig(self.log_path)

    # -- chain ------------------------------------------------------------
    def _leaf(self, payload: dict) -> bytes:
        return checkpoint_leaf_hash(payload)

    def _rebuild_tree(self) -> None:
        self._tree = MerkleTree(self._leaves) if self._leaves else None

    def _leaf_index(self, seal: str) -> int:
        try:
            prefix = bytes.fromhex(seal)
        except ValueError:
            return -1
        for i, leaf in enumerate(self._leaves):
            if leaf.startswith(prefix):
                return i
        return -1

    def stamp(self, payload: dict) -> str:
        with self._lock:
            return self._stamp(payload)

    def _stamp(self, payload: dict) -> str:
        # The entry keeps its own copy: a caller that later edits the dict it passed
        # (a reply naming the model, say) must not rewrite what was already sealed.
        payload = copy.deepcopy(payload)
        leaf = self._leaf(payload)
        if leaf in self._leaf_set:            # already sealed: replay adds nothing
            return leaf.hex()[:16]
        entry: dict = {"height": len(self._leaves) + 1, "payload": payload,
                       "seal": leaf.hex()[:16], "leaf_hash": leaf.hex()}
        self._append_line(entry)
        self._leaves.append(leaf)
        self._leaf_set.add(leaf)
        self.entries.append(entry)
        del self.entries[:-self.WINDOW]
        self._tree = None  # lazily rebuilt on demand
        if self._batch:
            self._batch_dirty = True          # signed once when the batch ends
        elif self.height % self.cfg.sig_every == 0:
            self.sign_checkpoint()
        else:
            self._persist()
        return entry["seal"]

    def batch(self):
        """Seal many entries under one signed checkpoint. Each entry is on disk
        as soon as it is stamped; only the signature (which hashes the whole
        tree) waits for the end, so a burst costs one signature, not one per
        row. A crash mid-burst leaves those entries without a signature until
        the next seal; the ledger replay is idempotent, so nothing is lost, and
        signing at load instead would vouch for entries someone appended by hand."""
        import contextlib

        @contextlib.contextmanager
        def _ctx():
            with self._lock:
                self._batch += 1
                try:
                    yield self
                finally:
                    self._batch -= 1
                    if not self._batch and self._batch_dirty:
                        self._batch_dirty = False
                        if self._leaves:
                            self._sign_checkpoint()
        return _ctx()

    def sign_checkpoint(self) -> dict:
        with self._lock:
            return self._sign_checkpoint()

    def _sign_checkpoint(self) -> dict:
        if self._tree is None:
            self._rebuild_tree()
        assert self._tree is not None, "empty seal chain — at least one entry required"
        cp = {
            "kind": "byoai.shield.checkpoint.v1",
            "root_hex": self._tree.root.hex(),
            "height": self.height,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "device_id": self._key.device_id,
            "public_key_b64": self._key.public_key_b64,
        }
        cp["sig"] = self._key.sign(checkpoint_leaf_hash(cp))
        self.checkpoint = cp
        self._persist()
        if self.rekor is not None:
            try:
                self.rekor.offer(cp)   # queued only; never waits on the network
            except Exception:  # noqa: BLE001 - anchoring must never stop sealing
                pass
        return cp

    def _checkpoint_matches(self) -> bool | None:
        """Does the signed checkpoint still describe the entries it covered?
        The seal is an unkeyed hash, so someone who edits an entry can
        recompute it; what they can't redo is the signature."""
        cp = self.checkpoint
        if not cp:
            return None
        n = int(cp.get("height", 0))
        if n > len(self._leaves):
            return False                       # entries were cut off the end
        if n == 0:
            return None
        return MerkleTree(self._leaves[:n]).root.hex() == cp.get("root_hex")

    def verify_chain(self) -> dict:
        with self._lock:
            return self._verify_chain()

    def _verify_chain(self) -> dict:
        self._rebuild_tree()
        # If the log changed by anything but our own appends, re-read it all.
        if _stat_sig(self.log_path) != self._log_sig:
            for _entry, problem in self._scan_log():
                if problem:
                    self._note("chain_broken", f"{problem} (found while running)")
                    self._persist()
                    break
            else:
                fresh = [e["leaf_hash"] for e, _ in self._scan_log()]
                if fresh != [leaf.hex() for leaf in self._leaves]:
                    self._note("chain_changed", "the log was changed while Shield was running")
                    self._persist()
            self._log_sig = _stat_sig(self.log_path)
        for e in self.entries:
            if self._leaf(e["payload"]).hex()[:16] != e["seal"]:
                return {"tamper_evident": False, "broken_at": e["height"],
                        "reason": "content hash mismatch"}
        cp = self.checkpoint
        sig_ok = self._sig_valid(cp) if cp else None
        matches = self._checkpoint_matches()
        return {
            "tamper_evident": (cp is None or bool(sig_ok)) and matches is not False
                              and not self.incidents,
            "checkpoint_matches_entries": matches,
            "incidents": self.incidents,
            "sealed_total": self.total,
            "entries": self.height,
            "merkle_root": self._tree.root.hex() if self._tree else None,
            "checkpoint": None if not cp else {
                "root": cp.get("root_hex"), "height": cp["height"],
                "device_id": cp.get("device_id"), "sig_valid": sig_ok,
            },
        }

    def _sig_valid(self, cp: dict) -> bool:
        return self._key.verify(cp["public_key_b64"],
                                   checkpoint_leaf_hash(
                                       {k: v for k, v in cp.items() if k != "sig"}),
                                   cp.get("sig", ""))

    def _find_entry(self, seal: str) -> dict | None:
        found = next((e for e in self.entries if e["seal"] == seal), None)
        if found is not None:
            return found
        for e, _problem in self._scan_log():   # older than the in-memory window
            if e and e["seal"] == seal:
                return e
        return None

    def count_with_text(self) -> int:
        """Entries whose payload carries a redacted preview (keep_text was on)."""
        return sum(1 for e, _ in self._scan_log()
                   if e and (e.get("payload") or {}).get("text_redacted"))

    def proof_for(self, seal: str) -> dict | None:
        idx = self._leaf_index(seal)
        if idx < 0:
            return None
        if self._tree is None:
            self._rebuild_tree()
        if self._tree is None:
            return None
        p = self._tree.proof(idx)
        return {
            "leaf_index": p.leaf_index,
            "leaf_hash": p.leaf_hash.hex(),
            "steps": [{"sibling": s.sibling.hex(), "side": s.side}
                      for s in p.steps],
            "root_hex": p.root.hex(),
        }

    def receipt(self, seal: str) -> dict | None:
        """Portable receipt — verifies fully offline given the checkpoint."""
        entry = self._find_entry(seal)
        if entry is None:
            return None
        cp = self.sign_checkpoint()  # fresh, so the root covers this entry
        return self._build_receipt(entry, cp, self.verify_chain()["tamper_evident"])

    def receipts_for_payload_hashes(self, digests) -> dict[str, dict]:
        """A receipt for each tool row sealed with one of ``digests``, keyed by
        digest, under one fresh checkpoint. If a digest was sealed more than
        once (the same arguments again), the newest row answers."""
        wanted = set(digests)
        with self._lock:
            found = {}
            for entry, _problem in self._scan_log():
                digest = ((entry or {}).get("payload") or {}).get("payload_hash")
                if digest in wanted:
                    found[digest] = entry
            if not found:
                return {}
            cp = self._sign_checkpoint()
            intact = self._verify_chain()["tamper_evident"]
            return {d: self._build_receipt(e, cp, intact) for d, e in found.items()}

    def _rekor_for(self, entry: dict) -> dict | None:
        """The newest Rekor anchor whose checkpoint covers ``entry`` and still
        matches the chain, with the entry's proof in that checkpoint's tree."""
        anchors = self.rekor.anchors if self.rekor is not None else []
        if not anchors and self.rekor_path.exists():
            try:
                anchors = json.loads(self.rekor_path.read_text()).get("anchors") or []
            except (OSError, ValueError, AttributeError):
                anchors = []
        idx = entry["height"] - 1
        for anchor in reversed(anchors):
            cp = anchor.get("checkpoint") if isinstance(anchor, dict) else None
            h = cp.get("height") if isinstance(cp, dict) else None
            if not isinstance(cp, dict) or not isinstance(h, int) or not entry["height"] <= h <= len(self._leaves):
                continue
            tree = MerkleTree(self._leaves[:h])
            if tree.root.hex() != cp.get("root_hex"):
                continue
            p = tree.proof(idx)
            return {"anchor": anchor, "proof": {
                "leaf_index": p.leaf_index, "leaf_hash": p.leaf_hash.hex(),
                "steps": [{"sibling": st.sibling.hex(), "side": st.side} for st in p.steps],
                "root_hex": p.root.hex()}}
        return None

    def _build_receipt(self, entry: dict, cp: dict, chain_intact: bool) -> dict:
        receipt = self._build_receipt_core(entry, cp, chain_intact)
        anchored = self._rekor_for(entry)
        if anchored is not None:
            receipt["rekor"] = anchored
        return receipt

    def _build_receipt_core(self, entry: dict, cp: dict, chain_intact: bool) -> dict:
        return {
            "kind": "byoai.receipt.v2",
            "seal": entry["seal"], "height": entry["height"],
            "payload": entry["payload"],
            "merkle": {
                "proof": self.proof_for(entry["seal"]),
                # Every field the device signed, exactly as signed (kind and
                # ts included), so the signature checks from the receipt alone.
                "checkpoint": dict(cp),
                "note": "Offline verify: sha256(0x00||canonical(payload)) == "
                        "seal; fold leaf + steps → root; unwrap Ed25519 sig over "
                        "the checkpoint (sig excluded) with public_key_b64.",
            },
            "self_check": {
                "entry_hash_ok": self._leaf(entry["payload"]).hex()[:16] == entry["seal"],
                "chain_intact": chain_intact,
                "chain_height": self.height,
                "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
        }

    def root_hex(self) -> str | None:
        with self._lock:
            return self._root_hex()

    def _root_hex(self) -> str | None:
        self._rebuild_tree()
        return self._tree.root.hex() if self._tree else None


def receipt_kind(cfg: ShieldConfig) -> str:  # tiny helper for console wiring
    return "byoai.receipt.v2"


# Policy files written before privacy-first carry no version. The old UI saved
# its own default ("observe") into them, so a stored "observe" there is not a
# choice anyone made: those files are read as privacy-first.
POLICY_VERSION = 2


def default_policy() -> dict:
    """Privacy-first defaults: redact before sending, keep no message text,
    30 days of history, notice on."""
    return {
        "policy_version": POLICY_VERSION,
        "mode": "redact",
        # Every app Shield knows is checked by default: an app left off is AI use
        # nobody sees. A policy file keeps whatever toggles it already holds.
        "apps": {"claude": True, "chatgpt": True, "gemini": True,
                 "copilot": True, "github_copilot": True, "mistral": True,
                 "deepseek": True, "groq": True, "openrouter": True,
                 "together": True, "gemini_api": True,
                 "azure_openai": True},
        "keep_text": False,
        "retention_days": 30,
        "notice": True,
        # What each tier does on a hit: block | warn | redact | log. The mode
        # above is the master switch ("observe" logs everything).
        "actions": dict(DEFAULT_ACTIONS),
        # What happens to a file uploaded to each app: allow | warn | block.
        # Text-like files are also read by the rules; see inspect_file.
        "files": {a: "allow" for a in APP_LABEL},
        # What Coriqo may receive about activity: "seal" (integrity only),
        # "daily" totals, or per-message "events". Only a signed managed
        # policy moves it; see byoai.integrations.shield_sync.
        "sync": "seal",
        # Curated AI sites an admin switched on (see shield_extra_sites):
        # none until someone adds one.
        "extra_sites": [],
        # Extra selectors and send paths for the chat apps the extension
        # already covers (see shield_site_profiles): they only add.
        "site_profiles": {},
        # Set by an admin: domains and tenant ids that count as work, and
        # whether unknown AI hosts are looked for (see shield_work_scope).
        "work_domains": [],
        "work_tenant_ids": [],
        "discovery_mode": "proxy",
        # {app: log|warn|block}: what the extension does when the account in
        # use is a personal one. Today warn and block show a one-line note.
        "on_personal_account": {},
        # {target_app, url, message}: the admin's notice the extension shows
        # on a site its broad mode spotted. None: no notice.
        "nudge": None,
    }


def merge_policy(disc: dict) -> dict:
    p = {**default_policy(), **disc}
    p["apps"] = {**default_policy()["apps"], **(disc.get("apps") or {})}
    p["actions"] = clean_actions(disc.get("actions"))
    p["files"] = clean_files(disc.get("files"))
    p["extra_sites"] = clean_extra_sites(disc.get("extra_sites"))
    p["site_profiles"] = clean_site_profiles(disc.get("site_profiles"))
    p["work_domains"] = clean_work_domains(disc.get("work_domains"))
    p["work_tenant_ids"] = clean_work_tenant_ids(disc.get("work_tenant_ids"))
    p["discovery_mode"] = clean_discovery_mode(disc.get("discovery_mode"))
    p["on_personal_account"] = clean_on_personal_account(disc.get("on_personal_account"))
    p["nudge"] = clean_nudge(disc.get("nudge"))
    # A firm's list comes only from a signed, locked managed policy (load_policy), never from the local file.
    p.pop("firm_rules", None)
    p.pop(_register.KEY, None)  # likewise the register's decisions
    p.pop(_blocked.KEY, None)  # and an administrator's block: only a signed, locked policy can set or lift it
    p.pop(_scope.KEY, None)  # and the records decisions: a local file cannot set or weaken them
    # The observe-mode exception relaxes the register lock, so a local file never carries it: it is reported only from
    # the signed document (managed_summary -> /api/policy managed.register_exception), and apply_policy_update, which
    # starts from merge_policy, drops any copy a file or a settings write holds.
    p.pop(_register.EXCEPTION_KEY, None)
    return p


def managed_register_apps(path: Path | None = None) -> dict | None:
    """The firm's ``register_apps`` from the stored signed policy, only when that document locks the key (what
    :func:`load_policy` applies). For the capture proxy, which reads the local policy file and not the managed one."""
    managed = load_managed_policy(path)
    doc = (managed or {}).get("envelope", {}).get("document", {})
    policy = doc.get("policy")
    if not isinstance(policy, dict) or _register.KEY not in (doc.get("locked") or []):
        return None
    return _register.clean_register_apps(policy.get(_register.KEY))


POLICY_MODES = ("observe", "redact", "block")


def clean_managed_mode(value: object) -> str:
    """A signed ``mode`` as it is read: observe, redact or block, anything else redact (never weaker, never raises).
    ``_validate_managed_policy`` refuses a bad mode when the document arrives; this is the same rule again at read
    time, for a stored document that predates it or was edited on disk."""
    return value if isinstance(value, str) and value in POLICY_MODES else "redact"


def load_effective_policy(policy_path: Path | None, managed_policy_path: Path | None = None) -> dict:
    """``load_policy`` for a caller that has only the two paths (the capture proxy, ``shield_guard``): the local
    file with the signed, locked keys of the managed policy over it. Nothing else of a ShieldConfig is read."""
    return load_policy(ShieldConfig(ledger=Path("-"), seal_path=Path("-"), key_dir=Path("-"),
                                    policy_path=policy_path, managed_policy_path=managed_policy_path))


def load_policy(cfg: ShieldConfig) -> dict:
    """The effective policy: the local file with any managed, locked keys
    overridden by the signed policy from Coriqo. Both the proxy's own checks
    and the console read this, not the local file directly, so managed mode
    can't be bypassed by only patching one caller."""
    return _register_mode_floor(_load_policy_layers(cfg), load_managed_policy(cfg.managed_policy_path))


def _register_mode_floor(out: dict, managed: dict | None) -> dict:
    """Defence in depth for the firm's tool register lock: when the effective policy lists register apps, no valid signed
    ``register_exception`` (``observe_allowed`` true) is present and the mode reads ``observe``, the mode is ``redact``,
    even if the signed document did not lock ``mode``. Never raises."""
    try:
        if out.get("mode") != "observe" or not _register.clean_register_apps(out.get(_register.KEY)):
            return out
        doc = (managed or {}).get("envelope", {}).get("document", {})
        policy = doc.get("policy")
        if _register.clean_register_exception(policy.get(_register.EXCEPTION_KEY) if isinstance(policy, dict) else None):
            return out
        return {**out, "mode": "redact"}
    except Exception:  # noqa: BLE001
        return out


def _load_policy_layers(cfg: ShieldConfig) -> dict:
    local = read_policy(cfg.policy_path)
    # Only a signed managed policy moves how much activity leaves the device:
    # a value in the local file (hand-edited, or left over from a policy that
    # was later revoked) is ignored.
    local["sync"] = "seal"
    managed = load_managed_policy(cfg.managed_policy_path)
    if not managed:
        return local
    doc = managed["envelope"]["document"]
    policy = doc.get("policy")
    locked = doc.get("locked") or []
    if policy is None or not locked:
        return local  # unmanaged (policy: null), or nothing is actually locked
    out = dict(local)
    for key in locked:
        if key == "apps" and isinstance(policy.get("apps"), dict):
            out["apps"] = {**out.get("apps", {}), **policy["apps"]}
        elif key == "extra_sites":
            # Locked means the signed policy decides, and a policy that lists
            # none means none: the device's own list is not added to it.
            out[key] = clean_extra_sites(policy.get(key))
        elif key == "site_profiles":
            out[key] = clean_site_profiles(policy.get(key))
        elif key == "work_domains":
            out[key] = clean_work_domains(policy.get(key))
        elif key == "work_tenant_ids":
            out[key] = clean_work_tenant_ids(policy.get(key))
        elif key == "on_personal_account":
            out[key] = clean_on_personal_account(policy.get(key))
        elif key == "nudge":
            out[key] = clean_nudge(policy.get(key))
        elif key == "firm_rules":
            # Only a signed, locked block counts; a bad one is ignored (and was refused when it arrived).
            block = _firm.clean_firm_rules(policy.get(key))
            if block is not None:
                out[key] = block
            else:
                out.pop(key, None)
        elif key == _register.KEY:
            # The firm's register decisions: only a signed, locked block counts, and only its well-formed entries.
            block = _register.clean_register_apps(policy.get(key))
            if block is not None:
                out[key] = block
            else:
                out.pop(key, None)
        elif key == _blocked.KEY:
            # An administrator's block: only a signed, locked list counts, cleaned against that policy's own apps.
            # A document without the field never reaches here, so a lifted block is gone with the version.
            names = _blocked.clean_blocked_apps(policy.get(key), policy.get("apps"))
            if names is not None:
                out[key] = names
            else:
                out.pop(key, None)
        elif key == _scope.KEY:
            # The firm's records decisions: only a signed, locked block counts, and only its readable entries.
            block = _scope.clean_scope_records(policy.get(key))
            if block is not None:
                out[key] = block
            else:
                out.pop(key, None)
        elif key == "mode" and "mode" in policy:
            out[key] = clean_managed_mode(policy[key])
        elif key == "discovery_mode" and "discovery_mode" in policy:
            # A lock that names no value leaves the device's own setting alone, so it cannot switch discovery on.
            out[key] = clean_discovery_mode(policy[key])
        elif key in policy:
            out[key] = policy[key]
    return out


# --------------------------------------------------------------- managed mode
#
# Signed managed policy: an MSP sets policy once in Coriqo and it lands on
# every device. Trust comes from an auditable, open agent — this module
# verifies the signed envelope and stores it;
# :mod:`byoai.integrations.shield_publish` polls for it and pins the
# signing key. Locked keys in the stored document take priority over the
# device's own settings (see :func:`load_policy`); everything else about the
# device — capture, redaction, sealing — is unaffected by whether a device is
# managed at all.

# The settings a managed policy is validated for (see _validate_managed_policy).
# It is a reference list, not a gate: load_policy applies every key a signed
# document names in ``locked``, and Coriqo's own list (shield_server.policy)
# offers mode, apps, keep_text, retention_days, notice, sync, extra_sites, site_profiles and the
# three work-scope keys. ``actions`` and ``files`` are not lockable yet.
MANAGED_LOCKABLE_KEYS = ("mode", "apps", "keep_text", "retention_days", "notice",
                         "sync", "extra_sites", "site_profiles", "work_domains", "work_tenant_ids",
                         "discovery_mode", "on_personal_account", "nudge", "firm_rules", "register_apps",
                         "scope_records", "blocked_apps")


def load_managed_policy(path: Path | None = None) -> dict | None:
    """The last accepted managed-policy envelope, or ``None`` if this device
    has never received one or the file is missing/corrupt. Corrupt is treated
    the same as absent: a device that can't read its own managed state falls
    back to its local policy rather than refusing to serve anything."""
    path = path or MANAGED_POLICY_PATH
    try:
        data = json.loads(path.read_text())
    except Exception:  # noqa: BLE001
        return None
    if isinstance(data, dict) and isinstance((data.get("envelope") or {}).get("document"), dict):
        return data
    return None


def managed_summary(managed: dict | None) -> dict | None:
    """The shape ``GET /api/policy`` reports as ``managed`` (minus ``error``,
    which the caller adds from the publisher's last poll). ``None`` when this
    device holds no managed state at all."""
    if not managed:
        return None
    doc = managed["envelope"]["document"]
    active = doc.get("policy") is not None
    out = {
        "by": doc.get("managed_by") if active else None,
        "version": doc.get("version"),
        "locked": list(doc.get("locked") or []) if active else [],
        "fetched_at": managed.get("fetched_at"),
    }
    # The firm's tool register is not enforced in observe mode (signed, not locked): shown, never applied.
    exception = _register.clean_register_exception(doc["policy"].get(_register.EXCEPTION_KEY)) if active and isinstance(doc["policy"], dict) else None
    if exception is not None:
        out[_register.EXCEPTION_KEY] = exception
    return out


def _validate_managed_policy(policy: dict) -> None:
    """Same validation :func:`apply_policy_update` runs on a local edit — a
    managed device must not be able to be handed a policy the UI itself would
    have refused to save."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be an object")
    if "mode" in policy and policy["mode"] not in ("observe", "redact", "block"):
        raise ValueError("mode must be observe, redact or block")
    if "apps" in policy:
        apps = policy["apps"]
        if not isinstance(apps, dict) or not all(isinstance(v, bool) for v in apps.values()):
            raise ValueError("apps must map app names to true/false")
    if "retention_days" in policy and policy["retention_days"] not in RETENTION_CHOICES:
        raise ValueError("retention_days must be one of " + ", ".join(map(str, RETENTION_CHOICES)))
    for key in ("keep_text", "notice"):
        if key in policy and not isinstance(policy[key], bool):
            raise ValueError(f"{key} must be true or false")
    if "extra_sites" in policy:
        validate_extra_sites(policy["extra_sites"])
    if "site_profiles" in policy:
        validate_site_profiles(policy["site_profiles"])
    if "work_domains" in policy:
        validate_work_domains(policy["work_domains"])
    if "work_tenant_ids" in policy:
        validate_work_tenant_ids(policy["work_tenant_ids"])
    if "discovery_mode" in policy:
        validate_discovery_mode(policy["discovery_mode"])
    if "on_personal_account" in policy:
        validate_on_personal_account(policy["on_personal_account"])
    if "nudge" in policy:
        validate_nudge(policy["nudge"])
    if "firm_rules" in policy:
        _firm.validate_firm_rules(policy["firm_rules"])
    if _register.KEY in policy and not isinstance(policy[_register.KEY], dict):
        raise ValueError("register_apps must be an object mapping app name to a decision")
    if _scope.KEY in policy and not isinstance(policy[_scope.KEY], dict):
        raise ValueError("scope_records must be an object mapping app name to a records decision")
    if "sync" in policy and policy["sync"] not in SYNC_LEVELS:
        raise ValueError("sync must be " + ", ".join(SYNC_LEVELS[:-1])
                         + " or " + SYNC_LEVELS[-1])


def apply_managed_envelope(envelope: object, *, tenant_slug: str | None, device_id: str,
                           public_key: str | None, path: Path | None = None,
                           enrolled_device_id: str | None = None) -> dict:
    """Verify a signed policy envelope from Coriqo and, if valid, store it as
    this device's managed policy. Never raises — every refusal reason comes
    back as ``{"ok": False, "error": ...}``, and on refusal the previously
    stored policy (if any) is left exactly as it was: fail-safe, never
    fail-open.

    Checks, in order: well-formed envelope; the signature verifies over
    ``canonicalize(document)`` with ``public_key`` (a key this device has
    pinned — an envelope signed with any other ``key_id`` is refused before
    this function is even called, since the caller wouldn't have a
    ``public_key`` to hand it); ``tenant_slug`` matches this device's own
    tenant; ``device_id`` is null (tenant default) or this device's own (its
    key-derived id, or ``enrolled_device_id``, the id Coriqo assigned this device at
    enrolment and names in the policies it signs);
    ``version`` is a newer integer than whatever is currently stored
    (rollback refused); and, if ``policy`` isn't null, that it passes the same
    validation a local Settings edit would.

    Coriqo signs with its own server key, not a device key: ``signature`` is
    lowercase hex of the raw 64-byte Ed25519 signature (no ``ed25519:``
    prefix, unlike :meth:`DeviceKey.sign`), and ``public_key`` (however it was
    pinned — see :mod:`byoai.integrations.shield_publish`) is always stored
    and passed in here as lowercase hex of the raw 32-byte public key.
    """
    path = path or MANAGED_POLICY_PATH
    if not isinstance(envelope, dict):
        return {"ok": False, "error": "malformed envelope"}
    doc = envelope.get("document")
    sig = envelope.get("signature")
    if not isinstance(doc, dict) or not isinstance(sig, str) or not sig:
        return {"ok": False, "error": "malformed envelope"}
    if not public_key:
        return {"ok": False, "error": "policy signed with an unknown key"}
    from cryptography.exceptions import InvalidSignature  # a hard dependency (see pyproject)

    from byoai.recorder.canonical import canonicalize
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        raw_pub = bytes.fromhex(public_key)
        raw_sig = bytes.fromhex(sig)
        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub.verify(raw_sig, canonicalize(doc))
        sig_ok = True
    except (ValueError, TypeError, InvalidSignature):
        sig_ok = False
    except Exception:  # noqa: BLE001 - a malformed key/sig is a refusal, not a crash
        sig_ok = False
    if not sig_ok:
        return {"ok": False, "error": "bad signature"}
    if doc.get("tenant_slug") != tenant_slug:
        return {"ok": False, "error": "policy for a different tenant"}
    doc_device = doc.get("device_id")
    own_ids = {i for i in (device_id, enrolled_device_id) if isinstance(i, str) and i}
    if doc_device is not None and not (isinstance(doc_device, str) and doc_device in own_ids):
        return {"ok": False, "error": "policy for a different device"}
    new_version = doc.get("version")
    if not isinstance(new_version, int) or isinstance(new_version, bool):
        return {"ok": False, "error": "malformed policy version"}
    current = load_managed_policy(path)
    current_version = -1
    if current:
        cur_v = (current["envelope"]["document"] or {}).get("version")
        if isinstance(cur_v, int) and not isinstance(cur_v, bool):
            current_version = cur_v
    if new_version <= current_version:
        return {"ok": False, "error": "rollback refused"}
    policy = doc.get("policy")
    if policy is not None:
        try:
            _validate_managed_policy(policy)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    atomic_write_private(path, json.dumps({
        "envelope": envelope,
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, indent=1))
    return {"ok": True, "error": None}


def upgrade_policy(disc: dict) -> dict:
    """Bring a pre-privacy-first file up to the privacy-first defaults: redact
    (block stays block, it is stricter) and no stored text. App toggles and
    other choices are kept."""
    version = disc.get("policy_version")
    if isinstance(version, int) and version >= POLICY_VERSION:
        return disc  # current, or written by a newer Shield: leave it alone
    out = dict(disc)
    if out.get("mode") != "block":
        out["mode"] = "redact"
    out["keep_text"] = False
    out["policy_version"] = POLICY_VERSION
    return out


def read_policy(path: Path | None) -> dict:
    if path and path.exists():
        try:
            return merge_policy(upgrade_policy(json.loads(path.read_text())))
        except Exception:
            return default_policy()
    return default_policy()


def is_less_private(policy: dict) -> bool:
    """Record-only mode or stored previews: weaker than the default."""
    scoped = _scope.clean_scope_records(policy.get(_scope.KEY)) or {}
    return (policy.get("mode") == "observe" or bool(policy.get("keep_text"))
            or any(e["keep_text"] for e in scoped.values()))


# The capture proxy writes this next to the ledger while it runs (pid and
# listen port) and removes it on a clean stop. Shield reads it to know whether
# anything is checking traffic right now.
PROXY_ALIVE_FILE = "shield_proxy.alive"


def proxy_alive_path(ledger: Path) -> Path:
    return Path(ledger).parent / PROXY_ALIVE_FILE


def _pid_running(pid: int) -> bool:
    # Never os.kill(pid, 0) directly: on Windows that ends the process.
    from byoai._proc import pid_alive

    return pid_alive(pid)


def _port_open(port: int) -> bool:
    """Something is listening on 127.0.0.1:port."""
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def read_proxy_alive(ledger: Path) -> dict | None:
    """The running proxy's marker, or None when no proxy is running (no file,
    unreadable, its process is gone after a crash, or nothing listens on its
    port). The port check matters: after a crash macOS can hand the old pid to
    another process, and a pid check alone would then claim protection."""
    try:
        data = json.loads(proxy_alive_path(ledger).read_text())
        pid = int(data.get("pid"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    if pid <= 0 or not _pid_running(pid):
        return None
    port = data.get("port")
    if isinstance(port, int) and not _port_open(port):
        return None
    return data


def macos_https_proxy() -> tuple[bool, int | None] | None:
    """(enabled, port) of this Mac's system HTTPS proxy from ``scutil
    --proxy``, or None when that can't be read (not a Mac, scutil missing)."""
    import subprocess
    import sys
    if sys.platform != "darwin":
        return None
    try:
        out = str(subprocess.run(["scutil", "--proxy"], capture_output=True,
                                 text=True, timeout=3, check=False).stdout)
    except (OSError, subprocess.SubprocessError):
        return None
    fields = {m.group(1): m.group(2) for m in re.finditer(r"(\w+)\s*:\s*(\S+)", out)}
    port = fields.get("HTTPSPort")
    return (fields.get("HTTPSEnable") == "1",
            int(port) if port and port.isdigit() else None)


def system_https_proxy() -> tuple[bool, int | None] | None:
    """(enabled, port) of this computer's HTTPS proxy: scutil on a Mac, this
    user's Internet Settings on Windows, None elsewhere."""
    import sys
    if sys.platform == "win32":
        from byoai.integrations.shield_winproxy import read_system_proxy
        return read_system_proxy()
    return macos_https_proxy()


def protection_state(cfg: ShieldConfig, *, system_proxy=system_https_proxy) -> dict:
    """Is Shield checking traffic right now? Read from what is running, not
    from what was configured.

    Protecting means all of: the capture proxy is running; this Mac's system
    HTTPS proxy points at it (when that can be read); the policy redacts or
    blocks (record-only watches but checks nothing); and at least one app it
    can read is switched on. The browser extension does not count: it records
    that a chat happened, it never reads or changes what is sent.

    ``reasons`` are short machine codes for Coriqo, empty when protecting."""
    policy = load_policy(cfg)
    reasons: list[str] = []
    alive = read_proxy_alive(cfg.ledger)
    if alive is None:
        reasons.append("capture_stopped")
    else:
        sysproxy = system_proxy()
        if sysproxy is not None:
            enabled, port = sysproxy
            want = alive.get("port")
            if not enabled or (want and port and int(want) != port):
                reasons.append("proxy_off")
    if policy.get("mode") == "observe":
        reasons.append("policy_monitor_only")
    if not any(policy["apps"].get(app) for app in COVERED_APPS):
        reasons.append("no_apps_enabled")
    return {"protecting": not reasons, "reasons": reasons,
            "mode": policy.get("mode")}


def apply_policy_update(policy: dict, payload: dict) -> dict:
    """Validated merge of a Settings write. Raises ValueError naming the first
    bad field; nothing is saved in that case.

    A change that makes Shield less private than it is now (record-only mode,
    or keeping previews) must carry ``"acknowledge": "less_private"``: the
    screen asks first, and a script can't weaken it by accident."""
    out = merge_policy(policy)
    if "mode" in payload:
        if payload["mode"] not in ("observe", "redact", "block"):
            raise ValueError("mode must be observe, redact or block")
        out["mode"] = payload["mode"]
    if "apps" in payload:
        if not isinstance(payload["apps"], dict) or not all(
                isinstance(v, bool) for v in payload["apps"].values()):
            raise ValueError("apps must map app names to true/false")
        for app, on in payload["apps"].items():
            if on and app not in COVERED_APPS and app not in INPUT_ONLY_APPS:
                raise ValueError(f"Shield can't read {APP_LABEL.get(app, app)} "
                                 "messages yet, so it can't be turned on")
        out["apps"] = {**out["apps"], **payload["apps"]}
    if "actions" in payload:
        acts = payload["actions"]
        if not isinstance(acts, dict) or not all(
                t in DEFAULT_ACTIONS and a in ACTIONS for t, a in acts.items()):
            raise ValueError("actions must map secret, pii or flag to "
                             + ", ".join(ACTIONS))
        out["actions"] = {**clean_actions(out.get("actions")), **acts}
    if "files" in payload:
        fl = payload["files"]
        if not isinstance(fl, dict) or not all(
                a in APP_LABEL and v in FILE_ACTIONS for a, v in fl.items()):
            raise ValueError("files must map app names to " + ", ".join(FILE_ACTIONS))
        out["files"] = {**clean_files(out.get("files")), **fl}
    removing_site = False
    if "extra_sites" in payload:
        new_sites = validate_extra_sites(payload["extra_sites"])
        removing_site = bool(removed_hosts(policy.get("extra_sites"), new_sites))
        out["extra_sites"] = new_sites
    if "site_profiles" in payload:
        out["site_profiles"] = validate_site_profiles(payload["site_profiles"])
    if "work_domains" in payload:
        out["work_domains"] = validate_work_domains(payload["work_domains"])
    if "work_tenant_ids" in payload:
        out["work_tenant_ids"] = validate_work_tenant_ids(payload["work_tenant_ids"])
    if "discovery_mode" in payload:
        out["discovery_mode"] = validate_discovery_mode(payload["discovery_mode"])
    if "on_personal_account" in payload:
        out["on_personal_account"] = validate_on_personal_account(payload["on_personal_account"])
    if "nudge" in payload:
        out["nudge"] = validate_nudge(payload["nudge"])
    for key in ("keep_text", "notice"):
        if key in payload:
            if not isinstance(payload[key], bool):
                raise ValueError(f"{key} must be true or false")
            out[key] = payload[key]
    if "retention_days" in payload:
        if payload["retention_days"] not in RETENTION_CHOICES:
            raise ValueError("retention_days must be one of "
                             + ", ".join(map(str, RETENTION_CHOICES)))
        out["retention_days"] = payload["retention_days"]
    weakened = (removing_site or (out["mode"] == "observe" and policy.get("mode") != "observe")
                or (out["keep_text"] and not policy.get("keep_text"))
                or any(ACTIONS.index(a) < ACTIONS.index(
                    clean_actions(policy.get("actions"))[t])
                    for t, a in out["actions"].items())
                or any(FILE_ACTIONS.index(v) < FILE_ACTIONS.index(
                    clean_files(policy.get("files"))[a])
                    for a, v in out["files"].items()))
    if weakened and payload.get("acknowledge") != "less_private":
        raise ValueError("This makes Shield less private than it is now; "
                         "confirm it to save (acknowledge: less_private)")
    return out


def _row_date(row: dict) -> str:
    return (row.get("wall_clock") or "")[:10]


def _cutoff(days: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(time.time() - days * 86400))


def _read_rows(ledger: Path) -> list[dict]:
    try:
        lines = ledger.read_text().splitlines()
    except OSError:
        return []
    rows = []
    for line in lines:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def _row_cutoff(policy: dict, row: dict, cache: dict) -> str:
    """The date before which this row is past retention: its app's scope in the signed policy, else the
    policy-wide ``retention_days``. Read from the current policy, not from the row, so a local edit of the
    ledger cannot lengthen it."""
    key = records_identity(row)
    if key not in cache:
        cache[key] = _cutoff(records_for(policy, *key)["retention_days"])
    return cache[key]


def privacy_report(cfg: ShieldConfig, seals: SealChain | None = None) -> dict:
    """Facts for the "What Shield keeps" panel, read from disk, not assumed."""
    policy = load_policy(cfg)
    rows = _read_rows(cfg.ledger)
    cuts: dict = {}
    past = sum(1 for r in rows if _row_date(r) and _row_date(r) < _row_cutoff(policy, r, cuts))
    dates = [d for d in (_row_date(r) for r in rows) if d]
    sealed_with_text = 0
    if seals is not None:
        sealed_with_text = seals.count_with_text()
    return {
        "ledger_rows": len(rows),
        "rows_with_text": sum(1 for r in rows
                              if any(r.get(f) for f in TEXT_FIELDS)),
        "oldest_row": min(dates) if dates else None,
        "rows_past_retention": past,
        "sealed_with_text": sealed_with_text,
        "keep_text": policy["keep_text"],
        "retention_days": policy["retention_days"],
        "mode": policy["mode"],
        "less_private": is_less_private(policy),
        # The records decision for each app that has one (the panel says "set by the records decision").
        "scope_records": [{"app": name, "scope": name, "keep_text": e["keep_text"],
                           "retention_days": e["retention_days"], "set_by": e["set_by"]}
                          for name, e in sorted((_scope.clean_scope_records(policy.get(_scope.KEY)) or {}).items())],
        # "Where your data lives": real paths, not a description of them.
        "ledger_path": str(cfg.ledger.resolve()),
        "seal_path": str(cfg.seal_path.resolve()),
        "device_id": seals._key.device_id if seals is not None else None,
    }


def scrub_ledger(cfg: ShieldConfig, key_path: Path = FINGERPRINT_KEY, *,
                 scrub_text: bool = True) -> dict:
    """Replace stored message text with fingerprint + length, and delete rows
    past retention (``scrub_text=False``: retention only, as at startup). Holds the ledger lock for the whole rewrite so the proxy
    can't append into a file that is about to be replaced."""
    import os
    policy = load_policy(cfg)
    cuts: dict = {}
    scrubbed = deleted = 0
    if not cfg.ledger.exists():
        return {"scrubbed": 0, "deleted": 0, "ledger_rows": 0}
    with cfg.ledger.open("r+") as fh:
        with file_lock(fh):
            kept: list[str] = []
            for line in fh.read().splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if _row_date(row) and _row_date(row) < _row_cutoff(policy, row, cuts):
                    deleted += 1
                    continue
                text = next((row[f] for f in TEXT_FIELDS
                             if isinstance(row.get(f), str) and row[f]), None)
                if text is not None and scrub_text:
                    if not row.get("flags"):
                        row["flags"] = [f"{t}:{r}" for t, r, _ in flags_for(text)]
                    row["text_hmac"] = fingerprint(text, key_path)
                    for f in TEXT_FIELDS:
                        row.pop(f, None)
                    row["scrubbed"] = True
                    scrubbed += 1
                kept.append(json.dumps(row, default=str, sort_keys=True))
            # Rewrite in place, not via a temp file + rename: an appender
            # waiting on this lock holds the same inode and, being O_APPEND,
            # writes after our new end. A rename would leave it writing into
            # the unlinked old file.
            fh.seek(0)
            fh.write("\n".join(kept) + ("\n" if kept else ""))
            fh.truncate()
            fh.flush()
            os.fsync(fh.fileno())
    return {"scrubbed": scrubbed, "deleted": deleted, "ledger_rows": len(kept)}


def save_policy(cfg: ShieldConfig, p: dict) -> None:
    if cfg.policy_path:
        atomic_write_private(cfg.policy_path, json.dumps(p, indent=1))


# --------------------------------------------------------------------- feed


#: The tiers the console's API contract knows. Internal rule tiers map onto
#: them: a credential is high risk, a soft signal is an agent-level note.
CONTRACT_TIERS = ("agent", "high", "pii", "conduct")
_TIER_TO_CONTRACT = {"secret": "high", "flag": "agent"}


def contract_tier(tier: str) -> str:
    """Map any internal flag tier to one the API contract names. An unknown
    tier reads as personal data (flagged), never as clean."""
    tier = _TIER_TO_CONTRACT.get(tier, tier)
    return tier if tier in CONTRACT_TIERS else "pii"


def _flags_from_row(r: dict) -> list[tuple[str, str, str]]:
    out = []
    for f in r.get("flags") or []:
        tier, _, rule = str(f).partition(":")
        # The console's tag colours know agent|high|pii|conduct; the rule
        # table's secret and flag tiers map onto high and agent.
        if rule:
            out.append((contract_tier(tier), rule, ""))
    return out


def _chars(n) -> str:
    try:
        n = int(n or 0)
    except (TypeError, ValueError):
        n = 0
    return "1 character" if n == 1 else f"{n:,} characters"


def _as_list(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str) and v:
        return v.split(",")
    return []


def _tier(item: dict) -> str:
    if item.get("status") == "blocked" or any(
            contract_tier(f["tier"]) == "high" for f in item["flags"]):
        return "bad"
    if any(contract_tier(f["tier"]) in ("pii", "conduct") for f in item["flags"]):
        return "warn"
    return "ok"


class Interaction(dict):
    """One user-visible activity event, already flag-evaluated."""


def _stat_sig(path) -> tuple:
    if path is None:
        return (0, 0)
    try:
        st = Path(path).stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


FEED_PAGE_DEFAULT = 60   # rows served when a caller sends no ``limit``
FEED_PAGE_MAX = 200      # hard ceiling per request; the reply echoes what it served
FEED_NEEDS = ("all", "warn", "bad", "mcp", "browser", "tools")


def _qs_int(qs: dict, key: str, default: int, lo: int, hi: int | None = None) -> int:
    """A query integer clamped to [lo, hi]; missing or malformed uses the
    default. The reply echoes the value used, so a caller is never left guessing."""
    try:
        n = int(qs.get(key, [default])[0])
    except (TypeError, ValueError):
        n = default
    n = max(lo, n)
    return min(n, hi) if hi is not None else n


def _need_ok(it: dict, need: str) -> bool:
    if need in ("warn", "bad"):
        return it.get("tier") == need
    if need in ("mcp", "browser"):
        return it.get("source") == need
    if need == "tools":
        return bool(it.get("tool_stages"))
    return True


def _search_ok(it: dict, q: str) -> bool:
    """Case-insensitive match on what a row shows: what happened, the app, the
    reply preview and each rule's name and its plain-words label."""
    hay = " ".join([str(it.get("verb") or ""), str(it.get("surface") or ""),
                    str(it.get("reply") or ""),
                    *(f"{f['rule']} {RULE_LABEL.get(f['rule'], f['rule'].replace('_', ' '))}"
                      for f in it["flags"])]).lower()
    return q in hay


def _stage(it: dict, name: str) -> bool:
    stages = it.get("tool_stages")
    return isinstance(stages, dict) and stages.get(name) is True


def _tool_stages(*, allowed: bool = False, executed: bool = False, result: bool = False,
                 reported: bool = False) -> dict:
    """Where a tool call got to. ``requested`` is always true on a row that has
    one: a model asking for a tool, or a call reaching the interposer. Only the
    kind of ledger row a collector wrote can raise ``allowed``; no field a page
    or reply row carries can. ``executed`` and ``result`` are raised only by the
    interposer's ``tool.answered`` row, written after the child MCP server really
    answered: the ``tool.result`` row is written when it decides, before the call
    runs, so it proves "allowed", not "ran". ``reported`` is the separate, weaker
    claim of an agent framework that called the instrumentation hook
    (``shield_instrument``): "reported by the app", never "confirmed"."""
    return {"requested": True, "allowed": allowed, "executed": executed, "result": result,
            "reported": reported}


def _summary(items, since: str, ctx: _OutcomeCtx | None = None) -> dict:
    """Exact figures for the rows dated ``since`` or later, over every row Shield
    holds (never one page): what the Trust screen's stat strip shows."""
    rows = [it for it in items if not since or (it.get("date") or "")[:10] >= since]
    outcomes = {}
    if ctx is not None:
        outcomes = {o: 0 for o in ctx.po.OUTCOMES}
        for it in rows:
            outcomes[ctx.judge(it)["outcome"]] += 1
    return {"outcomes": outcomes, "checked": len(rows),
            "flagged": sum(it["tier"] == "warn" for it in rows),
            "high_risk": sum(it["tier"] == "bad" for it in rows),
            "mcp": sum(it.get("source") == "mcp" for it in rows),
            # The tool lifecycle, counted apart: requested is not executed is not result.
            "tool_requested": sum(_stage(it, "requested") for it in rows),
            # Confirmed runs: the interposer saw the child server answer. App-reported
            # runs are counted apart and never added in.
            "tool_executed": sum(_stage(it, "executed") for it in rows),
            "tool_reported": sum(_stage(it, "reported") for it in rows),
            "tool_result": sum(_stage(it, "result") for it in rows),
            "tool_no_result": sum(_stage(it, "requested") and not _stage(it, "result")
                                  and not _stage(it, "reported") for it in rows),
            "browser": sum(it.get("source") == "browser" for it in rows)}


class _OutcomeCtx:
    """What the policy outcome of a feed row depends on: the local approval list (read once
    per request) and the app catalog. See ``shield_policy_outcome``."""

    def __init__(self, cfg: ShieldConfig) -> None:
        from byoai.integrations import shield_apps_view as av
        from byoai.integrations import shield_policy_outcome as po
        self.po, self.av = po, av
        self.cat = av.catalog()
        self.approvals = po.load_approvals(cfg.ledger.parent / po.APPROVAL_FILE)

    def approval(self, tag: str | None) -> str:
        entry = self.av.classify(self.cat, tag, None) if tag else None
        return self.po.approval_for(self.approvals["entries"], tag,
                                    entry.id if entry else None)

    def judge(self, it: dict) -> dict:
        tag = it.get("_app")
        # Input-only apps (gemini, copilot) are not in COVERED_APPS, so they read
        # insufficient_evidence: their payload is never read by the network collectors.
        return {**self.po.item_outcome(
            it, approval=self.approval(tag), covered_apps=COVERED_APPS,
            uncovered_reason=it.get("_unmatched")), "approval": self.approval(tag)}


def _public_item(it: dict, ctx: _OutcomeCtx | None = None) -> dict:
    """An item as the API serves it: private keys dropped, flag tiers in the
    contract vocabulary. Stored items and their seals keep the raw tiers.
    With ``ctx`` it also carries ``outcome`` (violation | no_violation_observed |
    insufficient_evidence), ``outcome_reasons`` and ``approval``."""
    out = {k: v for k, v in it.items() if not k.startswith("_")}
    out["flags"] = [{**f, "tier": contract_tier(f["tier"])} for f in it["flags"]]
    if ctx is not None:
        j = ctx.judge(it)
        out["outcome"], out["outcome_reasons"], out["approval"] = (
            j["outcome"], j["reasons"], j["approval"])
    return out


def feed_page(feed: Feed, qs: dict) -> dict:
    """One page of the interaction feed, newest first. No parameters returns
    what it always did (the newest 60). Parameters, all optional:

    ``limit`` (1..200) and ``offset``; ``need`` (all|warn|bad|mcp|browser) and
    ``since`` (local date, YYYY-MM-DD, inclusive) filter before paging, so
    ``matched`` and ``has_more`` describe the filtered list; ``anchor`` (an
    interaction id) hides everything newer than that row, so page 3 keeps its
    rows while new interactions arrive (``newer`` counts the hidden ones that
    match the filters);
    ``focus`` (an id) also returns that one row as ``focus_item``. ``sealed``
    (1) keeps only rows that carry a seal (the Ledger's list) and ``q`` keeps
    rows whose text, app or rule names contain it; both filter before paging.
    ``summary_since`` (a local date, or empty for all time) adds ``summary``:
    exact counts over every row held since that date, whatever the page,
    filters or anchor.
    ``newest_id`` is the newest row overall (the anchor a client pins).
    ``total`` is every interaction Shield holds, and ``capacity`` the most it
    holds: older rows stay in the ledger file and the seal chain but are not
    in this list."""
    limit = _qs_int(qs, "limit", FEED_PAGE_DEFAULT, 1, FEED_PAGE_MAX)
    offset = _qs_int(qs, "offset", 0, 0)
    need = qs.get("need", ["all"])[0]
    need = need if need in FEED_NEEDS else "all"
    since = qs.get("since", [""])[0][:10]
    anchor = qs.get("anchor", [""])[0]
    focus = qs.get("focus", [""])[0]
    sealed = qs.get("sealed", [""])[0].lower() in ("1", "true", "yes")
    text = qs.get("q", [""])[0].strip().lower()[:200]
    ctx = _OutcomeCtx(feed.cfg)
    want_outcome = qs.get("outcome", [""])[0]
    want_outcome = want_outcome if want_outcome in ctx.po.OUTCOMES else ""
    want_app = qs.get("app", [""])[0].strip().lower()[:60]

    def keep(it: dict) -> bool:
        return bool(_need_ok(it, need)
                    and (not want_outcome or ctx.judge(it)["outcome"] == want_outcome)
                    and (not want_app or str(it.get("_app") or "") == want_app)
                    and (not sealed or it.get("seal"))
                    and (not text or _search_ok(it, text))
                    and (not since or (it.get("date") or "")[:10] >= since))

    items = list(feed.items)
    newer = 0
    if anchor:
        idx = next((i for i, it in enumerate(items) if it.get("id") == anchor), None)
        if idx is not None:
            # ``newer`` counts the hidden rows this view would have shown.
            newer, items = sum(1 for it in items[:idx] if keep(it)), items[idx:]
    pool = [it for it in items if keep(it)]
    page = [_public_item(it, ctx) for it in pool[offset:offset + limit]]
    focus_item = next((_public_item(it, ctx)
                       for it in feed.items if focus and it.get("id") == focus), None)
    out = {"counts": feed.counts(),
           "total": len(feed.items), "offset": offset, "limit": limit,
           "has_more": offset + limit < len(pool), "items": page,
           "matched": len(pool), "newer": newer,
           "capacity": feed.items.maxlen, "focus_item": focus_item,
           "newest_id": feed.items[0].get("id") if feed.items else None}
    if "summary_since" in qs:
        out["summary"] = _summary(feed.items, qs["summary_since"][0][:10], ctx)
    return out


class Feed:
    """Turns ledger rows into shield interactions and re-flags replies."""

    def __init__(self, cfg: ShieldConfig) -> None:
        self.cfg = cfg
        self.seals = SealChain(cfg)
        self.items: deque = deque(maxlen=cfg.max_interactions)
        #: Apps seen on the network that Shield cannot read (Cursor and the
        #: like), one per host per day. Not feed rows: they go to Coriqo as ``app_seen``.
        self.sightings: dict[str, dict] = {}
        self._offset = 0
        self._byte_offset = 0  # bytes of the ledger already consumed (whole lines only)
        self._policy = load_policy(cfg)
        self._scanned = False
        self._poll_lock = threading.Lock()
        self._seen_rows: dict[str, int] = {}
        self._current_id = ""
        # Policy-outcome markers for the row being absorbed (see shield_policy_outcome)
        # and the apps whose browser traffic went unrecognised (the canary).
        self._cur_app: str | None = None
        self._cur_host: str | None = None  # the row's target, so the seal resolves records as the preview does
        self._cur_unreadable = False
        self._cur_warned = False
        self._unmatched: dict[str, str] = {}
        # Rule hits for a browser row from an extension before 0.6, which
        # shipped length only: recorded clean. Newer rows carry their own
        # rule names (`flags`), found in the page.
        self.BROWSER_FLAGS: list[tuple[str, str, str]] = []

    def scan_initial(self) -> int:
        self._scanned = True
        self._policy = load_policy(self.cfg)
        try:
            raw = self.cfg.ledger.read_bytes()
            lines = raw.decode("utf-8").splitlines()
        except OSError:
            return 0
        self._byte_offset = len(raw)
        with self.seals.batch():
            for x in lines:
                try:
                    self._absorb(json.loads(x))
                except ValueError:
                    continue
        self._offset = len(lines)
        return len(self.items)

    def resync(self) -> None:
        """After a scrub rewrote the ledger, continue from its new end."""
        try:
            raw = self.cfg.ledger.read_bytes()
            self._offset = len(raw.decode("utf-8").splitlines())
            self._byte_offset = len(raw)
        except OSError:
            self._offset = 0
            self._byte_offset = 0

    def poll(self) -> int:
        # A watcher thread can start before the first scan; reading from
        # offset 0 then would absorb (and seal) every row twice.
        with self._poll_lock:
            return self._poll_locked()

    def _poll_locked(self) -> int:
        if not self._scanned:
            return 0
        # Idle is the common case: two stat() calls, no read, no parse.
        sig = (_stat_sig(self.cfg.ledger), _stat_sig(self.cfg.policy_path))
        if sig == getattr(self, "_poll_sig", None):
            return 0
        self._policy = load_policy(self.cfg)
        # Read only what was appended since the last poll, not the whole ledger.
        try:
            with self.cfg.ledger.open("rb") as fh:
                size = fh.seek(0, 2)
                if size >= self._byte_offset:
                    fh.seek(self._byte_offset)
                    chunk = fh.read()
                else:
                    chunk = None
        except OSError:
            return 0    # not remembered as seen: the next poll reads it again
        self._poll_sig = sig
        if chunk is None:  # rewritten under us (scrub/retention): continue from the new end
            self.resync()
            return 0
        end = chunk.rfind(b"\n") + 1  # a half-written last line waits for its newline
        if end == 0:
            return 0
        self._byte_offset += end
        new = [line for line in chunk[:end].decode("utf-8", "replace").splitlines() if line.strip()]
        self._offset += len(chunk[:end].splitlines())
        with self.seals.batch():
            for line in new:
                try:
                    self._absorb(json.loads(line))
                except Exception:
                    continue
        return len(new)

    def _row_id_for(self, r: dict) -> str:
        """The same ledger row gets the same interaction id on every restart,
        so sealing it again is a no-op. Text and scrub markers are left out of
        the key: a scrub rewrites them, and must not make the row look new."""
        skip = set(TEXT_FIELDS) | {"text_hmac", "scrubbed", "flags"}
        key = json.dumps({k: v for k, v in r.items() if k not in skip},
                         sort_keys=True, default=str)
        n = self._seen_rows[key] = self._seen_rows.get(key, 0) + 1
        return hashlib.sha256(f"{key}#{n}".encode()).hexdigest()[:10]

    def _note_row(self, r: dict) -> None:
        """Remember, for the row about to be added, which app it is and whether Shield
        could actually read it. Read later by ``shield_policy_outcome.item_outcome``."""
        kind = r.get("kind")
        kind = kind if isinstance(kind, str) else ""
        app = r.get("app") if isinstance(r.get("app"), str) else None
        if kind == "browser.health.unmatched" and app:
            self._unmatched[app] = "chat traffic not recognised"
        elif kind == "browser.chat.request" and app in self._unmatched \
                and r.get("chars") is not None:
            del self._unmatched[app]  # a send of this app was inspected again
        self._cur_app, self._cur_host = records_identity(r)
        if kind == BROWSER_DISCOVERED_KIND:
            self._cur_app = app or "claude"  # as before: a sighting is listed under the default app
        from byoai.integrations.shield_policy_outcome import row_unreadable
        self._cur_unreadable = row_unreadable(kind, r)
        self._cur_warned = kind == "desktop.chat.request" and r.get("action") == "warn"

    _SIGHTINGS_MAX = 200

    def _note_sighting(self, r: dict, date: str, ts: str) -> None:
        """A proxy row for a host it saw but could not read. Only the host and
        the catalog's name for it are kept; there is no body to keep."""
        host = r.get("target")
        if not (r.get("not_covered") and r.get("app") is None and isinstance(host, str)):
            return
        from byoai.integrations.shield_apps_view import _slug, catalog, classify
        host = host.strip().lower()
        labels = host.split(".")
        # The catalog lists the vendor's domain (cursor.sh), the proxy the host (api2.cursor.sh).
        entry = next((e for e in (classify(catalog(), None, ".".join(labels[i:]))
                                  for i in range(max(len(labels) - 1, 1))) if e), None)
        key = f"{host} {date}"  # one sighting per host per day
        if key in self.sightings:
            return
        self.sightings[key] = {
            "_sighting": True, "id": self._current_id, "host": host,
            "app": _slug(entry) if entry else None, "date": date, "ts": ts}
        while len(self.sightings) > self._SIGHTINGS_MAX:
            self.sightings.pop(next(iter(self.sightings)))

    def _note_connection(self, r: dict, date: str, ts: str) -> None:
        """A program ``shield_netwatch`` saw connected to an AI service: one sighting per program, host
        and day, for Shield Sync. A match on an address other sites share is only a possibility, so it
        stays on this computer."""
        from byoai.integrations.shield_netwatch import PROGRAM_LABEL, clean_row
        row = clean_row(r)
        if row is None or row["match"] == "shared_address":
            return
        # A known AI program is named; any other is reported by the service it reached, because a
        # program's own file name is not something the sync promise covers.
        app = row["program"] if row["program"] in PROGRAM_LABEL else None
        key = f"net {app} {row['host']} {date}"
        if key in self.sightings:
            return
        self.sightings[key] = {"_sighting": True, "id": self._current_id, "host": row["host"],
                               "app": app, "date": date, "ts": ts}
        while len(self.sightings) > self._SIGHTINGS_MAX:
            self.sightings.pop(next(iter(self.sightings)))

    def _note_discovered(self, r: dict, date: str, ts: str) -> None:
        """A site the extension's broad mode spotted (``browser.ai.discovered``): host-level facts only. Every row is
        sealed (replaying the ledger seals nothing twice); one sighting per host per day goes to Shield Sync as
        ``app_seen`` with source ``browser``."""
        row = clean_discovered_row(r, wall_clock=r.get("wall_clock"))
        if row is None:
            return
        payload = {"id": self._current_id, **{k: row[k] for k in _DISCOVERED_FIELDS if k in row}}
        seal = self.seals.stamp(payload)
        key = f"browser {row['domain']} {date}"  # one sighting per host per day
        if key in self.sightings:
            return
        self.sightings[key] = {
            "_sighting": True, "id": self._current_id, "host": row["domain"], "app": None,
            "source": "browser", "seal": seal, "date": date, "ts": ts}
        while len(self.sightings) > self._SIGHTINGS_MAX:
            self.sightings.pop(next(iter(self.sightings)))

    def sync_items(self) -> list[dict]:
        """What Shield Sync reads: the feed rows and the unreadable-app sightings."""
        return [*self.items, *self.sightings.values()]

    def _absorb(self, r: dict) -> None:
        self._current_id = self._row_id_for(r)
        self._note_row(r)
        kind = r.get("kind", "")
        wall = r.get("wall_clock", "")
        ts = wall.split()[-1] if wall else ""
        date = wall[:10] or time.strftime("%Y-%m-%d")
        # A preview is shown only when this row's app may keep text: its scope's decision, else the policy-wide one.
        keep_text = records_for(self._policy, *records_identity(r))["keep_text"]
        if kind == "desktop.meta":
            self._note_sighting(r, date, ts)
            return
        if kind == "desktop.net.seen":
            self._note_connection(r, date, ts)
            return
        if kind == BROWSER_DISCOVERED_KIND:
            self._note_discovered(r, date, ts)
            return
        if kind in ("desktop.chat.request", "desktop.verdict.denied"):
            app = r.get("app") or "claude"
            label = APP_LABEL.get(app, app)
            legacy = r.get("prompt") if isinstance(r.get("prompt"), str) else None
            if legacy is not None and not legacy:
                return  # pre-PF row with nothing typed (a retry, a ping)
            flags_box = (_flags_from_row(r) if legacy is None
                         else flags_for(legacy))
            # Pre-PF rows logged prompt_chars as the whole wire body and kept a
            # 200-char cut of the prompt, so neither is the message length.
            chars = r.get("chars") if legacy is None else None
            shown = r.get("preview") if keep_text else None
            if shown is None and keep_text and legacy:
                shown = redact(legacy)[:200]
            blocked = kind == "desktop.verdict.denied"
            to = "Claude Code" if r.get("via") else label
            verb = shown or (f"Message to {to} stopped on this Mac"
                             if blocked else
                             f"Message to {to} · {_chars(chars)}"
                             if chars is not None else
                             f"Message to {to} · sent before privacy settings")
            self._add(source="desktop", surface=f"{label} · desktop", ts=ts,
                      verb=verb, date=date, flags_box=flags_box,
                      status="blocked" if blocked else "answered",
                      verdict=r.get("verdict"), text_hmac=r.get("text_hmac"),
                      chars=chars, redactions=r.get("redactions"),
                      model=model_view(r.get("provider"), r.get("model"), app=app))
            self.items[0]["_via"] = r.get("via")  # a reply the proxy saw never belongs to it
        elif kind == "desktop.chat.response":
            if r.get("mcp") is True:
                self._add_mcp_requests(r)
            else:
                self._attach_reply(r)
                self._attach_tools(r, APP_LABEL.get(r.get("app") or "claude", r.get("app") or "claude"),
                                   "desktop")
        elif kind in BROWSER_KINDS:
            app = r.get("app") or "claude"
            label = APP_LABEL.get(app, app)
            if kind == "browser.chat.reply":
                self._attach_tools(r, label)
                return
            if kind == "browser.chat.attachment":
                self._absorb_file(r, "browser", date, ts)
                return
            if kind in ("browser.health.unmatched", "browser.health.core_missing", "browser.health.paused"):
                return  # facts for the ledger and seal, not a message row
            ts_raw = r.get("sent_at") or ""
            # Extension rows carry their own ISO timestamp; fall back to now.
            try:
                when = ts_raw.replace("Z", "+00:00")
                import datetime as _dt
                parsed = _dt.datetime.fromisoformat(when)
                ts = parsed.strftime("%H:%M:%S.%f")
                ts = ts[:ts.index('.')] if '.' in ts else ts
                date = parsed.strftime("%Y-%m-%d")
                # sent_at is UTC; every other row's time is this Mac's local
                # time, and so is what the person reads. Only the shown time
                # changes: the seal keeps the UTC one above, since a changed
                # payload would seal every earlier browser row a second time.
                local = parsed.astimezone() if parsed.tzinfo else parsed
                shown_ts, shown_date = local.strftime("%H:%M:%S"), local.strftime("%Y-%m-%d")
            except ValueError:
                shown_ts, shown_date = ts, date
            status = ("answered" if r.get("ok") else "failed"
                      if kind == "browser.chat.status" and "ok" in r
                      else "answered")
            # Browser sends stop here only for a fetch that failed; statuses
            # attach to the latest browser request from the same app.
            if kind == "browser.chat.status":
                for it in self.items:             # newest first
                    if it["source"] == "browser" and it["surface"].startswith(label):
                        if status == "failed":
                            it["status"] = "failed"
                            it["tier"] = _tier(it)
                        break
                return
            first = self._is_first_browser_send(label)
            blocked = r.get("verdict") == "blocked"
            verb = (f"Message to {label} stopped in this browser" if blocked
                    else f"First message to {label} in this browser"
                    if first else f"Message to {label}")
            # Rows from extensions before 0.6 carry no rule names: nothing
            # was checked, which is not the same as nothing matching.
            flags_box = (_flags_from_row(r) if isinstance(r.get("flags"), list)
                         else self.BROWSER_FLAGS)
            self._add(source="browser", surface=f"{label} · browser", ts=ts,
                      verb=verb, date=date, flags_box=flags_box,
                      status="blocked" if blocked else status,
                      verdict=r.get("verdict"), text_hmac=r.get("text_hmac"),
                      chars=r.get("chars"), redactions=r.get("redactions"),
                      model=model_view(None, r.get("model"), app=app))
            self.items[0]["ts"], self.items[0]["date"] = shown_ts, shown_date
            self.items[0]["_send_id"] = r.get("send_id")
        elif kind == "desktop.chat.attachment":
            self._absorb_file(r, "desktop", date, ts)
        elif kind == "tool.call":
            ident = r.get("identity") or {}
            raw_tool = r.get("tool")
            tool = (raw_tool if isinstance(raw_tool, str) and _TOOL_NAME.fullmatch(raw_tool)
                    else "unnamed tool")
            cid = r.get("call_id")
            if cid and any(it.get("call_id") == cid for it in self.items):
                return  # a replayed call row is not a second call
            legacy = r.get("input_preview")
            legacy = legacy if isinstance(legacy, str) else None
            flags_box = (_flags_from_row(r) if legacy is None
                         else flags_for(legacy))
            chars = r.get("chars") or r.get("input_chars") or 0
            shown = r.get("preview") if keep_text else None
            if shown is None and keep_text and legacy:
                shown = redact(legacy)
            self._add(source="mcp",
                      surface=ident.get("client_name") or "MCP client", ts=ts,
                      verb=shown or f"{tool} call · {_chars(chars)}",
                      date=date, status="running", tool=tool, identity=ident,
                      flags_box=flags_box, text_hmac=r.get("text_hmac"),
                      chars=chars)
            self.items[0]["call_id"] = r.get("call_id")
            self.items[0]["tool_stages"] = _tool_stages()
            self.items[0]["_seal_payload"].update(_tool_join_keys(r))
            if r.get("via"):
                # Claude Code asked for this tool. No result row may ever come (the person can
                # refuse it), so it is complete, and sealed, as a request.
                it = self.items[0]
                it["_via"], it["status"], it["_pending"] = r["via"], "answered", False
                it["_seal_payload"].update(status="answered", call_id=r.get("call_id"), tool=tool)
                it["seal"] = self.seals.stamp(it["_seal_payload"])
        elif kind in ("tool.result", "tool.error"):
            # Seal on completion, so the seal binds the outcome too (and a
            # finished row always carries a seal).
            self.close_seal(r.get("tool"), r.get("identity") or {},
                            r.get("usage") or {}, r.get("latency_ms"),
                            call_id=r.get("call_id"),
                            status="failed" if kind == "tool.error" else "answered",
                            ran=kind == "tool.result")
        elif kind == "tool.answered":
            self._absorb_answer(r)
        elif kind == "tool.reported":
            self._absorb_report(r, ts, date)

    def _absorb_answer(self, r: dict) -> None:
        """The interposer saw the child server answer (or not) an allowed call.
        The only way a call reaches ``executed`` or ``result``. It must name a call
        this feed already holds as allowed; a row that names nothing, an unknown
        call, a refused call or an answer already recorded changes nothing."""
        cid, status = r.get("call_id"), r.get("child_status")
        chars, digest = r.get("response_chars"), r.get("response_sha256")
        if not (isinstance(cid, str) and _CALL_ID.fullmatch(cid)
                and status in ("ok", "tool_error", "rpc_error", "no_answer")
                and isinstance(chars, int) and not isinstance(chars, bool)
                and 0 <= chars <= 99999999
                and isinstance(digest, str) and _SHA256.fullmatch(digest)):
            return
        match = next((it for it in self.items if it["source"] == "mcp"
                      and it.get("call_id") == cid and not it.get("_reported")), None)
        if match is None or not _stage(match, "allowed") or match.get("child_status"):
            return
        if r.get("tool") != match["tool"]:
            return  # the answer names another tool than the call it claims to answer
        ran = status in ("ok", "tool_error")
        match["child_status"] = status
        match["tool_stages"] = _tool_stages(allowed=True, executed=ran, result=ran)
        if status != "ok":
            match["status"] = "failed"
        match["tier"] = _tier(match)
        payload = {**match["_seal_payload"], "status": match["status"],
                   "usage": match["usage"], "child_status": status,
                   "response_chars": chars, "response_sha256": digest}
        match["_seal_payload"] = payload
        match["seal"] = self.seals.stamp(payload)

    def _absorb_report(self, r: dict, ts: str, date: str) -> None:
        """An agent framework said a tool ran (``shield_instrument``). Its own row,
        marked as reported by the app: it never touches a call the interposer holds
        and never sets ``executed``."""
        raw_tool, cid = r.get("tool"), r.get("call_id")
        if not (isinstance(raw_tool, str) and _TOOL_NAME.fullmatch(raw_tool)
                and isinstance(cid, str) and _CALL_ID.fullmatch(cid)
                and r.get("reported_by") == "app"):
            return
        match = next((it for it in self.items if it.get("call_id") == cid), None)
        if match is not None and match.get("_via") and not match.get("_reported"):
            # Claude Code's own request, now reported by it as run: one row, not two.
            match["_reported"] = True
            match["status"] = "failed" if r.get("ok") is False else "answered"
            match["tool_stages"] = _tool_stages(reported=True)
            match["tier"] = _tier(match)
            match["_seal_payload"] = {**match["_seal_payload"], "status": match["status"],
                                      "reported_by": "app"}
            match["seal"] = self.seals.stamp(match["_seal_payload"])
            return
        if match is not None:
            return  # a replayed report, or an id that is not its own
        ident = r.get("identity") or {}
        who = ident.get("client_name") if isinstance(ident, dict) else None
        who = who if isinstance(who, str) and _TOOL_NAME.fullmatch(who) else "an app"
        failed = r.get("ok") is False
        self._add(source="mcp", surface=f"{who} \u00b7 reported by the app", ts=ts,
                  verb=f"{raw_tool} \u00b7 reported by the app",
                  date=date, status="failed" if failed else "answered", tool=raw_tool,
                  identity={"client_name": who} if who != "an app" else {},
                  flags_box=[])
        it = self.items[0]
        it["call_id"] = cid
        it["_reported"] = True
        it["tool_stages"] = _tool_stages(reported=True)
        it["_seal_payload"] = {**it["_seal_payload"], "call_id": cid, "tool": raw_tool,
                               "reported_by": "app"}
        it["seal"] = self.seals.stamp(it["_seal_payload"])

    def _absorb_file(self, r: dict, source: str, date: str, ts: str) -> None:
        """A file that went (or was stopped) on its way to an AI app. Only rows
        that carry a SHA-256 are shown and sealed; older attachment rows stay
        ledger-only, as before."""
        sha = r.get("sha256")
        if not (isinstance(sha, str) and _SHA256.fullmatch(sha)):
            return
        app = r.get("app") or "claude"
        label = APP_LABEL.get(app, app)
        nbytes = r.get("bytes") if isinstance(r.get("bytes"), int) else None
        file = {k: r[k] for k in ("mime", "bytes", "sha256", "name_hash",
                                  "scanned", "rules_version") if r.get(k) is not None}
        verdict = r.get("verdict") if isinstance(r.get("verdict"), str) else None
        blocked = verdict == "blocked"
        self._add(source=source, surface=f"{label} \u00b7 {source}", ts=ts,
                  verb=(f"File to {label} stopped on this Mac" if blocked and source == "desktop"
                        else f"File to {label} stopped in this browser" if blocked
                        else f"File to {label}"
                        + (f" \u00b7 {nbytes:,} bytes" if nbytes is not None else "")),
                  date=date, flags_box=_flags_from_row(r),
                  status="blocked" if blocked else "answered", verdict=verdict,
                  file=file)

    def _is_first_browser_send(self, label: str) -> bool:
        return not any(
            it["source"] == "browser" and it["surface"].startswith(label)
            for it in self.items)

    def _add(self, *, source, surface, ts, verb, date, status="answered",
             tool=None, identity=None, flags_box, verdict=None, text_hmac=None,
             chars=None, redactions=None, file=None, model=None):
        item = {
            "id": self._current_id, "source": source, "surface": surface,
            "ts": ts, "date": date, "verb": redact(verb), "status": status,
            "tool": tool, "identity": identity or {},
            "flags": [{"tier": t, "rule": ru} for t, ru, _ in flags_box],
            "seal": "", "usage": {}, "latency_ms": None,
            "verdict": verdict, "chars": chars,
            "redactions": _as_list(redactions), "reply": None,
            "tools": [], "sources": None, "tool_stages": None, "child_status": None,
            "model": model or model_view(),
        }
        if file:
            item["file"] = file
        # Private (underscore keys never leave the process): see _public_item.
        item["_app"] = self._cur_app
        item["_unreadable"] = self._cur_unreadable
        item["_warned"] = self._cur_warned
        item["_unmatched"] = self._unmatched.get(self._cur_app or "")
        item["tier"] = _tier(item)
        # The seal binds what happened, not what was said: the message
        # fingerprint and length stand in for its text unless the admin
        # opted into previews (then the redacted preview is what's shown).
        item["_seal_payload"] = {
            "interaction": item["id"], "date": date, "ts": ts,
            "surface": surface, "status": status, "verdict": verdict,
            "flags": [f["tier"] + ":" + f["rule"] for f in item["flags"]],
            "text_hmac": text_hmac, "chars": chars,
            "identity": item["identity"], "usage": {},
        }
        if file:
            item["_seal_payload"]["file"] = file
        if item["model"]["identification"] != "unknown":
            item["_seal_payload"]["model"] = item["model"]  # absent when unknown: old seals unchanged
        rec = records_for(self._policy, self._cur_app, self._cur_host)
        if rec["scope"]:  # sealed only for an app with a records decision, so every other seal stays as it was
            item["_seal_payload"]["records"] = _scope.stamp(rec)
        if rec["keep_text"]:
            item["_seal_payload"]["text_redacted"] = item["verb"][:400]
        item["seal"] = (self.seals.stamp(item["_seal_payload"])
                        if item["status"] != "running" else "")
        # tool.call rows are resealed when their result lands (Feed.close_seal)
        item["_pending"] = item["status"] == "running"
        self.items.appendleft(item)

    def close_seal(self, tool: str | None, ident: dict, usage: dict,
                   latency_ms, *, call_id: str | None = None,
                   status: str = "answered", ran: bool = False) -> None:
        """Reseal the matching running tool interaction once its result lands,
        so the seal binds the full interaction outcome, not the request only.

        Matched by ``call_id`` when the gateway sent one. Rows without it fall
        back to the *oldest* running call for the same tool and user; items
        are newest-first, and picking the newest would hand call 1's result to
        call 2 whenever two calls overlap."""
        running = [it for it in self.items
                   if it["source"] == "mcp" and it.get("status") == "running"]
        if call_id:
            match = next((it for it in running if it.get("call_id") == call_id),
                         None)
        else:
            if not (isinstance(tool, str) and _TOOL_NAME.fullmatch(tool)):
                tool = "unnamed tool"
            match = next((it for it in reversed(running)
                          if it["tool"] == tool
                          and (it["identity"] or {}).get("user_id")
                          == ident.get("user_id")), None)
        if match is None:
            return
        match["status"] = status
        # The interposer's result row means it allowed the call; an error row
        # (a refusal or a failure) never raises it.
        match["tool_stages"] = _tool_stages(allowed=ran)
        match["response_stream"] = tool == "execute_stream"
        match["usage"] = usage or {}
        match["latency_ms"] = latency_ms
        match["tier"] = _tier(match)
        payload = {**match["_seal_payload"], "status": status,
                   "usage": match["usage"]}
        match["seal"] = self.seals.stamp(payload)
        match["_pending"] = False

    def _attach_tools(self, r: dict, label: str, source: str = "browser") -> None:
        """The tools an AI app ran for a browser reply land on the message it
        answers, and are sealed with it: a new seal over the message's payload
        plus the tool names and source count. The send id matches them, since
        a reply can finish after a newer send (another tab, a quick second
        message); without one, the latest message to that app is taken."""
        tools = [t for t in r.get("tools") or []
                 if isinstance(t, str) and _TOOL_NAME.fullmatch(t)]
        if not tools:
            return
        send_id = r.get("send_id")
        for it in self.items:                     # newest first
            if it["source"] != source or not it["surface"].startswith(label) or it.get("_via"):
                continue
            if send_id and it.get("_send_id") != send_id:
                continue
            it["tools"] = list(dict.fromkeys([*it["tools"], *tools]))
            it["tool_stages"] = _tool_stages()  # a reply naming a tool: requested, nothing more
            if isinstance(r.get("sources"), int):
                it["sources"] = (it["sources"] or 0) + r["sources"]
            it["seal"] = self.seals.stamp({**it["_seal_payload"], "tools": it["tools"],
                                           "sources": it["sources"]})
            break

    def _add_mcp_requests(self, r: dict) -> None:
        """tools/call requests the proxy saw on the wire: one row, requested and
        nothing more. No result is ever inferred from the wire."""
        names = [t for t in r.get("tools") or [] if isinstance(t, str) and _TOOL_NAME.fullmatch(t)]
        if not names:
            return
        ts = (r.get("wall_clock") or "")[11:19]
        date = (r.get("wall_clock") or "")[:10]
        shown = ", ".join(dict.fromkeys(names))
        self._add(source="mcp", surface=f"{r.get('target') or 'MCP server'} · desktop", ts=ts,
                  verb=f"Tool requested: {shown}", date=date, flags_box=[])
        self.items[0]["tool"] = names[0]
        self.items[0]["tools"] = list(dict.fromkeys(names))
        self.items[0]["tool_stages"] = _tool_stages()

    def _attach_reply(self, r: dict) -> None:
        """Reply-side rule hits land on the latest desktop message from the
        same app; the reply's text is never shown or sealed."""
        app = r.get("app") or "claude"
        flags = _flags_from_row(r) if r.get("flags") is not None else [
            (reply_tier(ru), ru, "") for ru, p in REPLY_RULES
            if isinstance(r.get("preview"), str) and p.search(r["preview"])]
        for it in self.items:
            if it["source"] != "desktop" or it["reply"] is not None or it.get("_via"):
                continue
            if not it["surface"].startswith(APP_LABEL.get(app, app)):
                continue
            it["reply"] = f"Reply · {_chars(r.get('chars'))}" if r.get("chars") \
                else "Reply received"
            # A reply can name the model the request did not (Gemini: modelVersion).
            seen = model_view(r.get("provider") or it["model"]["provider"], r.get("model"))
            if seen["identification"] == "observed" and it["model"]["identification"] != "observed":
                it["model"] = seen
                it["_seal_payload"] = {**it["_seal_payload"], "model": seen}
                it["seal"] = self.seals.stamp(it["_seal_payload"])
            if flags:
                seen = {f["rule"] for f in it["flags"]}
                it["flags"] += [{"tier": t, "rule": ru} for t, ru, _ in flags
                                if ru not in seen]
                it["tier"] = _tier(it)
                it["seal"] = self.seals.stamp({
                    **it["_seal_payload"],
                    "flags": [f["tier"] + ":" + f["rule"] for f in it["flags"]],
                    "reply_hmac": r.get("text_hmac"),
                })
            break

    def counts(self) -> dict:
        counts = {"checked": len(self.items), "caught": 0, "high_risk": 0}
        for it in self.items:
            if it["tier"] == "warn":
                counts["caught"] += 1
            elif it["tier"] == "bad":
                counts["high_risk"] += 1
        return counts


# --------------------------------------------------------------------- server


# ------------------------------------------------------------ request guard
#
# The shield listens on localhost, but every web page the user opens can send
# requests to localhost too. Without these checks a page could POST
# {"mode": "observe", "acknowledge": "less_private"} and quietly weaken
# Shield, rewrite the Coriqo connection, or write fake rows into the sealed
# ledger through /api/browser. A page can't forge Origin or Host, and a
# cross-site JSON POST needs a CORS preflight this server never approves.

LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
#: Largest message /api/browser/hmac will hash (a body, not a row).
BROWSER_HMAC_MAX_BYTES = 4 * 1024 * 1024
#: /api/browser/hmac budget: a person sends a few messages a minute; this caps
#: how fast anything holding an extension origin can use Shield as a hash oracle.
BROWSER_HMAC_PER_MINUTE = 30
#: /api/browser/pair budget: pairing happens once per install or re-trust.
BROWSER_PAIR_PER_MINUTE = 5


#: Unauthenticated rejects on /api/browser/pair and /api/browser/hmac, per minute,
#: counted apart from the paired extension's own budget.
BROWSER_REJECTS_PER_MINUTE = 120


def browser_pair_path(cfg: ShieldConfig) -> Path:
    """The pairing record: the paired extension's origin and the sha256 of its
    secret (never the secret)."""
    return cfg.key_dir / "browser_pair.json"


def browser_pair_record(cfg: ShieldConfig) -> dict | None:
    """{origin, sha256} of the paired extension, or None when none is paired."""
    try:
        rec = json.loads(browser_pair_path(cfg).read_text())
    except (OSError, ValueError):
        return None
    if (not isinstance(rec, dict) or not isinstance(rec.get("origin"), str)
            or not rec["origin"].startswith(EXTENSION_SCHEMES)
            or not isinstance(rec.get("sha256"), str) or not _SHA256.fullmatch(rec["sha256"])):
        return None
    return rec


def issue_browser_pair(cfg: ShieldConfig, origin: str) -> str:
    """Write a new secret for ``origin``; only the caller decides whether that's allowed."""
    import secrets
    secret = secrets.token_hex(32)
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_private(browser_pair_path(cfg), json.dumps(
        {"origin": origin, "sha256": hashlib.sha256(secret.encode()).hexdigest()}))
    return secret


def browser_pair_ok(cfg: ShieldConfig, origin: object, presented: object) -> bool | None:
    """None when no extension is paired; else whether this origin holds its secret."""
    import hmac
    rec = browser_pair_record(cfg)
    if rec is None:
        return None
    if origin != rec["origin"] or not isinstance(presented, str) or not _SHA256.fullmatch(presented):
        return False
    return hmac.compare_digest(hashlib.sha256(presented.encode()).hexdigest(), rec["sha256"])


#: Extension IDs this Shield pairs with on sight: the Chrome Web Store listing's ID (the
#: store assigns it; the store upload leaves the manifest `key` out) and the development
#: build's fixed ID (the manifest `key`). Anything in BYOAI_SHIELD_EXTENSION_IDS is added;
#: any other extension waits for the user (`byoai-shield approve-browser`).
CHROME_WEB_STORE_EXTENSION_ID = "jmfkiapbjoeaacihimbafjpogjajgmdn"
OFFICIAL_EXTENSION_IDS = (CHROME_WEB_STORE_EXTENSION_ID, "jbbongpiablbbmfflcaafjbeejeododc")


def _extension_id(origin: str) -> str:
    return origin.split("://", 1)[1].rstrip("/") if "://" in origin else ""


def browser_pending_path(cfg: ShieldConfig) -> Path:
    return cfg.key_dir / "browser_pair_pending.json"


def browser_approved_path(cfg: ShieldConfig) -> Path:
    return cfg.key_dir / "browser_pair_approved.json"


#: A user's approval lets that address pair once, within this long. An approval names an
#: address, and any extension can claim any address in a request, so it must not stand open.
APPROVAL_TTL_S = 15 * 60


def _approvals(cfg: ShieldConfig, now: float | None = None) -> list[dict]:
    """Unused, unexpired approvals: [{origin, at}]. The old format (a bare list of
    addresses, approved forever) is not honoured."""
    now = time.time() if now is None else now
    try:
        got = json.loads(browser_approved_path(cfg).read_text())
    except (OSError, ValueError):
        return []
    return [{"origin": e["origin"], "at": e["at"]} for e in (got if isinstance(got, list) else [])
            if isinstance(e, dict) and isinstance(e.get("origin"), str) and e["origin"].startswith(EXTENSION_SCHEMES)
            and isinstance(e.get("at"), (int, float)) and not isinstance(e.get("at"), bool)
            and 0 <= now - e["at"] <= APPROVAL_TTL_S]


def _approved_origins(cfg: ShieldConfig) -> list[str]:
    return [e["origin"] for e in _approvals(cfg)]


def _approvals_lock(cfg: ShieldConfig):
    """Shield and the approve-browser command both rewrite the approvals file: one at a time."""
    from byoai.integrations.shield_native import file_lock
    return file_lock(cfg.key_dir / "browser_pair_approved.lock")


def _use_approval(cfg: ShieldConfig, origin: str) -> bool:
    """Spend the user's approval of ``origin`` (one pairing). False if there is none."""
    with _approvals_lock(cfg):
        left = _approvals(cfg)
        if not any(e["origin"] == origin for e in left):
            return False
        atomic_write_private(browser_approved_path(cfg), json.dumps([e for e in left if e["origin"] != origin]))
    return True


def _official_or_pinned(origin: str) -> bool:
    """An official extension ID, or one the admin listed in BYOAI_SHIELD_EXTENSION_IDS."""
    import os
    if not origin.startswith(EXTENSION_SCHEMES):
        return False
    env = [x.strip() for x in os.environ.get("BYOAI_SHIELD_EXTENSION_IDS", "").split(",") if x.strip()]
    return _extension_id(origin) in (*OFFICIAL_EXTENSION_IDS, *env)


def browser_origin_trusted(cfg: ShieldConfig, origin: str) -> bool:
    """Is this extension origin one Shield knows: an official ID, one pinned by the
    admin in BYOAI_SHIELD_EXTENSION_IDS, or one the user approved. A name only: any
    extension can put any Origin on its own requests, so pairing on sight also needs
    proof (:func:`browser_may_pair_on_sight`)."""
    return _official_or_pinned(origin) or origin in _approved_origins(cfg)


def browser_may_pair_on_sight(cfg: ShieldConfig, origin: str, ticket: object) -> bool:
    """May this origin pair without the user: one the user approved by its exact
    address in the last :data:`APPROVAL_TTL_S` (used once), or an official / admin-pinned ID that presents a fresh one-time ticket
    from the native messaging host (:mod:`byoai.integrations.shield_native`), which
    Chrome only lets those extensions reach. The ticket is spent only for such an ID."""
    if not origin.startswith(EXTENSION_SCHEMES):
        return False
    from byoai.integrations.shield_native import consume_ticket
    if origin.startswith("moz-extension://") and ticket:
        # Firefox gives each install a random address, so none can be official by name. Firefox
        # lets only the official add-on ID (the host manifest's allowed_extensions) start the
        # host, so its ticket is the proof; without one this waits for the user like any other.
        return consume_ticket(cfg.key_dir, ticket) or _use_approval(cfg, origin)
    if not _official_or_pinned(origin):
        return _use_approval(cfg, origin)
    # An official or admin-pinned ID pairs only through the native host: its address is the
    # one a rogue extension would copy, so no approval ever stands in for the ticket.
    return consume_ticket(cfg.key_dir, ticket)


#: At most this many extensions wait for approval at once. A full list drops its
#: oldest entry for a new one, so a new request is never silently ignored.
MAX_PENDING_BROWSERS = 10
#: A waiting request expires after this long; asking again re-lists it.
PENDING_BROWSER_TTL_S = 15 * 60


def pending_browsers(cfg: ShieldConfig, now: float | None = None) -> list[dict]:
    """Extensions waiting for approval and not expired, oldest first:
    [{origin, id, at, official}]. The origin (scheme included) is the identity;
    nothing the extension says about itself is shown."""
    now = time.time() if now is None else now
    try:
        got = json.loads(browser_pending_path(cfg).read_text())
    except (OSError, ValueError):
        return []
    out = []
    for e in got if isinstance(got, list) else []:
        if not (isinstance(e, dict) and isinstance(e.get("origin"), str)
                and e["origin"].startswith(EXTENSION_SCHEMES)):
            continue
        at = e.get("at")
        if not isinstance(at, (int, float)) or isinstance(at, bool) or now - at > PENDING_BROWSER_TTL_S:
            continue
        ext_id = _extension_id(e["origin"])
        out.append({"origin": e["origin"], "id": ext_id, "at": at,
                    "official": ext_id in OFFICIAL_EXTENSION_IDS})
    return out


def _write_pending(cfg: ShieldConfig, entries: list[dict]) -> None:
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_private(browser_pending_path(cfg), json.dumps(
        [{"origin": e["origin"], "at": e["at"]} for e in entries]))


def note_pending_browser(cfg: ShieldConfig, origin: str, now: float | None = None) -> None:
    """Add an unknown extension to the waiting list. A listed origin keeps its entry
    (never overwritten by another); a full list drops its oldest entry."""
    now = time.time() if now is None else now
    waiting = pending_browsers(cfg, now)
    if any(e["origin"] == origin for e in waiting):
        return
    waiting.append({"origin": origin, "at": int(now)})
    _write_pending(cfg, waiting[-MAX_PENDING_BROWSERS:])


def clear_pending_browsers(cfg: ShieldConfig) -> int:
    """Empty the waiting list (`byoai-shield approve-browser --clear`). Returns how many."""
    n = len(pending_browsers(cfg))
    try:
        browser_pending_path(cfg).unlink()
    except FileNotFoundError:
        pass
    return n


def approve_browser(cfg: ShieldConfig, origin: str) -> str | None:
    """The user's approval of one waiting extension, named by its full origin as
    listed (`byoai-shield approve-browser chrome-extension://<id>`), so a
    chrome-extension and a moz-extension with the same ID stay distinct. Only that
    origin is approved and taken off the list. Returns it, or None if not waiting."""
    if isinstance(origin, str) and _official_or_pinned(origin):
        return None  # pairs only through the native host (see browser_may_pair_on_sight)
    waiting = pending_browsers(cfg)
    if not isinstance(origin, str) or not any(e["origin"] == origin for e in waiting):
        return None
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    with _approvals_lock(cfg):
        approved = [e for e in _approvals(cfg) if e["origin"] != origin] + [{"origin": origin, "at": int(time.time())}]
        atomic_write_private(browser_approved_path(cfg), json.dumps(approved))
    _write_pending(cfg, [e for e in waiting if e["origin"] != origin])
    return origin


def unpair_browser(cfg: ShieldConfig) -> bool:
    """Forget the paired extension and the waiting list (the user's explicit action:
    `byoai-shield unpair-browser`). The next extension to pair becomes the paired one."""
    clear_pending_browsers(cfg)
    try:
        browser_pair_path(cfg).unlink()
        return True
    except FileNotFoundError:
        return False
EXTENSION_SCHEMES = ("chrome-extension://", "moz-extension://")
BROWSER_KINDS = ("browser.chat.request", "browser.chat.status", "browser.chat.reply",
                 "browser.chat.attachment", "browser.health.unmatched",
                 "browser.health.core_missing", "browser.health.paused")

# Hosts the browser extension watches. The relay covers the whole page even
# when the send itself bypassed fetch, so a bare host must classify like the
# tagged capture does.
_APP_TAG_FOR_HOST = {
    "claude.ai": "claude",
    "chatgpt.com": "chatgpt",
    "chat.openai.com": "chatgpt",
    "gemini.google.com": "gemini",
    "copilot.microsoft.com": "copilot",
    "copilot.com": "copilot",
    "copilot.cloud.microsoft": "copilot",
    "m365.cloud.microsoft": "copilot",
}


def _host_name(value: str) -> str:
    value = (value or "").strip().lower()
    if value.startswith("["):
        return value[: value.find("]") + 1]
    return value.split(":", 1)[0]


def request_problem(method: str, path: str, headers) -> str | None:
    """Why a request must be refused, or None. ``headers`` is anything with
    ``.get`` (an HTTP message or a dict)."""
    import os
    from urllib.parse import urlsplit
    if _host_name(headers.get("Host", "")) not in LOCAL_HOSTS:
        return "Shield only answers requests addressed to localhost."
    if method != "POST":
        return None
    ctype = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if ctype != "application/json":
        return "Send JSON with Content-Type: application/json."
    origin = (headers.get("Origin") or "").strip()
    if path in ("/api/browser", "/api/browser/hmac", "/api/browser/pair",
                "/api/coriqo/link", "/api/coriqo/proof", "/api/coriqo/link-host"):
        if not origin.startswith(EXTENSION_SCHEMES):
            return "Only the Shield browser extension can use this."
        pinned = [x.strip() for x in os.environ.get(
            "BYOAI_SHIELD_EXTENSION_IDS", "").split(",") if x.strip()]
        if pinned and origin.split("://", 1)[1].rstrip("/") not in pinned:
            return "This browser extension isn't the one Shield was set up to trust."
        return None
    # Settings writes come from Shield's own page (or a local dev server
    # proxying to it), never from another site. "Localhost" alone is not the
    # rule: anything else on this Mac (a dev server, a daemon) is also a
    # localhost origin, and letting localhost:* write policy hands every
    # local process the keys. The Origin must name the same host:port this
    # request was addressed to — Shield's own page in production, the Vite
    # dev server proxying in dev.
    if path == "/api/agent-hook":
        # Claude Code's hook command, a local program. A browser always sends an Origin on
        # a POST (and Sec-Fetch-*), and can't send the header without a preflight that is
        # never approved, so no page or extension script gets through.
        if origin or headers.get("Sec-Fetch-Site") or headers.get("X-Shield-Hook") != "1":
            return "Only the Shield hook command can use this."
        return None
    if path.startswith("/api/coriqo/") and not origin:
        # Enrolling sends a one-time token to a server and changes who this
        # computer reports to, so it fails closed: Shield's own page always
        # sends an Origin on a POST, and a client without one is refused.
        return "Connecting to Coriqo can only be done from Shield's own page."
    if origin:
        if urlsplit(origin).netloc.lower() != (headers.get("Host") or "").strip().lower():
            return "Settings can only be changed from Shield's own page."
    return None


def sign_link_proof(cfg: ShieldConfig, feed: Any, publisher: Any, nonce: str | None,
                    tenant: str) -> tuple[int, str] | tuple[str, str, str | None]:
    """Sign Coriqo's one-time nonce with this device's key (LINK_PROOF_PREFIX bytes), for the
    extension's /api/coriqo/proof and Shield's own sign-in alike. Refused, as (HTTP status,
    message), for a workspace outside BYOAI_CORIQO_LINK_WORKSPACES or a computer already
    enrolled (unreadable counts as enrolled). Signed under the publisher's lock, the one an
    enrolment holds. Returns (public key b64, public key hex, signature) otherwise, all read
    under that lock; with no nonce, only the checks run and nothing is signed."""

    from byoai.recorder.enroll import EnrollmentError, load_enrollment_state
    pin = workspace_pin()
    if pin and tenant.lower() not in pin:
        return 403, "That Coriqo workspace is not one this computer may join (BYOAI_CORIQO_LINK_WORKSPACES)."
    with publisher._lock:
        try:
            already = load_enrollment_state(cfg.key_dir) is not None
        except EnrollmentError:
            already = True
        if already:
            return 409, "This Mac is already connected to Coriqo."
        key = feed.seals._key
        pub_b64 = key.public_key_b64
        pub_hex = base64.b64decode(pub_b64).hex()
        if not nonce:
            return pub_b64, pub_hex, None
        return pub_b64, pub_hex, key.sign(link_proof_message(nonce, tenant, pub_hex)).removeprefix("ed25519:")


def coriqo_managed_reason(cfg: ShieldConfig) -> str | None:
    """Why this computer's Coriqo connection is IT's to change, not the person's, or None:
    a managed policy from Coriqo, an enrolment set by IT (the MDM file, plist or registry
    key shield_enrol reads), or BYOAI_CORIQO_LINK_WORKSPACES. Then the page offers no Disconnect
    and no address change. (BYOAI_CORIQO_URL on its own only fixes the address.)"""
    import os
    import sys

    from byoai.integrations import shield_enrol
    if load_managed_policy(cfg.managed_policy_path) is not None:
        return "a policy from your organisation"
    if workspace_pin():
        return "settings your IT team made on this computer"
    try:
        # On Windows any user can create the ProgramData file, so it says nothing about IT there.
        if (sys.platform == "darwin" and shield_enrol.managed_plist_path().exists()) or \
                (sys.platform != "win32" and shield_enrol.managed_file_path(sys.platform, os.environ).exists()) or \
                shield_enrol._read_registry():  # Windows: HKLM\SOFTWARE\Policies\Coriqo\Shield
            return "your organisation's device management"
    except OSError:
        return "your organisation's device management"
    return None


def _origin_of(url: str) -> tuple[str, str, int | None]:
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url.strip())
        return u.scheme.lower(), (u.hostname or "").lower(), u.port or {"https": 443, "http": 80}.get(u.scheme.lower())
    except ValueError:
        return "", "", None


def enrol_move_problem(cfg: ShieldConfig, base_url: str) -> str | None:
    """Why Shield's page may not enrol this computer at ``base_url``, or None. A connected computer
    can be enrolled again only where it already reports (a new token after Coriqo stopped accepting
    it); another server needs a Disconnect first, which is refused when an organisation manages it."""
    from byoai.integrations.shield_enrol import read_account_requirement
    from byoai.recorder.enroll import EnrollmentError, load_enrollment_state
    need = read_account_requirement()
    if need.required and need.server_url and _origin_of(base_url) != _origin_of(need.server_url):
        return f"Your organisation requires this computer to connect to {need.server_url}."
    try:
        e = load_enrollment_state(cfg.key_dir)
    except EnrollmentError:
        e = None
    if e is not None and _origin_of(base_url) != _origin_of(e.coriqo_base_url):
        return ("This computer is already connected to Coriqo at another address. Disconnect it first "
                "(Coriqo connection, in the Shield menu).")
    if e is not None and not e.tenant_slug and coriqo_managed_reason(cfg):
        return "This computer's Coriqo connection is managed by your organisation. Ask your IT team to renew it."
    if e is None and (cfg.key_dir / "enrollment.json").exists() and coriqo_managed_reason(cfg):
        return "This computer's Coriqo connection is managed by your organisation and can't be read. Ask your IT team."
    return None


def enrol_token_waiting() -> bool:
    """IT's enrolment token is on this computer, so `byoai-shield enrol` (at login, after a
    random delay) may connect it with nobody signing in."""
    from byoai.integrations import shield_enrol
    try:
        return shield_enrol.read_managed() is not None
    except (shield_enrol.EnrolInputError, OSError):
        return False


def disconnect_coriqo(cfg: ShieldConfig, publisher: Any) -> str:
    """Stop this computer reporting to Coriqo (the person's choice, when IT does not manage
    it). The enrolment file is kept, renamed, never deleted; the record stays on this
    computer. Returns the workspace it was connected to."""
    from byoai.recorder.enroll import ENROLLMENT_FILENAME, EnrollmentError, load_enrollment_state
    with publisher._lock:
        src = cfg.key_dir / ENROLLMENT_FILENAME
        if not src.exists():
            raise ValueError("This computer is not connected to Coriqo.")
        try:
            state = load_enrollment_state(cfg.key_dir)
        except EnrollmentError:
            state = None  # damaged: still the person's to clear, so they can connect again
        src.rename(src.with_name(f"{ENROLLMENT_FILENAME}.disconnected-{int(time.time())}"))
        return (state.tenant_slug if state else "") or ""


def _desktop_base(cfg: ShieldConfig | None = None) -> str:
    """Coriqo's address for the desktop sign-in: the ServerUrl of an organisation that
    requires an account, else BYOAI_CORIQO_URL, else the person's saved address, else the
    default; held to the Mac's list of allowed hosts when its owner set one (as the enrol
    page is)."""
    from byoai.integrations import shield_link_hosts as LH
    from byoai.integrations.shield_connect import (
        ConnectError,
        check_address,
        coriqo_base,
    )
    from byoai.integrations.shield_enrol import read_account_requirement
    base = coriqo_base(data_dir=cfg.key_dir.parent if cfg else None)
    # An organisation that requires an account may run its own Coriqo, and the person
    # can't change the address then: use the one set next to the requirement.
    need = read_account_requirement()
    if need.required and need.server_url:  # over BYOAI_CORIQO_URL too: a person can set that one
        base = check_address(need.server_url)
    # IT's list (set or locked) binds this path as it binds the extension's.
    if LH.managed() and link_host_problem(base):
        raise ConnectError("This computer's administrator has not allowed Shield to connect to "
                           f"{base}. For IT: add its host name to BYOAI_CORIQO_LINK_HOSTS.")
    return base


#: The Coriqo page's own buttons: start the sign-in, and save or reset the address. Shared by
#: the page that asks and the calm one after a skip, so the way back is the same on both.
_CONNECT_JS = ("<script>document.getElementById('go').onclick=async()=>{"
               "document.getElementById('msg').textContent='Opening Coriqo…';"
               "const b=await post('/api/coriqo/connect');if(b&&b.url)location.href=b.url};"
               "const s=document.getElementById('save');if(s){s.onclick=async()=>{"
               "if(await post('/api/coriqo/address',{url:document.getElementById('addr').value}))location.reload()};"
               "document.getElementById('reset').onclick=async()=>{"
               "if(await post('/api/coriqo/address',{url:''}))location.reload()}}</script>")


def _desktop_connector(cfg: ShieldConfig, feed: Any, publisher: Any):
    """The sign-in state for /coriqo/connect, wired to this Shield's key and publisher."""
    import platform

    import httpx

    from byoai import __version__
    from byoai.integrations.shield_connect import ConnectError, Connector
    from byoai.recorder.enroll import EnrollmentError

    def http(method: str, url: str, headers: dict, body: Any) -> tuple[int, Any]:
        try:
            kw = {"json": body} if isinstance(body, dict) else {"content": body} if body is not None else {}
            r = httpx.request(method, url, headers=headers, timeout=15, follow_redirects=False, **kw)
        except httpx.HTTPError as exc:
            raise ConnectError("Couldn't reach Coriqo. Check your connection and try again.") from exc
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None

    def prove(nonce: str | None, tenant: str) -> tuple[str, str | None]:
        # The same checks and bytes as the extension's /api/coriqo/proof (sign_link_proof).
        # An older Coriqo that sends no nonce gets the public key alone, under the same checks.
        out = sign_link_proof(cfg, feed, publisher, nonce, tenant)
        if len(out) == 2:
            raise ConnectError(out[1])
        return out[0], out[2]

    def enrol(base: str, token: str) -> dict:
        from byoai.integrations.shield_publish import WorkspacePinError
        try:
            return publisher.enrol(base, token, keep_existing=True, allowed_tenants=workspace_pin() or None)
        except (WorkspacePinError, EnrollmentError, ValueError) as exc:
            msg = str(exc)
            raise ConnectError("This computer is already connected to Coriqo." if "already enrolled" in msg
                               else "Coriqo did not accept this computer. Try again shortly.") from exc

    return Connector(http=http, prove=prove, enrol=enrol, allowed=workspace_pin,
                     device={"label": platform.node() or "computer", "platform": platform.system(),
                             "version": __version__})


def link_host_problem(base_url: str, env: Mapping[str, str] | None = None, key_dir: Path | None = None) -> str | None:
    """Why the extension may not link this Mac to ``base_url``, or None.

    The sign-in hand-off carries a token to whatever address the caller names,
    and any extension can call it unless one is pinned. So the host must be on
    the Mac's own list (``BYOAI_CORIQO_LINK_HOSTS``, exact host names,
    comma-separated, ``host`` or ``host:port``) over https; ``localhost`` or
    ``127.0.0.1`` with a port may be listed to allow http for development. An
    empty list refuses everything. With ``key_dir``, hosts a person at this computer allowed
    (:mod:`shield_link_hosts`) count too, unless IT owns the list."""
    import os
    from urllib.parse import urlsplit
    env = os.environ if env is None else env
    parts = urlsplit(base_url.strip())
    try:
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return "That is not a valid Coriqo address."
    allowed = {h.strip().lower() for h in env.get("BYOAI_CORIQO_LINK_HOSTS", "").split(",") if h.strip()}
    # An entry is "host" (the scheme's default port only) or "host:port"; a bare host never
    # opens other ports, which may be another service on the same machine.
    key = host if port is None else f"{host}:{port}"
    local = host in ("localhost", "127.0.0.1", "::1")
    if host and key in allowed and (parts.scheme == "https" or (parts.scheme == "http" and local)):
        return None
    if key_dir is not None:
        from byoai.integrations import shield_link_hosts as LH
        k = LH.host_key(base_url)
        if k is not None and LH.is_allowed(key_dir, k, env):
            return None
    return ("This computer's administrator has not allowed Shield to link to that Coriqo address. "
            "For IT: add its host name to BYOAI_CORIQO_LINK_HOSTS and restart Shield.")


# What a browser row may say about which rules fired: known rule names only,
# so the field can never carry text. Request rules, as the proxy records them.
_BROWSER_FLAGS = frozenset(
    [f"{tier}:{rule}" for tier, rules in (("secret", SECRET_RULES), ("pii", PII_RULES),
                                          ("flag", FLAG_RULES))
     for rule, _ in rules] + ["flag:oversize", "flag:unreadable", "flag:too_many_files"])
_BROWSER_VERDICT = re.compile(
    r"observe|redact|block|blocked|redacted\(\d{1,2}\)"
    r"|warned(?:\u2192|->)(?:sent|redacted|cancelled)")
# Names of tools an AI app ran for a reply ("web.run", "python"), as the
# extension reads them from the reply stream. A name, never text.
# What became of an uploaded file, as the extension records it.
_ATTACH_VERDICT = re.compile(
    r"allowed|blocked|cancelled|warned(?:\u2192|->)(?:uploaded|removed)")
# Which layer saw a send or a file: the extension's input gate (before the page
# gets it) or its network wrapper (the backstop).
_STAGES = frozenset({"input", "network"})
_GATE_REASONS = frozenset({"rewrite_failed", "send_retry_needed"})
_SHA256 = re.compile(r"[0-9a-f]{64}")
# A tool call's ledger digest, with or without the ledger's "sha256:" prefix.
_PAYLOAD_HASH = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
_MANDATE_VERDICTS = frozenset({"allowed", "flagged", "blocked", "pending_approval"})
from byoai.integrations.shield_events import HMAC_RE as _NAME_HASH  # noqa: E402

_RULES_VERSION = re.compile(r"[0-9a-f]{12}")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_MIME = re.compile(r"[A-Za-z0-9!#$&^_.+-]{1,60}/[A-Za-z0-9!#$&^_.+-]{1,80}")
_SEND_ID = re.compile(r"[A-Za-z0-9-]{8,64}")


def _tool_join_keys(row: dict) -> dict:
    """What ties a sealed tool row to its step in Coriqo: the ledger's digest of
    the call (a hash, never the call's content) and the device's mandate word.
    A row without them seals exactly as it always did, so an old row replayed
    after an upgrade keeps its seal. A value of the wrong shape is dropped."""
    keys: dict = {}
    digest = row.get("payload_hash")
    if isinstance(digest, str) and _PAYLOAD_HASH.fullmatch(digest):
        keys["payload_hash"] = digest
    verdict = row.get("mandate_verdict")
    if isinstance(verdict, str) and verdict in _MANDATE_VERDICTS:
        keys["mandate_verdict"] = verdict
    return keys


_BROWSER_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}")

#: A site the extension's broad mode spotted (tests/fixtures/coriqo_contract/browser.ai.discovered.json): host-level
#: facts only. Validated strictly and whole: a row with any other field, or any field out of shape, is refused.
BROWSER_DISCOVERED_KIND = "browser.ai.discovered"
_DISCOVERED_FIELDS = ("kind", "domain", "signal", "confidence", "first_seen", "model")
_DISCOVERED_ALLOWED = frozenset({"kind", "v", "domain", "signal", "confidence", "first_seen", "model",
                                 "sent_at", "row_id", "wall_clock"})
_DISCOVERED_HOST = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
_DISCOVERED_SIGNALS = ("request_shape", "stream_shape", "dom")
_ROW_ID = re.compile(r"[A-Za-z0-9-]{8,64}")
_SENT_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,15}Z")


def clean_discovered_row(row: object, *, wall_clock: object = None) -> dict | None:
    """A ``browser.ai.discovered`` row as the ledger keeps it, or ``None``. The host is a bare DNS name of two or more
    labels (no path, port or URL), ``signal`` a non-empty list from a fixed set, ``confidence`` a number from 0 to 1,
    ``first_seen`` epoch milliseconds, and ``model`` (optional) a model id as ``shield_ai_shapes`` reads one."""
    if not isinstance(row, dict) or row.get("kind") != BROWSER_DISCOVERED_KIND or set(row) - _DISCOVERED_ALLOWED:
        return None
    if "v" in row and (type(row["v"]) is not int or row["v"] != 1):
        return None
    domain, signal, conf, first = row.get("domain"), row.get("signal"), row.get("confidence"), row.get("first_seen")
    if not (isinstance(domain, str) and _DISCOVERED_HOST.fullmatch(domain)):
        return None
    if not (isinstance(signal, list) and signal and all(isinstance(x, str) and x in _DISCOVERED_SIGNALS for x in signal)):
        return None
    if not (isinstance(conf, (int, float)) and not isinstance(conf, bool) and math.isfinite(conf) and 0 <= conf <= 1):
        return None
    if not (type(first) is int and 0 <= first < 2**53):
        return None
    model = row.get("model")
    if model is not None and not (isinstance(model, str) and _AI_MODEL.fullmatch(model)):
        return None
    out: dict = {"kind": BROWSER_DISCOVERED_KIND,
                 "wall_clock": wall_clock if isinstance(wall_clock, str) else time.strftime("%Y-%m-%d %H:%M:%S"),
                 "domain": domain, "signal": list(dict.fromkeys(signal)), "confidence": conf, "first_seen": first}
    if model is not None:
        out["model"] = model
    if isinstance(row.get("sent_at"), str) and _SENT_AT.fullmatch(row["sent_at"]):
        out["sent_at"] = row["sent_at"]
    if isinstance(row.get("row_id"), str) and _ROW_ID.fullmatch(row["row_id"]):
        out["row_id"] = row["row_id"]
    return out


def clean_browser_row(row: object) -> dict | None:
    """Keep only the fields a browser row is allowed to carry. Anything else,
    message text included, is dropped before it can reach the ledger."""
    if isinstance(row, dict) and row.get("kind") == BROWSER_DISCOVERED_KIND:
        return clean_discovered_row({k: v for k, v in row.items() if k != "wall_clock"})
    if not isinstance(row, dict) or row.get("kind") not in BROWSER_KINDS:
        return None
    out: dict = {"kind": row["kind"],
                 "wall_clock": time.strftime("%Y-%m-%d %H:%M:%S")}
    app = row.get("app")
    # The relay publishes the host (`location.host`) because only it knows it
    # reliably; the fetch-patch path sends the app tag directly. Map known
    # hosts to apps so every path lands under the right surface.
    app = (_APP_TAG_FOR_HOST.get(app) if isinstance(app, str) else None) or app
    if app in APP_LABEL:
        out["app"] = app
    chars = row.get("chars")
    if isinstance(chars, int) and not isinstance(chars, bool) and 0 <= chars < 10_000_000:
        out["chars"] = chars
    # The model name the page's own request body stated (extension 0.11.4),
    # request rows only; shield_events turns it into envelope `model`.
    # A model must fit the provider the app's host implies (a page claiming another
    # vendor's model is a forgery or a mix-up and is dropped, the row stays "provider
    # only"). The provider itself is never stored on a browser row: it is derived from
    # the app when shown. A ``provider`` the page sends is ignored.
    model = row.get("model")
    if (row["kind"] == "browser.chat.request" and isinstance(model, str)
            and _BROWSER_MODEL.fullmatch(model) and out.get("app") in APP_PROVIDER
            and model_view(APP_PROVIDER.get(out.get("app", "")), model)["identification"]
            == "observed"):
        out["model"] = model
    for key, limit in (("wire", 60), ("sent_at", 40)):
        if isinstance(row.get(key), str):
            out[key] = row[key][:limit]
    # Dedupe key for the extension's retry batches. It's an opaque id —
    # random at the source, carries nothing about the user.
    if isinstance(row.get("row_id"), str) and 8 <= len(row["row_id"]) <= 64:
        out["row_id"] = row["row_id"]
    # Random per send, set in the page: ties a reply row to its request.
    if isinstance(row.get("send_id"), str) and _SEND_ID.fullmatch(row["send_id"]):
        out["send_id"] = row["send_id"]
    # Which layer saw it, and the id the input gate gave the send so its input
    # row and network row can be matched. Only request and attachment rows have them.
    if row["kind"] in ("browser.chat.request", "browser.chat.attachment"):
        stage = row.get("stage")
        if isinstance(stage, str) and stage in _STAGES:
            out["stage"] = stage
        if isinstance(row.get("gate_id"), str) and _SEND_ID.fullmatch(row["gate_id"]):
            out["gate_id"] = row["gate_id"]
        # Why a gate stopped a send that no rule named (the box couldn't be rewritten).
        reason = row.get("reason")
        if isinstance(reason, str) and reason in _GATE_REASONS:
            out["reason"] = reason
    # Set by the extension's page capture (content.js), which runs the same
    # rules before the message leaves the page. Anything not a known rule
    # name is dropped, not the row.
    if isinstance(row.get("flags"), list):
        out["flags"] = list(dict.fromkeys(
            f for f in row["flags"] if isinstance(f, str) and f in _BROWSER_FLAGS))
    if isinstance(row.get("redactions"), list):
        out["redactions"] = sorted({r for r in row["redactions"]
                                    if isinstance(r, str) and r in RULE_REDACT})
    verdict_re = (_ATTACH_VERDICT if row["kind"] == "browser.chat.attachment"
                  else _BROWSER_VERDICT)
    if isinstance(row.get("verdict"), str) and verdict_re.fullmatch(row["verdict"]):
        out["verdict"] = row["verdict"]
    if isinstance(row.get("tools"), list):
        out["tools"] = list(dict.fromkeys(
            t for t in row["tools"] if isinstance(t, str) and _TOOL_NAME.fullmatch(t)))[:12]
    sources = row.get("sources")
    if isinstance(sources, int) and not isinstance(sources, bool) and 0 <= sources <= 1000:
        out["sources"] = sources
    # browser.chat.attachment: that a file was attached, never what it holds.
    if isinstance(row.get("mime"), str) and _MIME.fullmatch(row["mime"]):
        out["mime"] = row["mime"].lower()
    nbytes = row.get("bytes")
    if isinstance(nbytes, int) and not isinstance(nbytes, bool) and 0 <= nbytes < 2**40:
        out["bytes"] = nbytes
    # File evidence: the hash and rule version the page computed, and a keyed
    # hash of the file name. A raw ``name`` is hashed here and then dropped;
    # it never reaches the ledger.
    if isinstance(row.get("sha256"), str) and _SHA256.fullmatch(row["sha256"]):
        out["sha256"] = row["sha256"]
    if isinstance(row.get("name"), str) and row["name"]:
        out["name_hash"] = fingerprint(row["name"][:512])
    elif isinstance(row.get("name_hash"), str) and _NAME_HASH.fullmatch(row["name_hash"]):
        out["name_hash"] = row["name_hash"]
    if isinstance(row.get("scanned"), bool):
        out["scanned"] = row["scanned"]
    # Envelope v2: the keyed hash of a sent message, from /api/browser/hmac
    # (the same fingerprint the desktop proxy writes), so one message seen by
    # both collectors can be matched. Only the hash: a raw text is never kept.
    if (row["kind"] == "browser.chat.request" and isinstance(row.get("text_hmac"), str)
            and _NAME_HASH.fullmatch(row["text_hmac"])):
        out["text_hmac"] = row["text_hmac"]
    # A page can't say "not read" about text: a text type of a size the rules
    # read is always recorded as scanned (and check-file then holds it to that).
    if (row["kind"] == "browser.chat.attachment"
            and mime_text_like(out.get("mime")) and out.get("bytes", MAX_FILE_SCAN + 1) <= MAX_FILE_SCAN):
        out["scanned"] = True
    if (isinstance(row.get("rules_version"), str)
            and _RULES_VERSION.fullmatch(row["rules_version"])):
        out["rules_version"] = row["rules_version"]
    # browser.health.unmatched: a path prefix, trimmed, no query and no body.
    if isinstance(row.get("path"), str):
        out["path"] = re.sub(r"[^A-Za-z0-9/_.:-]", "?", row["path"].split("?", 1)[0])[:60]
    if isinstance(row.get("ok"), bool):
        out["ok"] = row["ok"]
    # browser.health.paused: the person paused checks on one app for this many
    # minutes (0 = resumed early). Nothing else about the pause is kept.
    minutes = row.get("minutes")
    if (row["kind"] == "browser.health.paused" and isinstance(minutes, int)
            and not isinstance(minutes, bool) and 0 <= minutes <= 60):
        out["minutes"] = minutes
    if isinstance(row.get("status"), int) and not isinstance(row.get("status"), bool):
        out["status"] = row["status"]
    # The extension's evidence label (content.js sends observed_requested on a
    # reply with tool names). Only what the envelope schema allows a browser row
    # is kept: observed_requested on a reply that still has tools, observed on
    # any browser row. Anything stronger (verified, inferred, ...) is dropped.
    level = row.get("evidence_level")
    if level == "observed" or (level == "observed_requested"
                               and row["kind"] == "browser.chat.reply" and out.get("tools")):
        out["evidence_level"] = level
    return out


def shared_key_dir_problem(key_dir: Path) -> str | None:
    """Why Shield must not sign with the key in ``key_dir``, or ``None``.

    The agent recorder (``coriqo-mcp``) keeps its ledger next to its key. A key
    folder holding one is the recorder's: Shield signing with it puts one device
    id on two chains, and Coriqo reads every checkpoint from either as a conflict."""
    if (Path(key_dir) / "ledger.db").exists():
        return (f"{key_dir} holds the agent recorder's key and ledger. Shield and the "
                "recorder each need their own key folder: one device id on two records "
                "reads as a conflict in Coriqo. Point Shield at its own folder "
                "(the default is ~/.byoai/shield/keys).")
    return None


class _Server(ThreadingHTTPServer):
    """On Windows SO_REUSEADDR lets another program bind the same port beside Shield; hold it alone."""
    allow_reuse_address = _sys.platform != "win32"

    def server_bind(self) -> None:
        import socket
        if _sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # pyright: ignore[reportAttributeAccessIssue]
        super().server_bind()


def serve(cfg: ShieldConfig, host: str = "127.0.0.1", port: int = DEFAULT_PORT,
          feed: Feed | None = None, netwatch: NetWatch | None = None, hook_sessions: Any = None,
          account_gate: Callable[[], str | None] | None = None) -> None:
    """Run the capture shield (API + static UI) until interrupted.

    ``netwatch`` is the running connection watcher whose state ``/api/network`` reports.
    ``hook_sessions`` is shared with the transcript reader. ``account_gate`` returns None, or
    the message a Claude Code prompt is stopped with (see ``shield_claude_hook``)."""
    from byoai.integrations import shield_claude_hook as claude_hook
    hook_sessions = hook_sessions or claude_hook.HookSessions()
    hook_calls = claude_hook.Calls(_local_secret(cfg.key_dir.parent / claude_hook.KEY_FILE), port)
    problem = shared_key_dir_problem(cfg.key_dir)
    if problem:
        raise SystemExit(f"byoai-shield: {problem}")
    feed = feed or Feed(cfg)
    if cfg.policy_path and cfg.policy_path.exists():
        try:
            disc = json.loads(cfg.policy_path.read_text())
        except ValueError:
            disc = None
        if isinstance(disc, dict) and upgrade_policy(disc) is not disc:
            save_policy(cfg, merge_policy(upgrade_policy(disc)))
            print("policy: upgraded to privacy-first defaults (redact, no stored "
                  "text); app choices kept", flush=True)
    from byoai.integrations.shield_publish import Publisher
    publisher = Publisher(feed.seals, cfg.key_dir, cfg.key_dir.parent,
                          protection=lambda: protection_state(cfg),
                          managed_policy_path=cfg.managed_policy_path,
                          policy=lambda: load_policy(cfg),
                          events=feed.sync_items)
    publisher.start()  # background; sends only when enrolled and due
    # The console SPA's fleet screens read /v1/console/fleet*; here the fleet
    # is this one Mac, and the answers come from the local chain (see
    # byoai.integrations.shield_console for what is knowable on this host).
    from byoai.integrations.shield_console import ShieldConsoleAPI
    console_api = ShieldConsoleAPI(cfg, feed, publisher)
    pruned = scrub_ledger(cfg, scrub_text=False)["deleted"]
    if pruned:
        print(f"retention: deleted {pruned} ledger rows past "
              f"{load_policy(cfg)['retention_days']} days", flush=True)
    feed.scan_initial()

    connector = _desktop_connector(cfg, feed, publisher)

    # Dedupe across the extension's batch retries; shared by all requests.
    browser_dedupe = {"ids": set(), "order": []}
    # Each request runs on its own thread: the row_id check, the ledger write and the dedupe add happen under this
    # lock, so two overlapping sends of one batch cannot both write a row (no network I/O is done while it is held).
    browser_write_lock = threading.Lock()
    # Call times in the last minute. The paired extension's budgets are spent only
    # by authenticated calls; rejects have their own cap, so a page or another
    # extension hammering the endpoints can't use up the real extension's budget.
    hmac_calls: list[float] = []
    pair_calls: list[float] = []
    reject_calls: list[float] = []
    hmac_lock = threading.Lock()
    pair_lock = threading.Lock()

    def _over_budget(calls: list[float], limit: int) -> bool:
        with hmac_lock:
            now = time.monotonic()
            calls[:] = [t for t in calls if now - t < 60.0]
            if len(calls) >= limit:
                return True
            calls.append(now)
            return False

    class Handler(BaseHTTPRequestHandler):
        def end_headers(self) -> None:
            # No page may frame Shield's (a click in a framed page carries Shield's own Origin).
            sent = b"".join(getattr(self, "_headers_buffer", [])).lower()
            for name, value in (("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                                ("Content-Security-Policy", "frame-ancestors 'none'")):
                if f"\r\n{name.lower()}:".encode() not in sent:
                    self.send_header(name, value)
            super().end_headers()

        def _send(self, code, body, ctype="application/json",
                  cache="no-store"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _apps(self) -> dict:
            """Nontechnical-first app discovery: scan /Applications per
            request — cheap, no daemon, no root. Policy ON starts from the
            user's saved form; discovery never widens it silently."""
            import os
            try:
                apps = [q for q in os.listdir("/Applications") if q.endswith(".app")]
            except OSError:
                apps = []
            bundles = {
                "claude": ("Claude.app", "Claude Code.app"),
                "chatgpt": ("ChatGPT.app",),
                "gemini": ("Gemini.app", "Google Gemini.app"),
                "copilot": ("Microsoft Copilot.app", "Copilot.app"),
            }
            return {tag: any(b in apps for b in v) for tag, v in bundles.items()}

        def _coriqo(self) -> dict:
            """Connection and publishing status for Settings, plus the
            marketing link. Nothing secret is stored or returned: the Mac is
            identified by its own key after a one-time enrolment."""
            import os

            from byoai.integrations import shield_connect as sc
            from byoai.integrations.shield_enrol import read_account_requirement
            status = publisher.status()
            required = read_account_requirement().required
            return {**status,
                    # The person chose to carry on without Coriqo: the menu bar app then
                    # offers a quiet Sign in instead of pressing them to connect. Never
                    # when the organisation requires an account.
                    "skipped": not required and sc.skipped_at(cfg.key_dir.parent) is not None,
                    "account_required": required,
                    # The apps give IT's own enrolment time to finish before opening the page.
                    "enrol_token_waiting": required and not status["connected"] and enrol_token_waiting(),
                    "marketing_url": os.environ.get("BYOAI_CORIQO_MARKETING_URL")
                    or "https://coriqo.com"}

        def _api(self):
            from urllib.parse import parse_qs, urlparse
            path = self.path.split("?")[0]
            if path == "/api/feed":
                return feed_page(feed, parse_qs(urlparse(self.path).query))
            if path == "/api/verify":
                return feed.seals.verify_chain()
            if path == "/api/identity":
                # Proof that this is the Shield holding this device's key, not
                # another process that got to the port first. The caller picks
                # the nonce, so a recorded answer can't be replayed.
                nonce = parse_qs(urlparse(self.path).query).get("nonce", [""])[0]
                if not re.fullmatch(r"[0-9a-f]{16,64}", nonce):
                    return None
                key = feed.seals._key
                return {"device_id": key.device_id, "public_key": key.public_key_b64,
                        "sig": key.sign(IDENTITY_PREFIX + nonce.encode())}
            if path == "/api/policy":
                out = {**load_policy(cfg), "covered_apps": list(COVERED_APPS),
                       "input_only_apps": list(INPUT_ONLY_APPS)}
                summary = managed_summary(load_managed_policy(cfg.managed_policy_path))
                pol = publisher.policy_status()
                pol_error = pol.get("error")
                # Coriqo's monitoring seat for this computer: "on", "off"
                # (local-only: nothing is sent, the last managed policy stays),
                # or None when Coriqo never said.
                monitoring = pol.get("monitoring")
                if summary or pol_error or monitoring:
                    out["managed"] = {
                        **(summary or {"by": None, "version": None,
                                       "locked": [], "fetched_at": None}),
                        "error": pol_error,
                        "monitoring": monitoring,
                    }
                level = sync_level(out)
                by = (summary or {}).get("by")
                if by or level != "seal":
                    # Invariant 4: whoever receives activity is always named,
                    # in plain words, and can't be policy-hidden: a level above
                    # seal is disclosed even when no organisation is named.
                    by = by or "Your administrator"
                    out["sharing"] = {
                        "level": level, "by": by,
                        "since": (summary or {}).get("fetched_at"),
                        "words": level_words(level, by),
                    }
                return out
            if path == "/api/privacy":
                return privacy_report(cfg, feed.seals)
            return None

        def _fleet_api(self, path: str) -> None:
            """Read-only fleet console answers for this Mac's chain.

            GET-only and localhost-addressed like every other endpoint here:
            the Host check in request_problem has already run, and a write
            attempt simply has no route to hit."""
            from urllib.parse import parse_qs, urlparse
            code, body = console_api.handle(path, parse_qs(urlparse(self.path).query))
            self._send(code, body)

        def _unprefix(self) -> None:
            """The app calls ``/shield-api/*`` (Vite rewrites it in dev);
            standalone, this server takes the same prefix."""
            if self.path.startswith("/shield-api/"):
                self.path = "/api/" + self.path[len("/shield-api/"):]

        def _spa(self, path: str) -> None:
            """Serve the built console app: a real file under console_static,
            else index.html so client routes like /shield/timeline load."""
            import mimetypes

            from byoai.agent_context_cache import console
            if path == "/":
                self.send_response(302)
                self.send_header("Location", "/shield")
                self.end_headers()
                return
            if not console.assets_available():
                body, ctype = console.missing_build_page(
                    self.headers.get("Accept"), shield=True)
                self._send(503, body.encode(), ctype)
                return
            # The build's asset URLs sit under the console base, /console/.
            rel = path[len("/console"):] if path.startswith("/console/") else path
            asset = console.resolve_asset(rel)
            if asset is not None:
                ctype = mimetypes.guess_type(asset.name)[0] or "application/octet-stream"
                self._send(200, asset.read_bytes(), ctype,
                           console.cache_headers(rel.lstrip("/"))["Cache-Control"])
                return
            # A missing file is a 404, never the app page: HTML served as a
            # stale script fails in the browser with no sign what went missing.
            last = path.rsplit("/", 1)[-1]
            if path.startswith("/console/assets/") or "." in last:
                self._send(404, b'{"error":"not found"}')
                return
            # Client routes: /shield itself, and old /console/<tenant>/shield
            # links, which the app redirects to /shield.
            if path.startswith(("/shield", "/console/")):
                self._send_console_index(console.INDEX_FILE.read_bytes())
                return
            self._send(404, b'{"error":"not found"}')

        def _send_console_index(self, html: bytes) -> None:
            """The console page. Opened by a person (a top-level navigation, not a fetch: the browser sets
            Sec-Fetch-Mode, which no page or extension script can), it carries the per-boot console secret,
            in the page and as an HttpOnly SameSite=Strict cookie, for actions only a person may take."""
            from byoai.integrations import shield_link_hosts as LH
            cookie = None
            if (self.headers.get("Sec-Fetch-Mode") == "navigate" and self.headers.get("Sec-Fetch-Dest") == "document"
                    and self.headers.get("Sec-Fetch-Site") in ("none", "same-origin")):
                tag = f'<meta name="shield-console" content="{LH.console_secret()}">'.encode()
                html = html.replace(b"<head>", b"<head>" + tag, 1)
                cookie = f"shield_console={LH.console_secret()}; HttpOnly; SameSite=Strict; Path=/"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(html)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(html)

        def _refused(self, method: str) -> bool:
            problem = request_problem(method, self.path.split("?")[0], self.headers)
            if problem is None:
                return False
            self._send(403 if "Content-Type" not in problem else 415,
                       json.dumps({"error": problem}).encode())
            return True

        def do_GET(self):  # noqa: N802
            self._unprefix()
            if self._refused("GET"):
                return
            path = self.path.split("?")[0]
            if path.startswith("/v1/console/"):
                self._fleet_api(path)
                return
            api = self._api()
            if path == "/api/apps":
                self._send(200, json.dumps(self._apps()).encode())
                return
            if path == "/api/seen-apps":  # U3.5: read-only, see shield_apps_view
                from urllib.parse import parse_qs, urlparse

                from byoai.integrations.shield_apps_view import apps_view
                qs = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                self._send(200, json.dumps(apps_view(feed.cfg.ledger, qs)).encode())
                return
            if path == "/api/network":  # what is connected to AI services now, see shield_netwatch
                self._send(200, json.dumps(netwatch.status() if netwatch else {
                    "state": "off", "checked_at": None, "every_s": None, "current": []}).encode())
                return
            if path == "/api/coriqo":
                self._send(200, json.dumps(self._coriqo()).encode())
                return
            if path == "/api/coriqo/link-hosts":
                self._console_link_hosts()
                return
            if path in ("/api/feed", "/api/verify", "/api/policy",
                        "/api/privacy") or (path == "/api/identity" and api):
                self._send(200, json.dumps(api).encode())
                return
            if path.startswith("/api/receipt/"):
                rc = feed.seals.receipt(path.rsplit("/", 1)[-1])
                self._send(200 if rc else 404,
                           (json.dumps(rc, indent=1, default=str).encode() if rc
                            else b'{"error":"unknown seal"}'))
                return
            if path in ("/coriqo/connect", "/coriqo/callback", "/coriqo/connect/choose"):
                self._desktop_connect(path)
                return
            if path.startswith("/api/"):
                self._send(404, b'{"error":"not found"}')
                return
            self._spa(path)

        def do_POST(self):  # noqa: N802
            self._unprefix()
            if self._refused("POST"):
                return
            if self.path.split("?")[0] == "/api/browser":
                self._browser_ingest()
                return
            if self.path.split("?")[0] == claude_hook.PATH:
                self._agent_hook()
                return
            if self.path.split("?")[0] == "/api/browser/hmac":
                self._browser_hmac()
                return
            if self.path.split("?")[0] == "/api/browser/pair":
                self._browser_pair()
                return
            if self.path.split("?")[0] == "/api/coriqo/connect":
                self._desktop_start()
                return
            if self.path.split("?")[0] == "/api/coriqo/address":
                self._coriqo_address()
                return
            if self.path.split("?")[0] == "/api/coriqo/skip":
                self._coriqo_skip()
                return
            if self.path.split("?")[0] == "/api/coriqo/disconnect":
                self._coriqo_disconnect()
                return
            if self.path.split("?")[0] == "/api/coriqo/enrol":
                self._enrol()
                return
            if self.path.split("?")[0] == "/api/coriqo/link":
                self._enrol(link=True)
                return
            if self.path.split("?")[0] == "/api/coriqo/proof":
                self._link_proof()
                return
            if self.path.split("?")[0] == "/api/coriqo/link-host":
                self._link_host_state()
                return
            if self.path.split("?")[0] == "/api/coriqo/link-hosts/decide":
                self._console_link_host_decide()
                return
            if self.path.split("?")[0] == "/api/publish":
                self._publish_now()
                return
            if self.path.split("?")[0] == "/api/privacy/scrub":
                result = scrub_ledger(cfg)
                feed.resync()
                self._send(200, json.dumps(
                    {**result, **privacy_report(cfg, feed.seals)}).encode())
                return
            if self.path.split("?")[0] != "/api/policy":
                self._send(404, b'{"error":"not found"}')
                return
            policy = load_policy(cfg)
            payload = self._read_json(1024 * 1024)
            if payload is None:
                return
            if not isinstance(payload, dict):
                self._send(400, b'{"error":"expected a JSON object"}')
                return
            managed = load_managed_policy(cfg.managed_policy_path)
            if managed:
                mdoc = managed["envelope"]["document"]
                if mdoc.get("policy") is not None:
                    locked = set(mdoc.get("locked") or [])
                    touched = {k for k in payload if k != "acknowledge"}
                    if touched & locked:
                        by = mdoc.get("managed_by") or "your admin"
                        self._send(409, json.dumps({"error": f"Set by {by}"}).encode())
                        return
            try:
                policy = apply_policy_update(policy, payload)
            except ValueError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
                return
            save_policy(cfg, policy)
            self._send(200, json.dumps(
                {**policy, "covered_apps": list(COVERED_APPS),
                 "input_only_apps": list(INPUT_ONLY_APPS)}).encode())

        def _agent_hook(self) -> None:
            """One Claude Code hook call (``byoai-shield hook claude-code``)."""
            message = self._read_json(claude_hook.MAX_SEALED)
            if message is None:
                return
            opened = hook_calls.open(message)
            if opened is None or not isinstance(opened[0], dict):
                self._send(403, b'{"error":"Only this user\'s Shield hook command can use this."}')
                return
            payload, nonce, age = opened
            started = time.monotonic() - age  # from when the hook asked: it may have given up by now
            port = payload.get("proxy_port")
            alive = read_proxy_alive(cfg.ledger) if isinstance(port, int) else None
            try:
                answer = claude_hook.handle_event(
                    payload, load_policy(cfg), sessions=hook_sessions, account_gate=account_gate,
                    write=lambda r: append_row(cfg.ledger, r), started=started,
                    proxied=alive is not None and alive.get("port") == port)
            except Exception:  # noqa: BLE001 - the command lets Claude Code go on; no traceback with a prompt in it
                self._send(500, b'{"error":"could not check this"}')
                return
            self._send(200, hook_calls.answer(nonce, answer))
            feed.poll()  # seal now, after the answer: Claude Code is waiting for it

        def _browser_ingest(self) -> None:
            """Rows from the browser extension: same ledger, same seal chain,
            same privacy-first stance as the desktop proxy. The extension was
            told the endpoint at install; an unconfigured one is not an error
            here — it is recorded, subject to the same policy as everything
            else."""
            payload = self._read_json(8 * 1024 * 1024)
            if payload is None:
                return
            rows = payload.get("rows") if isinstance(payload, dict) else None
            if not isinstance(rows, list) or not rows:
                self._send(400, b'{"error":"expected {rows: [...]}"}')
                return
            policy = load_policy(cfg)
            accepted = 0
            skipped: dict[str, int] = {}
            # The row_id of every spotted-site row in this request that is in the record (written and sealed now, or
            # a retried row_id written earlier): the extension marks a sighting reported only when it is named here.
            discovered_kept: list[str] = []
            write_failed = False
            with browser_write_lock:
                for row in rows[:200]:
                    clean = clean_browser_row(row)
                    if clean is None:
                        continue
                    discovered = clean["kind"] == BROWSER_DISCOVERED_KIND
                    # Not a chat app's row. Broad mode is admin-only: Shield keeps these only when its own policy says
                    # discovery_mode "broad", whatever the extension was told. Checked before the row_id dedupe, so a
                    # skipped row never enters it (a retry of it is skipped again, not taken for kept).
                    if discovered and policy.get("discovery_mode") != "broad":
                        skipped[BROWSER_DISCOVERED_KIND] = skipped.get(BROWSER_DISCOVERED_KIND, 0) + 1
                        continue
                    # The extension retries its batch after network trouble; a
                    # row sealed twice reads as two chats. row_id (a uuid from
                    # the extension) is the dedupe key, kept for the last 1000 —
                    # far beyond any retry window the extension has.
                    rid = clean.get("row_id")
                    if rid and rid in browser_dedupe["ids"]:
                        if discovered and rid not in discovered_kept:
                            discovered_kept.append(rid)  # written when it first came
                        continue
                    if not discovered and not policy["apps"].get(clean.get("app") or "claude"):
                        continue
                    try:
                        append_row(cfg.ledger, clean)
                    except OSError:
                        # Not written: its row_id stays out of the dedupe set, so the extension's retry writes it then.
                        write_failed = True
                        break
                    # Only a row that is on disk counts as seen: a retry of it is a duplicate from here on.
                    if rid:
                        browser_dedupe["ids"].add(rid)
                        browser_dedupe["order"].append(rid)
                        if len(browser_dedupe["order"]) > 1000:
                            for old in browser_dedupe["order"][:-500]:
                                browser_dedupe["ids"].discard(old)
                            del browser_dedupe["order"][:-500]
                    accepted += 1
                    if discovered and rid and rid not in discovered_kept:
                        discovered_kept.append(rid)
            # Seal now, not on the watcher's next tick: the gap between "a row
            # is on disk" and "a row is sealed" is where an edit costs nothing.
            # poll() is locked, so this can't race the watcher into sealing a
            # row twice.
            if accepted:
                feed.poll()
            if write_failed:
                # The whole batch is retried; the rows already written are duplicates then, the rest are written.
                self._send(503, b'{"error":"could not write the record"}')
                return
            # New keys only: an older extension reads the same accepted / sealed_total as before.
            reply: dict = {"accepted": accepted, "sealed_total": feed.seals.total,
                           "discovered_kept": discovered_kept}
            if skipped:
                reply["skipped"] = skipped
            self._send(200, json.dumps(reply).encode())

        def _read_json(self, cap: int):
            """The JSON body, or None after answering 400. Content-Length must be a plain
            non-negative integer no larger than ``cap``; exactly that many bytes are read,
            under a socket timeout, so a short or slow body can't hold the thread."""
            raw_len = (self.headers.get("Content-Length") or "").strip()
            if not (raw_len.isascii() and raw_len.isdigit()) or int(raw_len) > cap:
                self._browser_reject(400, b'{"error":"bad Content-Length"}')
                return None
            n = int(raw_len)
            try:
                self.connection.settimeout(5.0)
                data = self.rfile.read(n) if n else b""
            except OSError:
                self._browser_reject(400, b'{"error":"body not received"}')
                return None
            if len(data) != n:
                self._browser_reject(400, b'{"error":"body not received"}')
                return None
            try:
                out = _json_depth.loads(data or b"{}")
            except Exception:  # not JSON, or nested past the depth cap
                out = None
            if out is None:  # a bare null too: no route takes one
                self._browser_reject(400, b'{"error":"invalid json"}')
            return out

        def _browser_reject(self, code: int, body: bytes) -> None:
            if _over_budget(reject_calls, BROWSER_REJECTS_PER_MINUTE):
                code, body = 429, b'{"error":"too many requests"}'
            self._send(code, body)

        def _browser_pair(self) -> None:
            """Issue the extension's pairing secret (extension origin only).

            The first extension origin to pair is pinned. After that, another origin
            is refused, and the pinned one gets a new secret only by presenting its
            current one; a lost secret needs `byoai-shield unpair-browser`. The reply
            is signed with the device key over the extension's nonce, so the extension
            can check it came from the Shield it pinned. Only a hash is stored."""
            origin = (self.headers.get("Origin") or "").strip().rstrip("/")
            payload = self._read_json(1024)
            if payload is None:
                return
            nonce = payload.get("nonce") if isinstance(payload, dict) else None
            if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{16,64}", nonce):
                self._browser_reject(400, b'{"error":"expected {nonce: hex}"}')
                return
            with pair_lock:  # check and write as one step, so two first pairings can't both win
                rec = browser_pair_record(cfg)
                if rec is None and not browser_may_pair_on_sight(
                        cfg, origin, self.headers.get(NATIVE_TICKET_HEADER)):
                    if _official_or_pinned(origin):
                        # Claims the official (or admin-pinned) address but brought no valid
                        # ticket. Never listed for approval: that address is exactly what a
                        # rogue extension would copy. The real one gets its ticket from the
                        # native host.
                        self._browser_reject(403, json.dumps({
                            "error": "Shield's browser helper did not confirm this extension. "
                                     "Run: byoai-shield install-native-host, then reopen the "
                                     "browser."}).encode())
                        return
                    # Not an extension Shield knows: it waits for the user, and gets no secret.
                    note_pending_browser(cfg, origin)
                    self._browser_reject(202, json.dumps({
                        "pending": True,
                        "error": "waiting for approval: run byoai-shield approve-browser"}).encode())
                    return
                if rec is not None:
                    if origin != rec["origin"]:
                        self._browser_reject(403, b'{"error":"another extension is paired"}')
                        return
                    if not browser_pair_ok(cfg, origin, self.headers.get(BROWSER_PAIR_HEADER)):
                        self._browser_reject(
                            403, b'{"error":"already paired: run byoai-shield unpair-browser"}')
                        return
                if _over_budget(pair_calls, BROWSER_PAIR_PER_MINUTE):
                    self._send(429, b'{"error":"too many requests"}')
                    return
                secret = issue_browser_pair(cfg, origin)
            key = feed.seals._key
            sig = key.sign(BROWSER_PAIR_PREFIX + nonce.encode() + b"\n" + secret.encode())
            self._send(200, json.dumps({"secret": secret, "public_key": key.public_key_b64,
                                        "sig": sig}).encode())

        def _link_host_gate(self, base_url: str, workspace: str | None) -> bool:
            """May the extension link to ``base_url``? Allowed: True. Otherwise answers and returns False:
            a host IT has not listed on a managed computer is refused naming the setting; on any other
            computer it becomes a request waiting for a person here (202, state pending or denied)."""
            from byoai.integrations import shield_link_hosts as LH
            problem = link_host_problem(base_url, key_dir=cfg.key_dir)
            if problem is None:
                return True
            if LH.managed() or LH.host_key(base_url) is None:
                st = LH.state(cfg.key_dir, base_url)
                self._send(403, json.dumps({"error": problem, **st}).encode())
                return False
            st, _new = LH.request(cfg.key_dir, base_url, workspace)
            if st["state"] == "refused":
                self._send(429, json.dumps(st).encode())
                return False
            if st["state"] == "pending":
                LH.notify(cfg.key_dir)  # shows the oldest request not yet shown, when no dialog is open
            self._send(202, json.dumps(st).encode())
            return False

        def _link_host_state(self) -> None:
            """The paired extension asks where a waiting host stands (it retries the link once allowed).
            A POST, so the browser always sends the extension's Origin."""
            from byoai.integrations import shield_link_hosts as LH
            payload = self._read_json(4096)
            if payload is None:
                return
            if not self._paired_caller():
                return
            base = payload.get("base_url") if isinstance(payload, dict) else None
            out = LH.state(cfg.key_dir, base if isinstance(base, str) else "")
            # Whether this computer is already enrolled, so the extension (its storage emptied by a reload or a
            # reinstall) shows it as connected instead of offering to connect it again. No secret: names only.
            out["enrolled"] = self._enrolled_summary()
            self._send(200, json.dumps(out).encode())

        def _enrolled_summary(self) -> dict | None:
            """Workspace and device id of this computer's Coriqo enrolment, or None when it is not enrolled.
            An unreadable enrolment counts as enrolled (the same safe side the link refusal takes)."""
            from byoai.recorder.enroll import EnrollmentError, load_enrollment_state
            try:
                e = load_enrollment_state(cfg.key_dir)
            except EnrollmentError:
                return {"workspace": None, "device_id": None}
            if e is None:
                return None
            return {"workspace": e.tenant_slug, "device_id": e.device_id}

        def _console_link_hosts(self) -> None:
            from byoai.integrations import shield_link_hosts as LH
            self._send(200, json.dumps({"managed": LH.managed(), "setting": LH.SETTING,
                                        "pending": LH.pending(cfg.key_dir),
                                        "allowed": LH.allowed_hosts(cfg.key_dir)}).encode())

        def _console_secret_ok(self) -> bool:
            """A console action sent from Shield's own page: the per-boot secret in the header and in the
            HttpOnly SameSite=Strict cookie, Host 127.0.0.1:<port> or localhost:<port>, and Origin exactly
            http://<Host> (never empty, never an extension).

            Threat model. A process running as this user is out of scope: it can already write
            ``coriqo_link_hosts.json`` directly, and it can forge Sec-Fetch-* to read the secret. The threats are
            web pages and browser extensions. Browsers forbid their scripts to set Origin, Cookie and Sec-Fetch-*,
            but an extension with declarativeNetRequest ``modifyHeaders`` can rewrite them, so these checks are
            not enough on their own for Allow: :meth:`_console_link_host_decide` also needs a person to confirm
            in the macOS dialog that names the host."""
            import hmac as _hmac
            import re as _re
            from http.cookies import SimpleCookie

            from byoai.integrations import shield_link_hosts as LH
            want = LH.console_secret()
            origin = (self.headers.get("Origin") or "").strip()
            host = (self.headers.get("Host") or "").strip().lower()
            got = self.headers.get("X-Shield-Console") or ""
            jar = SimpleCookie()
            try:
                jar.load(self.headers.get("Cookie") or "")
            except Exception:
                jar = SimpleCookie()
            cookie = jar["shield_console"].value if "shield_console" in jar else ""
            host_ok = _re.fullmatch(r"(127\.0\.0\.1|localhost):\d{1,5}", host) is not None
            if (not host_ok or origin != f"http://{host}" or origin.startswith(EXTENSION_SCHEMES)
                    or not _hmac.compare_digest(got.encode(), want.encode())
                    or not _hmac.compare_digest(cookie.encode(), want.encode())):
                self._send(403, b'{"error":"This can only be done on Shield\'s own page on this computer."}')
                return False
            return True

        def _console_link_host_decide(self) -> None:
            from byoai.integrations import shield_link_hosts as LH
            if not self._console_secret_ok():
                return
            payload = self._read_json(4096)
            if payload is None:
                return
            if not isinstance(payload, dict):
                self._send(400, b'{"error":"invalid json"}')
                return
            host, decision = payload.get("host"), payload.get("decision")
            if LH.managed():
                self._send(409, json.dumps({"error": f"Set by IT ({LH.SETTING})."}).encode())
                return
            if decision == "allow" and isinstance(host, str):
                # Allow takes effect only when a person confirms the OS dialog naming the host.
                verdict = LH.confirm_allow(cfg.key_dir, host)
                if verdict != "allowed":
                    code = 404 if verdict == "not_waiting" else 403 if verdict == "declined" else 409
                    self._send(code, json.dumps({"error": LH.CONFIRM_MESSAGES[verdict].format(host=host)}).encode())
                    return
            elif decision == "remove" and isinstance(host, str):
                LH.remove_allowed(cfg.key_dir, host)
            elif decision != "deny" or not isinstance(host, str) or not LH.deny(cfg.key_dir, host, by="console"):
                self._send(404, b'{"error":"That address is not waiting."}')
                return
            self._console_link_hosts()

        def _paired_caller(self) -> bool:
            """True for the paired extension presenting its current secret; otherwise
            answers 403 and returns False."""
            origin = (self.headers.get("Origin") or "").strip().rstrip("/")
            if browser_pair_ok(cfg, origin, self.headers.get(BROWSER_PAIR_HEADER)):
                return True
            self._browser_reject(403, json.dumps({"error": "This browser extension is not paired with Shield. "
                                                  "Open the Shield extension's popup and try again."}).encode())
            return False

        def _desktop_start(self) -> None:
            """Start Shield's own Coriqo sign-in: only from Shield's page (a JSON POST with
            this Shield's Origin, which request_problem requires). Answers {url} to open."""
            from byoai.integrations import shield_connect as sc
            from byoai.integrations.shield_enrol import read_account_requirement
            if publisher.enrolment() is not None:
                self._send(409, b'{"error":"This computer is already connected to Coriqo."}')
                return
            if read_account_requirement().required and (cfg.key_dir / "enrollment.json").exists():
                # A damaged enrolment: it would refuse this sign-in, and Disconnect is IT's, so
                # the person would have no way to do what is required. Set it aside (kept, renamed).
                disconnect_coriqo(cfg, publisher)
            try:
                port = int(self.server.server_address[1])  # type: ignore[index]  # an (host, port) pair here
                url = connector.start(port, _desktop_base(cfg))
            except sc.ConnectError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
                return
            # Pressing Sign in undoes an earlier Skip: the last deliberate choice is the one
            # the page and the menu bar app show, whether or not this sign-in is finished.
            sc.set_skipped(cfg.key_dir.parent, False)
            self._send(200, json.dumps({"url": url}).encode())

        def _connect_page(self, show) -> None:
            """Shield's one page for Coriqo: connect (with the address it will use), or, once
            connected, which workspace and a Disconnect button. Every action on it is a JSON
            POST from this page, which Shield refuses from any other site, and the page itself
            refuses to be framed: so only the person, here, can act."""
            import html

            from byoai.integrations import shield_connect as sc
            from byoai.integrations.shield_enrol import read_account_requirement
            js = ("<script>async function post(p,b){const m=document.getElementById('msg');"
                  "try{const r=await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},"
                  "body:JSON.stringify(b||{})});const j=await r.json().catch(()=>({}));"
                  "if(!r.ok){m.textContent=j.error||'Try again.';return null}return j}"
                  "catch(e){m.textContent='Shield did not answer. Try again.';return null}}</script>")
            managed = coriqo_managed_reason(cfg)
            enrolled = publisher.enrolment()
            if enrolled is not None:
                ws = html.escape(sc.workspace_label(str(enrolled.tenant_slug or "")))
                where = html.escape(str(enrolled.coriqo_base_url or ""))
                body = (f"<p>This computer is connected to <b>{ws}</b>. Shield sends its sealed "
                        "record there.</p>"
                        f'<div class="addr"><span>Coriqo address</span><code>{where}</code></div>')
                if managed:
                    body += f"<p>This connection is managed by {html.escape(managed)}, so it can't be changed here.</p>"
                else:
                    body += ("<p>Disconnecting stops Shield sending to this workspace. The record stays on this "
                             "computer, and you can connect again.</p>"
                             '<div class="actions"><button id="dc" class="btn secondary">Disconnect from Coriqo'
                             '</button></div><p id="msg"></p>'
                             + js + "<script>document.getElementById('dc').onclick=async()=>{"
                             "if(!confirm('Disconnect this computer from Coriqo?'))return;"
                             "if(await post('/api/coriqo/disconnect'))location.reload()}</script>")
                show(200, "Connected to Coriqo", body, "ok")
                return
            try:
                base = _desktop_base(cfg)
            except sc.ConnectError as exc:
                base, problem = None, str(exc)
            else:
                problem = None
            source = sc.address_source(data_dir=cfg.key_dir.parent)
            host = html.escape((base or sc.DEFAULT_BASE).split("://", 1)[1])
            change = ""
            if source != "environment" and not managed:
                change = ('<details><summary>Change address</summary><p>For testing, or a '
                          'private Coriqo. Most people never change this.</p><input id="addr" aria-label="Coriqo '
                          'address" value="' + html.escape(base or "") + '" placeholder="https://app.coriqo.io">'
                          '<div class="actions"><button id="save" class="btn secondary">Save address</button>'
                          '<button id="reset" class="btn secondary">Use app.coriqo.io</button></div></details>')
            # The person already chose to carry on without Coriqo: say what is true of Shield
            # here, and leave the way back without pressing for it. Same promise as the
            # extension's popup after its Skip ("Shield works fully without it").
            required = read_account_requirement().required
            if not required and sc.skipped_at(cfg.key_dir.parent) is not None:
                observe = str(load_policy(cfg).get("mode") or "") == "observe"
                doing = ("It records what you send to AI apps on this Mac, and seals the record here."
                         if observe else
                         "It checks what you send to AI apps on this Mac for secrets and personal "
                         "details, and seals the record here.")
                body = ("<p><b>Not signed in. Shield works fully without it.</b></p>"
                        f"<p>{doing} Nothing leaves this Mac while you are not connected.</p>"
                        "<p>You can close this tab. To connect later, open <b>Coriqo Shield</b> in the "
                        "menu bar and choose <b>Connect to Coriqo</b>.</p>"
                        f'<div class="addr"><span>Coriqo address</span><code>{host}</code></div>{change}'
                        + (f"<p>{html.escape(problem)}</p>" if problem else "")
                        + '<div class="actions"><button id="go" class="btn secondary">Sign in to Coriqo'
                        '</button></div><p id="msg"></p>' + js + _CONNECT_JS)
                show(200, "Not connected to Coriqo", body, "ok")
                return
            if required:
                lead = "<p><b>Your organisation requires this computer to be connected to Coriqo.</b></p>"
                below = ('<p class="fine">Until you connect, some AI tools on this computer may not accept your '
                         "prompts. Shield keeps its record on this computer either way.</p>")
                skip_js = ""
            else:
                lead = ""
                below = ('<div class="quiet"><button id="skip" class="btn secondary">Skip for now</button>'
                         "<p class=\"fine\">Shield keeps checking and sealing on this Mac either way. You can "
                         "connect later from the Coriqo Shield menu.</p></div>")
                skip_js = ("<script>document.getElementById('skip').onclick=async()=>{"
                           "if(await post('/api/coriqo/skip',{on:true}))location.reload()}</script>")
            body = (lead + "<p>Sign in to Coriqo to link this computer to your workspace. Shield then sends its "
                    f'sealed record there.</p><div class="addr"><span>Coriqo address</span><code>{host}</code>'
                    f"</div>{change}"
                    + (f"<p>{html.escape(problem)}</p>" if problem else "")
                    + '<div class="actions"><button id="go" class="btn">Sign in to Coriqo</button></div>' + below
                    + '<p id="msg"></p>' + js + _CONNECT_JS + skip_js)
            show(200, "Connect to Coriqo", body)

        def _coriqo_address(self) -> None:
            """Save the person's Coriqo address (own page only; not when IT manages it)."""
            from byoai.integrations import shield_connect as sc
            payload = self._read_json(2048)
            if payload is None:
                return
            if sc.address_source() == "environment" or coriqo_managed_reason(cfg):
                self._send(403, b'{"error":"Your IT team manages this computer\'s Coriqo address."}')
                return
            url = payload.get("url") if isinstance(payload, dict) else None
            if url is not None and not isinstance(url, str):
                self._send(400, b'{"error":"expected {url: text}"}')
                return
            try:
                if url and url.strip():
                    clean = sc.check_address(url)
                    # The Mac owner's list of allowed hosts binds a saved address too.
                    from byoai.integrations import shield_link_hosts as _LH
                    if _LH.managed() and link_host_problem(clean):
                        raise sc.ConnectError("This computer's administrator has not allowed that Coriqo address "
                                              "(BYOAI_CORIQO_LINK_HOSTS).")
                now = sc.save_address(cfg.key_dir.parent, url)
            except sc.ConnectError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
                return
            self._send(200, json.dumps({"url": now}).encode())

        def _coriqo_skip(self) -> None:
            """Remember that the person chose to carry on without Coriqo, or forget it
            ({on: true|false}; own page only). Nothing is sent anywhere, no token is kept and
            no enrolment is touched: it only decides whether this page and the menu bar app
            ask again. IT's own enrolment is unaffected and may still connect this Mac.
            Refused while the organisation requires an account."""
            from byoai.integrations import shield_connect as sc
            from byoai.integrations.shield_enrol import read_account_requirement
            payload = self._read_json(1024)
            if payload is None:
                return
            if read_account_requirement().required:
                self._send(403, b'{"error":"Your organisation requires this computer to be connected to Coriqo."}')
                return
            on = payload.get("on") if isinstance(payload, dict) else None
            if not isinstance(on, bool):
                self._send(400, b'{"error":"expected {on: true|false}"}')
                return
            sc.set_skipped(cfg.key_dir.parent, on)
            self._send(200, json.dumps({"skipped": on}).encode())

        def _coriqo_disconnect(self) -> None:
            """Disconnect from Coriqo (own page only; never when IT manages the connection)."""
            payload = self._read_json(1024)
            if payload is None:
                return
            reason = coriqo_managed_reason(cfg)
            if reason:
                self._send(403, json.dumps({"error": f"This connection is managed by {reason}."}).encode())
                return
            try:
                was = disconnect_coriqo(cfg, publisher)
            except ValueError as exc:
                self._send(409, json.dumps({"error": str(exc)}).encode())
                return
            self._send(200, json.dumps({"disconnected": was}).encode())

        def _desktop_connect(self, path: str) -> None:
            """Connect this computer by signing in to Coriqo (shield_connect): start,
            Coriqo's callback, and the workspace choice. HTML pages for a person."""
            import html
            from urllib.parse import parse_qs, urlencode, urlparse

            from byoai.integrations import shield_connect as sc
            qs = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

            def show(code: int, title: str, body: str, tone: str | None = None,
                     footer: str | None = None) -> None:
                # Never inside another site's frame: a click on these pages is the person's choice.
                data = sc.page(title, body, tone, footer)
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            try:
                if path == "/coriqo/connect":
                    self._connect_page(show)
                    return
                if path == "/coriqo/callback":
                    out = connector.callback(qs)
                else:
                    out = {"done": connector.choose(qs.get("choice"), qs.get("tenant"))}
            except sc.ConnectError as exc:
                show(400, "Not connected", f"<p>{html.escape(str(exc))}</p>"
                     '<div class="actions"><a class="btn" href="/coriqo/connect">Try again</a></div>', "err")
                return
            if "choose" in out:
                links = "".join(
                    f'<a class="ws" href="/coriqo/connect/choose?{urlencode({"choice": out["choice"], "tenant": t})}">'
                    f"{html.escape(sc.workspace_label(t))}</a>" for t in out["choose"])
                show(200, "Choose a workspace", f"<p>Your account belongs to more than one. "
                     f"Connect this computer to:</p>{links}")
                return
            st = out["done"]
            show(200, "Connected to Coriqo", f"<p>This computer is connected to "
                 f"<b>{html.escape(sc.workspace_label(str(st.get('tenant') or '')))}</b>. "
                 "Shield sends its sealed record there from now on.</p>"
                 "<p>You can close this tab and carry on in the Shield app or your browser extension.</p>",
                 "ok", "Nothing else to do here.")

        def _browser_hmac(self) -> None:
            """Keyed hash of one message for the paired extension. The proxy's own
            fingerprint, so the key never leaves Shield. The text is hashed in memory
            and dropped: never logged, stored or echoed."""
            # Only the extension that paired with this Shield (its origin plus the
            # secret issued at pairing). No pairing, no hashing: the text is not read.
            origin = (self.headers.get("Origin") or "").strip().rstrip("/")
            paired = browser_pair_ok(cfg, origin, self.headers.get(BROWSER_PAIR_HEADER))
            if paired is None:
                self._browser_reject(403, b'{"error":"no extension is paired"}')
                return
            if not paired:
                self._browser_reject(403, b'{"error":"not the paired extension"}')
                return
            if _over_budget(hmac_calls, BROWSER_HMAC_PER_MINUTE):
                self._send(429, b'{"error":"too many requests"}')
                return
            payload = self._read_json(BROWSER_HMAC_MAX_BYTES)
            if payload is None:
                return
            text = payload.get("text") if isinstance(payload, dict) else None
            if not isinstance(text, str) or not text:
                self._send(400, b'{"error":"expected {text: ...}"}')
                return
            self._send(200, json.dumps({"text_hmac": fingerprint(text)}).encode())

        def _link_proof(self) -> None:
            """Sign Coriqo's one-time nonce with this device's key, so Coriqo can tell the key
            is held by this Shield. Extension origin only (same gate as /api/coriqo/link),
            only before this computer is enrolled, never for a workspace outside the pin, and
            only these exact bytes (see LINK_PROOF_PREFIX)."""
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            if not 0 <= n <= 4096:
                self._send(400, b'{"error":"invalid length"}')
                return
            try:
                payload = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                payload = None
            if not isinstance(payload, dict):
                self._send(400, b'{"error":"invalid json"}')
                return
            nonce, tenant = payload.get("nonce"), payload.get("tenant_slug")
            if not (isinstance(nonce, str) and _PROOF_NONCE.fullmatch(nonce)
                    and isinstance(tenant, str) and _PROOF_TENANT.fullmatch(tenant)):
                self._send(400, b'{"error":"bad nonce or workspace"}')
                return
            # Only the extension this Shield paired with (its secret, not just its Origin).
            if not self._paired_caller():
                return
            # Same trust gate as the link route: only for a Coriqo server this Mac was told to trust,
            # so a nonce from some other server never gets this Mac's key to sign it.
            if not self._link_host_gate(str(payload.get("base_url") or ""), tenant):
                return
            out = sign_link_proof(cfg, feed, publisher, nonce, tenant)
            if len(out) == 2:
                self._send(out[0], json.dumps({"error": out[1]}).encode())
                return
            self._send(200, json.dumps({"public_key_hex": out[1], "signature": out[2]}).encode())

        def _enrol(self, link: bool = False) -> None:
            """One-time setup: exchange a Coriqo enrolment token for this
            Mac's device identity. The token is used once and not kept.

            ``link`` is the browser extension's sign-in hand-off: the token
            was minted for the signed-in user, and the server it names must be
            one this Mac was told to trust (see :func:`link_host_problem`)."""
            from byoai.integrations.shield_publish import WorkspacePinError
            from byoai.recorder.enroll import EnrollmentError
            payload = self._read_json(64 * 1024)
            if payload is None:
                return
            if not isinstance(payload, dict):
                self._send(400, b'{"error":"invalid json"}')
                return
            # The extension route: only the extension this Shield paired with (its secret).
            if link and not self._paired_caller():
                return
            # The extension route always needs the list; the UI/script route keeps working
            # for any https Coriqo unless the Mac's owner set the list, which then binds it too.
            if link:
                ws = payload.get("tenant_slug")
                if not self._link_host_gate(str(payload.get("base_url") or ""), ws if isinstance(ws, str) else None):
                    return
            elif _os.environ.get("BYOAI_CORIQO_LINK_HOSTS", "").strip():
                problem = link_host_problem(str(payload.get("base_url") or ""))
                if problem:
                    self._send(403, json.dumps({"error": problem}).encode())
                    return
            pin = workspace_pin()
            if not link:
                refusal = enrol_move_problem(cfg, str(payload.get("base_url") or ""))
                if refusal:
                    self._send(403, json.dumps({"error": refusal}).encode())
                    return
                current = (self._enrolled_summary() or {}).get("workspace")
                # A new token may renew this connection, not move it to another workspace.
                if current and (not pin or current.lower() in [p.lower() for p in pin]):
                    pin = [current]
            try:
                status = publisher.enrol(str(payload.get("base_url") or ""),
                                         str(payload.get("token") or ""), keep_existing=link,
                                         allowed_tenants=pin or None)
            except WorkspacePinError as exc:
                self._send(403, json.dumps({"error": str(exc)}).encode())
                return
            except ValueError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
                return
            except EnrollmentError as exc:
                msg = str(exc)
                if link and "already enrolled" in msg:
                    # Changing who this Mac reports to is not the extension's call: it goes
                    # through Shield's own page or `byoai-shield enrol --force`.
                    self._send(409, json.dumps({"error": "This Mac is already connected to Coriqo. "
                                                "Change it from Shield's settings or with byoai-shield enrol --force.",
                                                "state": "enrolled", "enrolled": self._enrolled_summary()}).encode())
                    return
                if "already enrolled" in msg or "HTTP 409" in msg:
                    hint = ("This Mac is already connected to Coriqo with its current key, "
                            "so it doesn't need a new token. The token hasn't been used.")
                elif "rejected" in msg:
                    hint = ("Coriqo didn't accept that token. It may be used, expired "
                            "or revoked; ask your Coriqo admin for a new one.")
                else:
                    hint = "Couldn't reach Coriqo at that address. Check it and try again."
                self._send(400, json.dumps({"error": hint}).encode())
                return
            self._send(200, json.dumps(status).encode())

        def _publish_now(self) -> None:
            """"Send now": publish the current seal immediately. Failures are
            recorded in the status (and retried on their own), not raised."""
            try:
                status = publisher.publish_now()
            except ValueError as exc:
                self._send(409, json.dumps({"error": str(exc)}).encode())
                return
            except Exception:  # noqa: BLE001 - always answer, never drop the request
                self._send(500, json.dumps({
                    "error": "Couldn't send right now. Shield will try again on its own."
                }).encode())
                return
            self._send(200, json.dumps(status).encode())

        def log_message(self, format, *args):  # per-request rlog silenced; names match BaseHTTPRequestHandler
            return

    harden_files(cfg.ledger, cfg.seal_path, cfg.policy_path)
    try:
        server = _Server((host, port), Handler)
        hook_calls.start()
    except OSError as exc:
        # Never slide to another port: the extension and bookmarks look for
        # Shield at one address, and a silent move would hide it from them.
        raise SystemExit(
            f"Shield cannot listen on {host}:{port} ({exc.strerror}). Something "
            f"else is using that port. Set BYOAI_SHIELD_PORT (or --port) to a "
            f"free one and enter the same address in the extension popup.") from exc
    print(f"Coriqo Shield → http://{host}:{port}/shield", flush=True)
    from byoai.agent_context_cache import console as _console
    stale = _console.stale_reason()
    if stale:
        print(f"WARNING: {stale}", flush=True)
    print(f"seal chain: {feed.seals.height} entries, root "
          f"{(feed.seals.root_hex() or '')[:10]}", flush=True)
    print(f"device: {feed.seals._key.device_id}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def default_paths(ledger: str | Path) -> ShieldConfig:
    ledger = Path(ledger)
    return ShieldConfig(
        ledger=ledger,
        seal_path=ledger.parent / "sealchain.json",
        key_dir=DATA_DIR / "keys",
        policy_path=ledger.parent / "policy.json",
        sig_every=1, max_interactions=MAX_INTERACTIONS,
        rekor_url=_rekor_url_from_env(),
    )


def _rekor_url_from_env() -> str | None:
    from byoai.integrations.shield_rekor import rekor_url_from_env
    return rekor_url_from_env()


def run_approve_browser(argv: list[str], out=None, cfg: ShieldConfig | None = None) -> int:
    """CLI for approving a waiting browser extension. No origin lists and approves
    nothing; an origin must be given exactly as listed; --clear empties the list."""
    import argparse
    out = out or _sys.stdout
    ap = argparse.ArgumentParser(prog="byoai-shield approve-browser")
    ap.add_argument("origin", nargs="?",
                    help="the full address shown in the list, e.g. chrome-extension://<id>")
    ap.add_argument("--clear", action="store_true", help="empty the waiting list")
    ap.add_argument("--ledger", default=str(DATA_DIR / "captures.jsonl"))
    args = ap.parse_args(argv)
    cfg = cfg or default_paths(args.ledger)
    if args.clear:
        print(f"Cleared {clear_pending_browsers(cfg)} waiting extension(s).", file=out)
        return 0
    waiting = pending_browsers(cfg)
    if not args.origin:
        if not waiting:
            print("No browser extension is waiting for approval.", file=out)
            return 0
        print("Waiting to pair (requests expire after 15 minutes). Compare the address with the one\n"
              "the extension shows on its welcome page or popup, then run:\n"
              "  byoai-shield approve-browser <address>", file=out)
        for e in waiting:
            tag = "  [official]" if e["official"] else ""
            print(f"  {e['origin']}{tag}", file=out)
        return 0
    print(f"Approving {args.origin} ...", file=out)
    origin = approve_browser(cfg, args.origin)
    if not origin:
        print(f"{args.origin} is not waiting for approval (use the full address as listed); "
              "nothing approved.", file=out)
        return 1
    print(f"Approved {origin}. It pairs the next time it connects.", file=out)
    return 0


def main() -> None:  # console-script entrypoint: byoai-shield
    import argparse

    if len(_sys.argv) > 1 and _sys.argv[1] == "enrol":
        # `byoai-shield enrol ...`: set this Mac up from a managed token, then exit.
        from byoai.integrations import shield_enrol
        raise SystemExit(shield_enrol.run_enrol(_sys.argv[2:]))

    if len(_sys.argv) > 1 and _sys.argv[1] == "doctor":
        # `byoai-shield doctor [--json]`: what is wrong with this computer's Shield, and the fix.
        from byoai.integrations import shield_doctor
        raise SystemExit(shield_doctor.main(_sys.argv[2:]))

    if len(_sys.argv) > 1 and _sys.argv[1] == "link-host":
        # `byoai-shield link-host [allow|deny <host>]`: the Coriqo addresses waiting for this person.
        from byoai.integrations import shield_link_hosts
        raise SystemExit(shield_link_hosts.run_cli(_sys.argv[2:], default_paths(str(DATA_DIR / "captures.jsonl")).key_dir))

    if len(_sys.argv) > 1 and _sys.argv[1] == "approve-browser":
        # `byoai-shield approve-browser`: list the extensions waiting to pair.
        # `byoai-shield approve-browser <extension-id>`: approve exactly that one.
        raise SystemExit(run_approve_browser(_sys.argv[2:]))

    if len(_sys.argv) > 1 and _sys.argv[1] == "install-native-host":
        # `byoai-shield install-native-host [--uninstall]`: register (or remove) the native
        # messaging host the official extension uses to prove itself when it pairs.
        from byoai.integrations import shield_native
        raise SystemExit(shield_native.run_install(_sys.argv[2:]))

    if len(_sys.argv) > 1 and _sys.argv[1] == "unpair-browser":
        # `byoai-shield unpair-browser [ledger]`: forget the paired browser extension,
        # so the next one to pair (after a reinstall, say) is accepted. Then exit.
        ledger = _sys.argv[2] if len(_sys.argv) > 2 else str(DATA_DIR / "captures.jsonl")
        done = unpair_browser(default_paths(ledger))
        print("Browser extension unpaired." if done else "No browser extension was paired.")
        raise SystemExit(0)

    if len(_sys.argv) > 1 and _sys.argv[1] == "capture":
        # `byoai-shield capture [--stop|--restore]`: run the capture proxy (and on
        # Windows point this user's apps at it), or stop it and put settings back.
        from byoai.integrations import shield_capture
        raise SystemExit(shield_capture.run_capture(_sys.argv[2:]))

    if len(_sys.argv) > 1 and _sys.argv[1] == "discover":
        # `byoai-shield discover`: read-only list of AI tooling on this computer, then exit.
        from byoai.integrations import shield_discover
        raise SystemExit(shield_discover.run_discover(_sys.argv[2:]))

    ap = argparse.ArgumentParser(prog="byoai-shield", description=__doc__)
    ap.add_argument("ledger", nargs="?",
                    default=str(DATA_DIR / "captures.jsonl"),
                    help="path to captures.jsonl (default: ~/.byoai/shield/captures.jsonl)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--daemonize-watch", action="store_true", default=True)
    ap.add_argument("--install-login-item", action="store_true",
                    help="start Shield when you log in (macOS), then exit")
    ap.add_argument("--remove-login-item", action="store_true",
                    help="stop starting Shield at login (macOS), then exit")
    args = ap.parse_args()
    # A bare word is a mistyped or newer command, not a ledger path: say so
    # rather than starting a second service that fails on the port.
    if "/" not in args.ledger and "\\" not in args.ledger and "." not in args.ledger \
            and not Path(args.ledger).exists():
        ap.error(f"unknown command {args.ledger!r}. Commands: enrol, doctor, link-host, "
                 "approve-browser, install-native-host, unpair-browser, capture, discover, hook. "
                 "An older Shield may not have this command yet.")
    from byoai.integrations.shield_launcher import log_output_without_console
    log_output_without_console(DATA_DIR)
    if args.install_login_item or args.remove_login_item:
        from byoai.integrations import shield_login
        raise SystemExit(shield_login.run(
            install=args.install_login_item, ledger=args.ledger, port=args.port))
    cfg = default_paths(args.ledger)
    # One Shield per record: two that start together would both seal what is waiting, and the record
    # would look changed. A moment's wait lets one that is being replaced finish.
    from byoai.integrations.shield_capture import hold_lock
    lock_path = cfg.seal_path.with_name(cfg.seal_path.stem + ".lock")
    for _ in range(20):
        lock = hold_lock(lock_path)
        if lock is not None:
            break
        time.sleep(0.25)
    else:
        raise SystemExit("byoai-shield: Shield is already running for this record.")
    feed = Feed(cfg)

    def _watcher():
        while True:
            try:
                feed.poll()
            except Exception:
                pass
            time.sleep(1.5)

    import threading
    threading.Thread(target=_watcher, daemon=True).start()
    # Register the native messaging host for this user's Chromium browsers, so the official
    # extension can prove itself when it first pairs (nothing to set up by hand). Best effort:
    # a failure only means the extension waits for `byoai-shield approve-browser`.
    try:
        from byoai.integrations import shield_native
        if not shield_native.opted_out():
            shield_native.install()
    except (OSError, SystemExit) as exc:
        print(f"note: browser extension helper not registered ({exc}); "
              "run `byoai-shield install-native-host`", file=_sys.stderr)
    from byoai.integrations.shield_netwatch import NetWatch
    netwatch = NetWatch(cfg.ledger, lambda: load_policy(cfg).get("discovery_mode") != "off")
    netwatch.start()
    # Claude Code sessions whose hooks don't reach Shield are read from its own session files.
    from byoai.integrations import shield_claude_hook, shield_claude_transcripts
    from byoai.integrations.shield_account_gate import account_gate
    hook_sessions = shield_claude_hook.HookSessions()
    shield_claude_transcripts.start(cfg.ledger, lambda: load_policy(cfg), hook_sessions)
    serve(cfg, host=args.host, port=args.port, feed=feed, netwatch=netwatch,
          hook_sessions=hook_sessions, account_gate=lambda: account_gate(cfg, args.port))


if __name__ == "__main__":
    main()

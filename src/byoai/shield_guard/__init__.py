"""Shield's rules as a plain function, for chat apps that are not the browser.

``check(body)`` runs the same rules, actions and file logic as the Shield
extension and desktop proxy over a chat request body and says what to do:
``allow``, ``warn``, ``redact`` or ``block``. It does no I/O and imports no web
framework; the gateway in ``byoai-cache`` and :mod:`byoai.shield_guard.fastapi`
are thin callers.

A decision never carries matched text: only rule names, labels, lengths and
keyed fingerprints. In a server there is nobody to ask, so a ``warn`` hit blocks
unless the caller passes ``on_warn="redact"`` (and even then a hit that has no
placeholder blocks).
"""

from __future__ import annotations

import base64
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from byoai import _json_depth
from byoai.integrations import shield as _shield
from byoai.integrations import shield_blocked_apps as _blocked
from byoai.integrations import shield_scope_records as _scope

__all__ = ["Decision", "RawResult", "check", "check_raw", "decode_body", "blocked_payload", "load_policy_from", "BLOCKED_TYPE"]

BLOCKED_TYPE = "coriqo_shield_blocked"
_ORDER = ("allow", "warn", "redact", "block")


@dataclass
class Decision:
    action: str  # allow | warn | redact | block
    rules: list[str] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)
    body: Any = None  # the body to forward (redacted when action == "redact")
    files: list[dict] = field(default_factory=list)
    chars: int = 0
    text_hmac: str | None = None
    rules_version: str = _shield.RULES_VERSION
    #: What is kept for this app and the decision it was made under (``keep_text``, ``retention_days`` and, for an
    #: app with a signed records decision, ``scope`` and ``set_by``). Never text: a caller that writes a record
    #: stores these values with it and keeps text only when ``keep_text`` is true.
    records: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"records": self.records, "action": self.action, "rules": self.rules, "labels": self.labels,
                "body": self.body, "files": self.files, "chars": self.chars,
                "text_hmac": self.text_hmac, "rules_version": self.rules_version}


def load_policy_from(path: str | Path | None, managed_path: str | Path | None = None) -> dict:
    """Shield's policy file (same format the extension and desktop app use);
    a missing or unreadable file gives the privacy-first defaults. The signed
    managed policy (``managed_path``, default: the one this computer's Shield
    keeps) is laid over it for the keys it locks, so a firm's ``register_apps``,
    ``mode`` and ``apps`` apply here as they do in the extension."""
    return _shield.load_effective_policy(Path(path).expanduser() if path else None,
                                         Path(managed_path).expanduser() if managed_path else None)


def file_sig(path: str | Path | None) -> tuple:
    """``(path, mtime_ns, size)`` of a file, ``(path, None, None)`` when it can't be read: equal signatures mean
    the file need not be read again."""
    if not path:
        return (None, None, None)
    p = Path(path).expanduser()
    try:
        st = p.stat()
        return (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(p), None, None)


def load_effective_policy(path: str | Path | None, managed: str | Path | None = None) -> dict:
    """The policy file's contents with, when ``managed`` names a managed-policy file, its signed locked keys applied
    (the same merge the desktop app uses, so a firm's rules arrive the same way)."""
    if not managed:
        return load_policy_from(path)
    cfg = _shield.ShieldConfig(ledger=Path("."), seal_path=Path("."), key_dir=Path("."),
                               policy_path=Path(path).expanduser() if path else None,
                               managed_policy_path=Path(managed).expanduser())
    return _shield.load_policy(cfg)


def _labels(rules: list[str], policy: dict | None = None) -> list[str]:
    return list(dict.fromkeys(_shield.label_of(r, policy) for r in rules))


def _file_input(f: Any) -> tuple[str | None, str | None, bytes]:
    if isinstance(f, dict):
        return f.get("name"), f.get("mime"), bytes(f.get("data") or b"")
    name, mime, data = f
    return name, mime, bytes(data)


def _text_of(body: Any) -> str:
    return _shield.all_message_text(body) if isinstance(body, (dict, list)) else str(body)


def _rules_left(text: str, policy: dict) -> list[str]:
    """Rules in ``text`` whose action still is redact or stricter."""
    act, rules = _shield.evaluate(text, policy)
    return rules if act != "log" else []


_B64_KEYS = ("data", "file_data")
_B64 = re.compile(r"[A-Za-z0-9+/\-_\s]+={0,2}")
MAX_DECODED = 5 * 1024 * 1024


def _leaves(node, skipped=False, key=""):
    """Every string in a JSON value as ``(text, skipped, key)``: keys too, and
    including the id-like and base64 fields Shield's own walk leaves out
    (``skipped`` marks those)."""
    if isinstance(node, str):
        yield node, skipped, key
    elif isinstance(node, list):
        for x in node:
            yield from _leaves(x, skipped, key)
    elif isinstance(node, dict):
        binary = node.get("type") == "base64" or "mimeType" in node or "mime_type" in node
        for k, v in node.items():
            yield str(k), True, "key"
            skip = skipped or _shield._idish(k) or (binary and str(k).lower() == "data")
            yield from _leaves(v, skip, str(k).lower())


def _decoded(text: str, key: str) -> str | None:
    """Text inside a base64 string (a ``data`` / ``file_data`` value, or any
    ``data:...;base64,`` URL) when it decodes to valid UTF-8 up to 5 MB."""
    if "base64," in text[:200]:
        text = text.split("base64,", 1)[1]
    elif key not in _B64_KEYS:
        return None
    if len(text) < 16 or len(text) > MAX_DECODED * 4 // 3 + 8 or not _B64.fullmatch(text):
        return None
    t = "".join(text.split()).replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(t + "=" * (-len(t) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def _sweep(body: Any, policy: dict) -> tuple[list[str], list[str]]:
    """(secret rules that still apply, pii rules in skipped fields).

    The main decision reads the message fields; this reads everything else too,
    so a key under ``id``, ``metadata.user_id``, a document ``data`` field or a
    base64 payload cannot carry one past it. A secret anywhere counts unless the
    policy sets that rule to ``log``; personal details in skipped fields are
    only reported (OpenAI's ``user`` often holds an email)."""
    secrets: list[str] = []
    pii: list[str] = []
    for text, skipped, key in _leaves(body):
        views = [(text, skipped)]
        inner = _decoded(text, key)
        if inner is not None:
            views.append((inner, True))
        for t, sk in views:
            for tier, rule, _ in _shield.flags_for(t, replies=False):
                if tier == "secret" and _shield.action_for(rule, policy) != "log":
                    secrets.append(rule)
                elif tier == "pii" and sk:
                    pii.append(rule)
    return list(dict.fromkeys(secrets)), list(dict.fromkeys(pii))


def check(body: dict | list | str, *, policy: dict | None = None,
          files: list | None = None, on_warn: str = "block",
          key_path: Path | None = None, app: str | None = None) -> Decision:
    """Decide what to do with a chat request.

    ``body`` is a parsed JSON body (every message-like string is read, not only
    the last turn; secrets are also looked for in every other string, key and
    base64 ``data`` field) or a JSON string; any other string is plain text.
    ``files`` is a list of ``(name, mime, bytes)`` or ``{"name","mime","data"}``.
    ``key_path`` picks the fingerprint key (default: Shield's own).
    ``app`` (a Shield app name such as ``"claude"``) applies that app's per-app
    ``files`` policy to ``files``; without it only the file content rules apply.

    A blocked decision carries no body (``body`` is ``None``).
    """
    policy = policy if policy is not None else _shield.default_policy()
    if on_warn not in ("block", "redact"):
        raise ValueError("on_warn must be 'block' or 'redact'")
    if isinstance(body, str):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, (dict, list)):
                body = parsed
        except ValueError:
            pass
    text = _text_of(body)
    key = key_path or _shield.FINGERPRINT_KEY
    act, rules = _shield.evaluate(text, policy)
    # An app on the firm's register (signed register_apps) is warned about or stopped whatever the text holds.
    act, rules = _shield.apply_register(act, rules, policy, app)
    action = {"log": "allow"}.get(act, act)
    # An administrator's block (signed policy ``blocked_apps``): stopped in any mode, whatever the text holds.
    blocked = _blocked.is_blocked(policy, app)
    if blocked:
        action, rules = "block", rules + [_blocked.RULE]

    # Files: never rewritten, so a warn or block on one stops the request.
    facts = []
    file_stop = False
    for f in files or []:
        name, mime, data = _file_input(f)
        info = _shield.inspect_file(name, mime, data, app, policy, key_path=key)
        facts.append(info)
        if info["action"] in ("warn", "block"):
            file_stop = True
            rules = rules + [x.split(":", 1)[1] for x in info["flags"]]

    out_body = body
    if action == "warn":
        action = "redact" if on_warn == "redact" else "block"
    if action == "redact":
        if isinstance(body, (dict, list)):
            wrapped = {"b": body}
            raw, _hit = _shield.redact_json_body(json.dumps(wrapped, ensure_ascii=False), policy)
            out_body = json.loads(raw)["b"]
        else:
            out_body, _hit = _shield.redact_with_rules(text, policy)
        # Fail closed: anything a rewrite can't remove (no placeholder) stops the send.
        if _rules_left(_text_of(out_body), policy):
            action = "block"
    # What is left (or was never read by the main pass) must hold no secret.
    secrets, pii = _sweep(out_body, policy)
    if secrets:
        action = "block"
        rules = rules + secrets
    rules = rules + pii
    if file_stop or blocked:
        action = "block"
    if action == "block":
        out_body = None
    rules = list(dict.fromkeys(rules))
    return Decision(
        action=action, rules=rules, labels=_labels(rules, policy), body=out_body, files=facts,
        chars=len(text), text_hmac=_shield.fingerprint(text, key) if text else None,
        records=_scope.stamp(_shield.records_for(policy, app)))


_UNREADABLE = "unreadable"
MAX_RAW = 32 * 1024 * 1024


def decode_body(raw: bytes, content_encoding: str | None) -> bytes:
    """Undo gzip/deflate (ValueError for anything else or a bad body)."""
    return _decode_encoding(raw, content_encoding or "")


def _decode_encoding(raw: bytes, enc: str) -> bytes:
    """Undo a Content-Encoding we can read (gzip, deflate); anything else is
    refused. Bounded, so a compressed bomb cannot exhaust memory."""
    encs = [e.strip() for e in enc.lower().split(",") if e.strip() and e.strip() != "identity"]
    for e in reversed(encs):
        if e not in ("gzip", "x-gzip", "deflate"):
            raise ValueError(f"unsupported content-encoding {e}")
        try:
            d = zlib.decompressobj(31 if "gzip" in e else zlib.MAX_WBITS)
            try:
                out = d.decompress(raw, MAX_RAW + 1)
            except zlib.error:
                if e != "deflate":
                    raise
                d = zlib.decompressobj(-zlib.MAX_WBITS)  # raw deflate
                out = d.decompress(raw, MAX_RAW + 1)
        except zlib.error as exc:
            raise ValueError("bad compressed body") from exc
        if len(out) > MAX_RAW or d.unconsumed_tail:
            raise ValueError("body too large")
        raw = out
    return raw


def _pairs(dropped: list):
    def hook(pairs):
        out: dict = {}
        for k, v in pairs:
            if k in out:
                dropped.append(out[k])  # a repeated key: the earlier value still gets read
            out[k] = v
        return out
    return hook


class RawResult(NamedTuple):
    decoded: bytes           # the body with any gzip/deflate undone (b"" if unreadable)
    decision: Decision
    rewritten: bytes | None  # JSON to send instead of the original, when redacted or re-keyed


def _text_secrets(raw: bytes, policy: dict, key: Path | None, app: str | None = None) -> Decision:
    """A body that is not JSON (multipart, binary, plain text): only the secret
    rules read it, as text, and it is never rewritten."""
    texts = [raw.decode("utf-8", "replace"), raw.decode("latin-1")]
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        texts.append(raw.decode("utf-16", "replace"))
    rules: list[str] = []
    pii: list[str] = []
    for t in texts:
        for tier, rule, _ in _shield.flags_for(t, replies=False):
            if tier == "secret" and _shield.action_for(rule, policy) != "log":
                rules.append(rule)
            elif tier == "pii":
                pii.append(rule)
    rules = list(dict.fromkeys(rules))
    # A firm rule reads this text too. It is never rewritten, so a firm rule that warns, redacts or blocks stops it.
    firm = [r for r in _shield.evaluate(texts[0], policy)[1] if r.startswith("firm:")]
    stop = bool(rules) or any(_shield.action_for(r, policy) != "log" for r in firm)
    # An app on the firm's register stops this body too, whatever it holds.
    registered = _shield.apply_register("log", [], policy, app)[0] != "log"
    every = list(dict.fromkeys(rules + pii + firm + (["register_app"] if registered else [])))
    stop = stop or registered
    if _blocked.is_blocked(policy, app):  # an administrator's block stops a body of any kind
        every = list(dict.fromkeys(every + [_blocked.RULE]))
        stop = True
    return Decision(
        action="block" if stop else "allow", rules=every, labels=_labels(every, policy),
        body=None, chars=len(texts[0]),
        text_hmac=_shield.fingerprint(texts[0], key or _shield.FINGERPRINT_KEY) if raw else None,
        records=_scope.stamp(_shield.records_for(policy, app)))


_JSON_START = re.compile(r"[ \t\r\n\ufeff]*[\[{]")


def _looks_like_json(raw: bytes) -> bool:
    """Does the body start like a JSON array or object (after a BOM and any
    amount of whitespace, as a JSON parser allows)? Only called on the rare
    too-deep path; the body is already capped by ``MAX_RAW``."""
    try:
        text = bytes(raw).decode(json.detect_encoding(raw), "ignore")
    except LookupError:
        return False
    return _JSON_START.match(text) is not None


def check_raw(raw: bytes, content_encoding: str | None = None, *,
              policy: dict | None = None, on_warn: str = "block",
              key_path: Path | None = None, app: str | None = None) -> RawResult:
    """``check`` for a request body as it came off the wire.

    Undoes gzip/deflate, reads JSON (every repeated key too) and returns a
    :class:`RawResult`. ``decoded`` is the readable body; ``rewritten`` is the
    JSON to send instead when the decision redacted something or a key was
    repeated (the caller then drops ``Content-Encoding`` and re-sizes). A body
    that cannot be decoded, or JSON nested deeper than
    ``_json_depth.MAX_JSON_DEPTH``, blocks. A body that is not JSON is scanned for
    secrets as text and never rewritten."""
    policy = policy if policy is not None else _shield.default_policy()

    def stop():
        return RawResult(b"", Decision(action="block", rules=[_UNREADABLE],
                                       labels=_labels([_UNREADABLE])), None)
    if len(raw) > MAX_RAW:
        return stop()
    try:
        raw = _decode_encoding(raw, content_encoding or "")
    except ValueError:
        return stop()
    dropped: list = []
    try:
        parsed = _json_depth.loads(raw, object_pairs_hook=_pairs(dropped))
    except (_json_depth.JsonTooDeep, RecursionError):
        # JSON too deep to walk: as text it could only be checked for secrets,
        # and its personal details would go out unredacted, so it blocks. Plain
        # text or multipart that merely holds many brackets is read as text.
        if _looks_like_json(raw):
            return stop()
        parsed = None
    except ValueError:
        parsed = None
    if not isinstance(parsed, (dict, list)):
        return RawResult(raw, _text_secrets(raw, policy, key_path, app), None)
    target = {"body": parsed, "repeated": dropped} if dropped else parsed
    d = check(target, policy=policy, on_warn=on_warn, key_path=key_path, app=app)
    if dropped and d.body is not None:
        d.body = d.body["body"]
    rewritten = None
    if d.body is not None and (d.action == "redact" or dropped):
        rewritten = json.dumps(d.body, ensure_ascii=False).encode()
    return RawResult(raw, d, rewritten)


def blocked_payload(decision: Decision, shape: str = "openai") -> dict:
    """The JSON error for a blocked request, in the provider's own shape.
    Names rule labels only, never the matched text."""
    if _blocked.RULE in decision.rules:
        message = "Shield stopped this request: your workspace administrator blocked this app."
        return _payload(message, decision, shape)
    held = [lab for lab in decision.labels if lab != _shield.label_of("register_app")]
    what = ", ".join(held) or ("" if "register_app" in decision.rules else "sensitive data")
    if "register_app" in decision.rules:
        message = "Shield stopped this request: your firm's AI tool register restricts this app" + (
            f", and it contains {what}." if what else ".")
    else:
        message = f"Shield stopped this request: it contains {what}."
    return _payload(message, decision, shape)


def _payload(message: str, decision: Decision, shape: str) -> dict:
    if shape == "anthropic":
        return {"type": "error", "error": {
            "type": BLOCKED_TYPE, "message": message,
            "rules": decision.rules, "labels": decision.labels}}
    return {"error": {"message": message, "type": BLOCKED_TYPE, "code": "shield_blocked",
                      "rules": decision.rules, "labels": decision.labels}}

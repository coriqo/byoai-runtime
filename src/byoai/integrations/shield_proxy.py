"""Coriqo Shield capture proxy — a mitmproxy addon, privacy-first.

It sits between an AI chat app and its API on this Mac and, per request,
looks at every string in the message body and applies the policy's per-tier
``actions`` (defaults: secret block, pii redact, flag log):

* ``block`` -- the send is refused locally with a 403 and never leaves;
* ``redact`` -- secrets and personal details are replaced with numbered
  placeholders ([EMAIL_1]) before the send goes out;
* ``warn`` -- a third-party app has no place for a "send anyway?" prompt, so
  this behaves as ``redact``, and the row says ``action="warn"`` so the Shield
  UI can tell the person;
* ``log`` -- recorded only.

The master ``mode`` still applies: ``observe`` turns every action into ``log``.

What it writes to the ledger is **what happened, not what was said**: the
app, the verdict, which rules fired, the message length and a keyed
fingerprint (:func:`byoai.integrations.shield.fingerprint`). A redacted
preview is written only when the admin turned on ``keep_text``. The same
applies to replies.

Rules, redaction and policy come from :mod:`byoai.integrations.shield`, so
the proxy and the shield UI can't disagree about what a rule is.

    mitmdump --listen-port 8080 -s examples/desktop_proxy_capture.py
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sys
import time
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

from byoai.integrations.shield import (
    _MIME,
    COVERED_APPS,
    action_for,
    all_message_text,
    append_row,
    apply_register,
    evaluate,
    flag_of,
    flags_for,
    inspect_file,
    inspect_text,
    label_of,
    load_effective_policy,
    message_text,
    proxy_alive_path,
    records_for,
    redact_json_body,
    register_for,
)
from byoai.integrations.shield_ai_shapes import MAX_BODY_BYTES, detect_shape

# Host -> (app, wire format). A pattern is an exact host, or ``*.example.com``
# for any subdomain (matched on a dot boundary, so "evil-openai.com.attacker"
# is neither). ``verified`` is True where the format has been checked against
# real traffic; the newer entries are written from the provider's public API
# docs and their fixtures in tests/fixtures/proxy/ are not live captures.
# ``pinned`` marks a host whose TLS can't be inspected.
HOSTS: tuple[dict, ...] = (
    {"host": "claude.ai", "app": "claude", "format": "claude_web", "verified": True},
    {"host": "*.claude.ai", "app": "claude", "format": "claude_web", "verified": True},
    {"host": "anthropic.com", "app": "claude", "format": "anthropic", "verified": True},
    {"host": "*.anthropic.com", "app": "claude", "format": "anthropic", "verified": True},
    {"host": "chatgpt.com", "app": "chatgpt", "format": "chatgpt_web", "verified": True},
    {"host": "*.chatgpt.com", "app": "chatgpt", "format": "chatgpt_web", "verified": True},
    {"host": "chat.openai.com", "app": "chatgpt", "format": "chatgpt_web", "verified": True},
    {"host": "openai.com", "app": "chatgpt", "format": "openai", "verified": True},
    {"host": "*.openai.com", "app": "chatgpt", "format": "openai", "verified": True},
    # ChatGPT's file storage: the pre-signed PUT of the file itself (observed live).
    {"host": "*.oaiusercontent.com", "app": "chatgpt", "format": "upload", "verified": True},
    {"host": "gemini.google.com", "app": "gemini", "format": "batch_rpc", "verified": True},
    {"host": "copilot.microsoft.com", "app": "copilot", "format": "websocket", "verified": True},
    # verified: False - fixture from public API docs, not a live capture.
    {"host": "*.githubcopilot.com", "app": "github_copilot", "format": "openai", "verified": False},  # verified: False
    {"host": "api.mistral.ai", "app": "mistral", "format": "openai", "verified": False},  # verified: False
    {"host": "api.deepseek.com", "app": "deepseek", "format": "openai", "verified": False},  # verified: False
    {"host": "api.groq.com", "app": "groq", "format": "openai", "verified": False},  # verified: False
    {"host": "openrouter.ai", "app": "openrouter", "format": "openai", "verified": False},  # verified: False
    {"host": "api.together.xyz", "app": "together", "format": "openai", "verified": False},  # verified: False
    {"host": "generativelanguage.googleapis.com", "app": "gemini_api", "format": "gemini",
     "verified": False},  # verified: False
    # Azure OpenAI: one host per resource, so only these exact suffixes (never a
    # bare azure.com), exactly one label deep (one_label), as the model catalog
    # matches them. The body is the OpenAI chat shape. Foundry's /models/...
    # routes can serve non-OpenAI models, so their rows keep provider unknown.
    {"host": "*.openai.azure.com", "app": "azure_openai", "format": "openai", "verified": False,
     "one_label": True},  # verified: False
    {"host": "*.cognitiveservices.azure.com", "app": "azure_openai", "format": "openai",
     "verified": False, "one_label": True},  # verified: False
    {"host": "*.services.ai.azure.com", "app": "azure_openai", "format": "openai",
     "verified": False, "one_label": True},  # verified: False
)
# Seen but never inspected: pinned certificates or binary protocols, or a
# proprietary format nobody has captured. One meta row per host, no bodies.
NOT_COVERED: tuple[dict, ...] = (
    {"host": "api2.cursor.sh", "reason": "pinned or binary protocol"},
    {"host": "*.cursor.sh", "reason": "pinned or binary protocol"},
    {"host": "*.codeium.com", "reason": "pinned or binary protocol"},
    {"host": "*.windsurf.com", "reason": "pinned or binary protocol"},
    {"host": "www.perplexity.ai", "reason": "proprietary format, not captured"},
)

# The model-API wire formats whose rows carry provider, model and tool requests.
SIGNATURE_PATHS = (
    re.compile(r"/v1/messages"),
    re.compile(r"/chat/completions$"),
    re.compile(r"/v1/responses"),
    re.compile(r":(?:stream)?[gG]enerateContent$"),
)
_DISCOVERED_MAX = 500  # unknown hosts remembered at once (oldest dropped past this)

# Paths that ARE the product: the user's chat going out, the model's reply
# coming back, and MCP tool traffic on the chat wire.
INTERESTING = (
    re.compile(r"/chat_conversations/.+/completion"),   # claude.ai chat send
    re.compile(r"/api/organizations/[^/]+/mcp(?:/|$)"),  # MCP aggregation endpoints
    re.compile(r"/backend-api/(f/)?conversation$"),     # chatgpt.com chat send
    *SIGNATURE_PATHS,                                   # model-API wire formats
)
# A blocked app still answers reads (a page load) so its page can open and say why. A write passes only on one of
# these exact routes, with one of these methods: whole-path, no further segments, nothing else. Not MEANS, which is a
# set of unanchored search patterns.
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
EXEMPT_WRITES = (
    (re.compile(r"^/(?:api/)?auth/(?:callback|signin|signout|session|csrf)$"), frozenset({"POST"})),
    (re.compile(r"^/(?:api/)?(?:login|logout)$"), frozenset({"POST"})),
    (re.compile(r"^/oauth/(?:authorize|token|callback)$"), frozenset({"POST"})),
    (re.compile(r"^/api/organizations/[^/]+/usage$"), frozenset({"POST"})),
)
# A request that passes this way must be small and plain: no file, no multipart.
SIGN_IN_BODY_MAX = 8 * 1024
# MCP JSON-RPC over HTTP: bodies go through shield_mcp_detect as well.
# The exact /mcp segment: /mcp_servers is not MCP traffic.
MCP_PATH = re.compile(r"/api/organizations/[^/]+/mcp(?:/|$)")
MCP_TOOLS_PER_ROW = 12  # the envelope's tools[] limit
# The envelope's tool-name rule (shield_events._TOOL): this charset, 1-48 chars.
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
UNNAMED_TOOL = "unnamed_tool"
MAX_TOOLS = 32
# More distinct tools than MAX_TOOLS: the last kept entry says so, so a decoy
# flood cannot hide a request silently.
TOOLS_TRUNCATED = "tools_truncated"
# A POST that looks like a chat send but matched nothing above: the app may
# have changed its wire format. Counted per host, see ShieldProxy._canary.
LOOKS_LIKE_SEND = re.compile(r"conversation|completion|chat|messages|generateContent")
CANARY_COUNT, CANARY_WINDOW = 3, 600
# Uploads: recorded as "a file was attached", never read.
UPLOAD_PATH = re.compile(r"/(?:files|upload|uploads|attachments)(?:$|[/?-])")
# A raw (non-form) upload body: only ChatGPT's pre-signed PUT of the file
# itself. Other file-ish paths carry JSON metadata, not a file.
MAX_FILE_PARTS = 32  # file parts listed one by one per request; the rest is one blob row
RAW_UPLOAD_HOST = "*.oaiusercontent.com"
RAW_UPLOAD_PATH = re.compile(r"^/files/[^/]+/raw/?$")
# Endpoints worth one body-free metadata row each.
MEANS = (
    re.compile(r"/system_prompts"),
    re.compile(r"/cowork_sysprompt_map"),
    re.compile(r"/desktop/features"),
    re.compile(r"/organizations/[^/]+/usage"),
)


def _host_matches(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])  # ".example.com": a dot boundary
    return host == pattern


def _clean_host(host: str | None) -> str:
    return (host or "").strip().lower().rstrip(".")


def app_for_host(host: str | None) -> str | None:
    host = _clean_host(host)
    if not host:
        return None
    for entry in HOSTS:
        if _host_matches(entry["host"], host):
            if entry.get("one_label") and "." in host[: -len(entry["host"]) + 1]:
                continue  # deeper than <resource>.<suffix>
            return entry["app"]
    return None


def not_covered_reason(host: str | None) -> str | None:
    host = _clean_host(host)
    for entry in NOT_COVERED:
        if host and _host_matches(entry["host"], host):
            return entry["reason"]
    return None


def multipart_boundary(content_type: str) -> str | None:
    from email.message import Message
    msg = Message()
    msg["Content-Type"] = content_type
    b = msg.get_param("boundary")
    return b if isinstance(b, str) and b else None


def multipart_files(content_type: str, body: bytes):
    """(file name, declared type, exact bytes) of every file part in a
    multipart/form-data body, split on the boundary by hand so the bytes are
    the ones sent (a part's payload is everything between its blank line and
    the CRLF before the next boundary). Yields nothing when the body can't be
    read as a form."""
    from email.message import Message
    from email.parser import BytesHeaderParser
    msg = Message()
    msg["Content-Type"] = content_type
    boundary = msg.get_param("boundary")
    if not isinstance(boundary, str) or not boundary:
        return
    delim = b"--" + boundary.encode("latin-1", "replace")
    for chunk in body.split(delim)[1:]:
        if chunk.startswith(b"--"):
            break  # closing delimiter
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.startswith((b"\r\n", b"\n")):
            continue  # a part with no headers is not a file
        # The blank line that ends the headers: CRLF, or a bare LF from a
        # sloppy client (some servers accept both).
        crlf, lf = chunk.find(b"\r\n\r\n"), chunk.find(b"\n\n")
        if crlf != -1 and (lf == -1 or crlf < lf):
            head, payload, nl = chunk[:crlf], chunk[crlf + 4:], b"\r\n"
        elif lf != -1:
            head, payload, nl = chunk[:lf], chunk[lf + 2:], b"\n"
        else:
            continue
        if payload.endswith(nl):
            payload = payload[:-len(nl)]
        hdrs = BytesHeaderParser().parsebytes(head + b"\r\n\r\n")
        fname = hdrs.get_filename()
        if fname is None:
            continue
        mime = str(hdrs.get("content-type", "") or "").split(";", 1)[0].strip().lower()
        yield (str(fname) or None, mime or "application/octet-stream", payload)


def _host_of(flow) -> str:
    """The host this request is judged by. ``pretty_host`` prefers the client's Host header, so a covered
    destination is taken first: a program can't name another site there and go unchecked."""
    real, named = getattr(flow.request, "host", None), flow.request.pretty_host or ""
    if isinstance(real, str) and (app_for_host(real) or (not_covered_reason(real) and not app_for_host(named))):
        return real
    return named


def _names_two_apps(flow) -> bool:
    """The destination is one AI app and the Host header another: no rule can be sure which it is for."""
    real = getattr(flow.request, "host", None)
    a, b = app_for_host(real if isinstance(real, str) else None), app_for_host(flow.request.pretty_host or "")
    return bool(a and b and a != b)


def _path(flow) -> str:
    parts = flow.request.path_components
    return "/" + "/".join(parts) if parts else (flow.request.path or "")


def _is_upgrade(flow) -> bool:
    """A request to switch protocol (a WebSocket). Unreadable headers count as an upgrade: the answer fails closed."""
    try:
        seen = {str(k).lower(): str(v) for k, v in (getattr(flow.request, "headers", None) or {}).items()}
        return "upgrade" in seen.get("connection", "").lower() or bool(seen.get("upgrade", "").strip())
    except Exception:  # noqa: BLE001
        return True


def _raw_path(flow) -> str:
    return str(getattr(flow.request, "path", "") or "").split("?", 1)[0].split("#", 1)[0]


def _raw_matches(flow, patterns) -> bool:
    raw = _raw_path(flow)
    return any(p.search(raw) for p in patterns)


def _odd_path(flow) -> bool:
    """A path that could be read two ways: not starting with a slash, an empty segment or a double slash, dot
    segments, an encoded slash, backslash, dot or percent sign, or a NUL. Such a path is never exempt."""
    p = _raw_path(flow)
    low = p.lower()
    if not p.startswith("/") or "//" in p or "\\" in p or any(x in low for x in ("%2f", "%5c", "%2e", "%00", "%25")):
        return True
    segs = p.split("/")[1:]
    return any(sg in (".", "..") for sg in segs) or (p != "/" and segs[-1] == "")


def _exempt_write(flow, method: str) -> bool:
    path = _raw_path(flow)
    return any(rx.search(path) and method in methods for rx, methods in EXEMPT_WRITES)


def _small_plain_body(flow) -> bool:
    """True only for a request with no file content type and a body of at most ``SIGN_IN_BODY_MAX`` bytes. Anything
    unreadable is not small: the answer fails closed."""
    req = flow.request
    try:
        headers = getattr(req, "headers", None) or {}
        ctype = str(headers.get("content-type", "") or "").lower()
        if "multipart" in ctype or "octet-stream" in ctype:
            return False
        length = headers.get("content-length")
        if length is not None and (not str(length).isdigit() or int(length) > SIGN_IN_BODY_MAX):
            return False
        body = req.get_content(strict=False) if hasattr(req, "get_content") else req.get_text(strict=False)
        return len(body or b"") <= SIGN_IN_BODY_MAX
    except Exception:  # noqa: BLE001
        return False


def _match(flow, patterns) -> bool:
    path = _path(flow)
    return any(p.search(path) for p in patterns)


def reply_text(raw: str) -> str:
    """The model's words out of a reply: joins SSE text chunks (Anthropic
    ``delta.text``, claude.ai ``completion``, OpenAI ``choices[].delta.content``
    and Responses ``response.output_text.delta``), or reads a plain JSON
    Messages / Chat Completions response. ChatGPT web streams whole-message
    snapshots; the last one wins."""
    parts: list[str] = []
    for line in raw.splitlines():
        if not line.startswith("data:"):
            continue
        try:
            ev = json.loads(line[5:].strip())
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        delta = ev.get("delta")
        choices = ev.get("choices")
        if isinstance(delta, dict) and isinstance(delta.get("text"), str):
            parts.append(delta["text"])
        elif isinstance(delta, str) and ev.get("type") == "response.output_text.delta":
            parts.append(delta)
        elif isinstance(ev.get("completion"), str):
            parts.append(ev["completion"])
        elif isinstance(choices, list) and choices and isinstance(choices[0], dict):
            piece = (choices[0].get("delta") or {}).get("content")
            if isinstance(piece, str):
                parts.append(piece)
        elif isinstance(ev.get("message"), dict):  # chatgpt.com snapshot
            snap = ev["message"].get("content")
            if isinstance(snap, dict) and isinstance(snap.get("parts"), list):
                parts = [x for x in snap["parts"] if isinstance(x, str)]
    if parts:
        return "".join(parts)
    try:
        body = json.loads(raw)
    except ValueError:
        return ""
    if isinstance(body, dict) and isinstance(body.get("content"), list):
        return "".join(str(b.get("text", "")) for b in body["content"]
                       if isinstance(b, dict))
    if isinstance(body, dict) and isinstance(body.get("choices"), list):
        return "".join(str((c.get("message") or {}).get("content") or "")
                       for c in body["choices"] if isinstance(c, dict))
    return ""


@lru_cache(maxsize=1)
def _catalog():
    from byoai.shield_signatures import load_catalog
    return load_catalog()


REQUEST_MODEL = ("request_field",)
REPLY_MODEL = ("request_field", "response_field")  # Gemini names it only in modelVersion


def _field_model(m: Any, sources: tuple[str, ...]) -> str | None:
    """The model of a catalog match, only when read from a field of the payload
    (one of ``sources``); a rule default or URL guess is never recorded."""
    return m.model if m.model and m.model_source in sources else None


def signature_fields(host: Any, path: Any, body: Any) -> dict[str, str]:
    """Provider, deployment and (only when the request body carries one) model
    for a model-API request. A host the catalog does not know (a private Azure
    deployment, a gateway) is ``unknown``/``unknown`` and records no model.
    Never raises."""
    try:
        m = _catalog().match(host, path, body)
    except Exception:  # noqa: BLE001 - a record must never break the app
        return {"provider": "unknown", "deployment": "unknown"}
    out = {"provider": m.provider, "deployment": m.deployment}
    model = _field_model(m, REQUEST_MODEL)
    if model:
        out["model"] = model
    return out


def _name(v: Any) -> str:
    """The name verbatim if it already fits the envelope's rule, else the fixed
    placeholder. Never stripped or cut: a rewritten name could read as another
    tool."""
    return v if isinstance(v, str) and _TOOL_NAME.fullmatch(v) else UNNAMED_TOOL


def _seq(v: Any) -> list:
    return v if isinstance(v, list) else []


def _tool_names(ev: Mapping, out: list[str]) -> None:
    """Names of the tools a model asked for in one JSON document or SSE event.
    A request, never an execution; arguments and ids are not read."""
    def add(v: Any) -> None:
        out.append(_name(v))

    def blocks(items: Any) -> None:
        for b in _seq(items):
            if isinstance(b, Mapping) and b.get("type") in ("tool_use", "function_call", "custom_tool_call"):
                add(b.get("name"))

    for node in (ev, ev.get("message"), ev.get("response")):
        if not isinstance(node, Mapping):
            continue
        blocks(node.get("content"))          # Anthropic message
        blocks(node.get("output"))           # OpenAI Responses
    block = ev.get("content_block")          # Anthropic stream
    blocks([block])
    blocks([ev.get("item")])                 # Responses stream
    for c in _seq(ev.get("choices")):
        if not isinstance(c, Mapping):
            continue
        for msg in (c.get("message"), c.get("delta")):
            if not isinstance(msg, Mapping):
                continue
            # Only a streamed delta with no name key at all is a continuation
            # chunk; anywhere else a missing name is an unnamed request.
            is_delta = msg is c.get("delta")
            for t in _seq(msg.get("tool_calls")):
                fn = t.get("function") if isinstance(t, Mapping) else None
                if isinstance(fn, Mapping) and not (is_delta and "name" not in fn):
                    add(fn.get("name"))
            fc = msg.get("function_call")
            if isinstance(fc, Mapping) and not (is_delta and "name" not in fc):
                add(fc.get("name"))
    for cand in _seq(ev.get("candidates")):
        content = cand.get("content") if isinstance(cand, Mapping) else None
        parts = content.get("parts") if isinstance(content, Mapping) else None
        for part in _seq(parts):
            if isinstance(part, Mapping) and isinstance(part.get("functionCall"), Mapping):
                add(part["functionCall"].get("name"))


def observe_reply(host: Any, path: Any, raw: Any) -> dict[str, Any]:
    """Model (only when the reply carries one) and requested tool names from a
    model-API reply, JSON or SSE. A body that yields nothing parseable yields
    ``{}``, never a guess. Never raises.

    Labelling an unparseable reply as unobservable needs an envelope change
    in a later version; until then it carries no label."""
    try:
        return _observe_reply(host, path, raw)
    except Exception:  # noqa: BLE001
        return {}


# A reply is a JSON object, a JSON array of objects (Gemini streamGenerateContent
# without alt=sse), or SSE data lines. At most MAX_EVENTS are read.
MAX_EVENTS = 256
# Catalog matching costs per event: after this many events that yielded no
# model, stop trying (tool names are still read from every event).
MODEL_SCAN_EVENTS = 8


def _reply_events(raw: str) -> list[Mapping] | None:
    """Events of a reply, [] for a parseable reply without objects, None when
    nothing parses."""
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if isinstance(doc, Mapping):
        return [doc]
    if isinstance(doc, list):
        return [e for e in doc[:MAX_EVENTS] if isinstance(e, Mapping)]
    if doc is not None:
        return []
    events: list[Mapping] = []
    for line in raw.splitlines():
        if len(events) >= MAX_EVENTS:
            break
        if line.startswith("data:"):
            try:
                ev = json.loads(line[5:].strip())
            except ValueError:
                continue
            if isinstance(ev, Mapping):
                events.append(ev)
    return events or None


def _observe_reply(host: Any, path: Any, raw: Any) -> dict[str, Any]:
    events = _reply_events(raw) if isinstance(raw, str) and raw.strip() else None
    if events is None:
        return {}
    out: dict[str, Any] = {}
    names: list[str] = []
    cat = _catalog()
    scanned = 0
    for ev in events:
        if "model" not in out and scanned < MODEL_SCAN_EVENTS:
            scanned += 1
            for cand in (ev, ev.get("message"), ev.get("response")):
                if isinstance(cand, Mapping):
                    try:
                        model = _field_model(cat.match(host, path, cand), REPLY_MODEL)
                    except Exception:  # noqa: BLE001  one hostile event keeps earlier tools
                        model = None
                    if model:
                        out["model"] = model
                        break
        _tool_names(ev, names)
    tools = list(dict.fromkeys(names))
    if len(tools) > MAX_TOOLS:
        tools = [*tools[:MAX_TOOLS - 1], TOOLS_TRUNCATED]
    if tools:
        out["tools"] = tools
    return out


class ShieldProxy:
    """The addon. ``ledger`` and ``policy_path`` are where the shield UI reads
    and writes; policy is re-read at most every two seconds."""

    def __init__(self, ledger: Path, policy_path: Path, managed_policy_path: Path | None = None) -> None:
        self.ledger = ledger
        self.policy_path = policy_path
        self.managed_policy_path = managed_policy_path
        self._policy: dict | None = None
        self._policy_at = 0.0
        self._unmatched: dict[str, list[float]] = {}   # host -> send-looking POSTs
        self._inspected: dict[str, float] = {}         # host -> last inspected send
        self._mcp_pending: dict = {}  # shield_mcp_detect request-id correlation (bounded)
        self._blocked_logged: dict[str, float] = {}    # host -> last refusal row for a non-chat write
        self._noted: set[str] = set()                  # uncovered hosts already logged
        self._discovered: dict[str, None] = {}         # unknown hosts reported as AI-shaped (LRU, bounded)
        self._discover_skipped = False                 # likewise for 'an encoded body was not looked at'
        self._discover_capped = False                  # the 'capped' health row is written once per run

    # -- plumbing ---------------------------------------------------------
    def policy(self) -> dict:
        if self._policy is None or time.time() - self._policy_at >= 2:
            # The local file with the signed managed policy's locked keys over it (mode, apps, firm_rules,
            # register_apps ...), as the console and the extension read it.
            try:
                self._policy = load_effective_policy(self.policy_path, self.managed_policy_path)
            except Exception:
                if self._policy is None:
                    raise
                # Keep the last one that loaded, and try again in two seconds.
            self._policy_at = time.time()
        return self._policy

    def _log(self, kind: str, **fields: object) -> None:
        rec = {"wall_clock": time.strftime("%Y-%m-%d %H:%M:%S"),
               "kind": "desktop." + kind, **fields}
        # Never raises: a full disk or a closed stderr must not stop the refusal around it, since
        # an exception in an addon lets the request through.
        try:
            append_row(self.ledger, rec)
        except (OSError, ValueError) as exc:
            rec = {"record_not_written": type(exc).__name__, "kind": rec["kind"]}
        with contextlib.suppress(OSError, ValueError):
            # stderr gets the same row: it holds no message text either.
            print("[shield] " + json.dumps(rec, default=str)[:300], file=sys.stderr, flush=True)

    def _governed(self, flow) -> str | None:
        """The app tag when this flow is one Shield should look at, else None
        (not an AI host, or the admin turned that app off)."""
        host = _host_of(flow)
        app = app_for_host(host)
        if app not in COVERED_APPS or not self.policy()["apps"].get(app, False):
            return None
        return app

    # -- liveness ---------------------------------------------------------
    def running(self) -> None:
        """mitmproxy is up: leave a marker (pid, listen port) next to the
        ledger, so Shield can tell Coriqo whether traffic is being checked."""
        import os

        from byoai.recorder.keys import atomic_write_bytes
        port = None
        try:
            from mitmproxy import (  # pyright: ignore[reportMissingImports]  # optional dependency, not installed in CI
                ctx,
            )
            port = int(ctx.options.listen_port or 8080)
        except Exception:  # noqa: BLE001 - outside mitmproxy, or no port option
            pass
        try:
            atomic_write_bytes(proxy_alive_path(self.ledger), json.dumps({
                "pid": os.getpid(), "port": port,
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }).encode(), mode=0o644, prefix=".shield-proxy-")
        except OSError:
            pass  # never stop the proxy over its own marker

    def done(self) -> None:
        """Clean stop: remove our marker (only ours, not a newer proxy's)."""
        import os
        path = proxy_alive_path(self.ledger)
        try:
            if json.loads(path.read_text()).get("pid") == os.getpid():
                path.unlink()
        except (OSError, ValueError, AttributeError):
            pass

    # -- health and attachments -------------------------------------------
    def _canary(self, flow, app: str, host: str) -> None:
        """Send-looking POSTs to a covered host that no rule recognised. Three
        in ten minutes with none inspected in that time means the wire format
        probably changed: say so instead of failing open in silence."""
        if getattr(flow.request, "method", "POST") != "POST":
            return
        path = _path(flow)
        if not LOOKS_LIKE_SEND.search(path):
            return
        now = time.time()
        hits = [t for t in self._unmatched.get(host, []) if now - t < CANARY_WINDOW]
        hits.append(now)
        self._unmatched[host] = hits
        if len(hits) >= CANARY_COUNT and now - self._inspected.get(host, 0) > CANARY_WINDOW:
            self._unmatched[host] = []
            self._log("health.unmatched", target=host, app=app, path=path[:60])

    def _attachment(self, flow, app: str, host: str) -> bool:
        """Hash and check every file this upload carries, and record one row
        per file: type, size, SHA-256, rule hits, never the name or content.
        Returns True when the upload was refused."""
        req = flow.request
        if str(getattr(req, "method", "POST")).upper() not in ("POST", "PUT"):
            return False
        headers = getattr(req, "headers", None) or {}
        ctype_full = str(headers.get("content-type", ""))
        ctype = ctype_full.split(";", 1)[0].strip().lower()
        is_form = ctype.startswith("multipart/")
        try:
            content = req.get_content(strict=False) if hasattr(req, "get_content") else b""
        except Exception:  # noqa: BLE001 - never break the app over a record
            content = b""
        content = content or b""
        if not is_form:
            # A raw body is an upload when it goes to ChatGPT's file storage
            # (any PUT or POST with a body there), or to an upload-looking path
            # with any content type or none. A JSON object or array on such a
            # path is metadata (ChatGPT's POST /backend-api/files), not a file.
            if not content:
                return False
            if not _host_matches(RAW_UPLOAD_HOST, _clean_host(host)):
                if not UPLOAD_PATH.search(_path(flow)):
                    return False
                if content.lstrip()[:1] in (b"{", b"["):
                    try:
                        if isinstance(json.loads(content), (dict, list)):
                            return False
                    except ValueError:
                        pass
        policy = self.policy()
        rows: list[dict] = []
        stop: list[str] = []
        state = {"n": 0}
        rest = {"sha": hashlib.sha256(), "bytes": 0, "flags": [], "scanned": True, "any": False}

        def check(name, mime, data, raw):
            facts = inspect_file(name, mime if _MIME.fullmatch(mime or "") else None,
                                 data, app, policy, raw_upload=raw, host=host)
            action = facts.pop("action")
            if action in ("warn", "block"):  # no place to ask here: warn stops it too
                stop.append(str(action))
                for f in facts["flags"]:
                    rule = f if f.startswith("firm:") else f.partition(":")[2]
                    if rule == "register_app" or action_for(rule, policy) in ("warn", "block", "redact"):
                        label = str(label_of(rule, policy))
                        if label not in stop:
                            stop.append(label)
            state["n"] += 1
            if state["n"] <= MAX_FILE_PARTS:
                rows.append(facts)
            else:
                # Every part is read and counted against the policy; only the
                # rows are capped: the rest share one row (hash of all of
                # their bytes together, combined flags).
                rest["any"] = True
                rest["sha"].update(data)
                rest["bytes"] += len(data)
                rest["scanned"] &= facts["scanned"]
                rest["flags"] += [f for f in facts["flags"] if f not in rest["flags"]]

        if is_form:
            for n, m, d in multipart_files(ctype_full, content):
                check(n, m, d, False)
            if not state["n"]:
                if multipart_boundary(ctype_full):
                    return False  # a form with no file part is not an upload
                # Declared as a form but unreadable: the whole body is the
                # evidence, and it is not read by the rules.
                check(None, "application/octet-stream", content, False)
        else:
            check(None, ctype, content, True)
        if rest["any"]:
            facts = inspect_file(None, "application/octet-stream", b"", app, policy, host=host)
            facts.pop("action")
            facts.update(bytes=rest["bytes"], sha256=rest["sha"].hexdigest(), scanned=rest["scanned"],
                         flags=[*rest["flags"], "flag:too_many_files"])
            rows.append(facts)
        blocked = any(a in ("warn", "block") for a in stop)
        for facts in rows:
            self._log("chat.attachment", target=host, app=app,
                      verdict="blocked" if blocked else "allowed", **facts)
        if not blocked:
            return False
        labels = [x for x in stop if x not in ("warn", "block")]
        _refuse(flow, "Stopped on this computer: file upload blocked"
                + (" (" + ", ".join(labels) + ")" if labels else ""))
        return True

    # -- mitmproxy hooks --------------------------------------------------
    def _discover(self, flow, clean: str) -> None:
        """An unknown host whose request looks like a model API call: say so once. Observe only. The row holds the
        host, the shape name and a short model name when the request states one, never the body or the path.
        Nothing here may raise into the request path."""
        try:
            if not clean or self.policy().get("discovery_mode") == "off":
                return
            if clean in self._discovered:
                self._discovered[clean] = self._discovered.pop(clean)  # keep it fresh
                return
            req = flow.request
            # Cheap checks first, and never decode an encoded body: a small compressed request can inflate hugely.
            if str(req.method).upper() != "POST" or "json" not in (req.headers.get("content-type", "") or "").lower():
                return
            if (req.headers.get("content-encoding", "") or "").strip().lower() not in ("", "identity"):
                if not self._discover_skipped:
                    self._discover_skipped = True
                    self._log("ai.discovered.skipped", v=1, reason="encoded_body")
                return
            raw = req.content
            if raw is None or len(raw) > MAX_BODY_BYTES:
                return
            found = detect_shape(req.method, req.headers.get("content-type", ""), raw)
            if not found:
                return
            if len(self._discovered) >= _DISCOVERED_MAX:
                # Never stop looking because a flood of fake hosts filled the list: drop the oldest, say so once.
                self._discovered.pop(next(iter(self._discovered)))
                if not self._discover_capped:
                    self._discover_capped = True
                    self._log("ai.discovered.capped", v=1, limit=_DISCOVERED_MAX)
            self._discovered[clean] = None
            fields: dict[str, object] = {"v": 1, "host": clean, "shape": found["shape"],
                                         "first_seen": int(time.time() * 1000)}
            if found.get("model"):
                fields["model"] = found["model"]
            self._log("ai.discovered", **fields)
        except Exception:
            return

    def _blocked_app(self, flow) -> str | None:
        """The app tag when an administrator blocked the app this flow talks to (signed ``blocked_apps``), else None."""
        app = app_for_host(_host_of(flow))
        if app is None or app not in (self.policy().get("blocked_apps") or ()):
            return None
        return app

    def _record_blocked(self, flow, app: str, always: bool) -> None:
        host = _host_of(flow)
        now = time.time()
        if always or now - self._blocked_logged.get(host, 0.0) >= 60:
            self._blocked_logged[host] = now
            self._log("verdict.denied", target=host, app=app, verdict="blocked", flags=["flag:blocked_app"])

    def _blocked_send(self, flow) -> bool:
        """An administrator blocked this app (the signed policy's ``blocked_apps``): refuse everything that is not a
        plain read, whatever ``apps`` says about it and whatever the mode, so no message and no file leaves for it.
        A WebSocket upgrade is refused first (it is a GET, and a socket carries chat). A GET, HEAD or OPTIONS passes,
        and a write passes only on an exact route in ``EXEMPT_WRITES`` with a small plain body, a clean path and not
        a chat path. The record names the app and the host, never the message or the file. Returns whether it refused."""
        app = self._blocked_app(flow)
        if app is None:
            return False
        interesting = _match(flow, INTERESTING) or _raw_matches(flow, INTERESTING)
        if _is_upgrade(flow):
            _refuse(flow, BLOCKED_APP_MESSAGE)
            self._record_blocked(flow, app, True)
            return True
        method = str(getattr(flow.request, "method", "POST") or "POST").upper()
        if method in _READ_METHODS and not interesting:
            return False
        if method not in _READ_METHODS and not interesting and not _odd_path(flow) and _exempt_write(flow, method) \
                and _small_plain_body(flow):
            return False
        # A chat send is always recorded; other writes (uploads, telemetry) at most once a minute per host.
        _refuse(flow, BLOCKED_APP_MESSAGE)
        self._record_blocked(flow, app, interesting)
        return True

    def websocket_message(self, flow) -> None:
        """A WebSocket message to a blocked app (a socket opened before the policy arrived): drop it and close the
        connection. Nothing of the message is read or recorded beyond the app and host."""
        app = self._blocked_app(flow)
        if app is None:
            return
        self._record_blocked(flow, app, False)
        try:
            flow.websocket.messages[-1].drop()
        except Exception:  # noqa: BLE001
            pass
        try:
            flow.kill()
        except Exception:  # noqa: BLE001
            pass

    def request(self, flow) -> None:
        """Inspect one request. Whatever goes wrong on the way (a body nested past what Python can walk, a
        file that can't be read), the message was not checked, so it isn't sent, unless the policy only records.
        mitmproxy itself would log the error and send it."""
        try:
            self._request(flow)
        except Exception as exc:  # noqa: BLE001 - see above
            if flow.response is None:
                self._unreadable(flow, type(exc).__name__)

    def _unreadable(self, flow, error: str | None = None) -> None:
        """Depends on nothing that may be what failed: the last policy that loaded decides, and with
        none the message is refused."""
        host = _host_of(flow)
        app = app_for_host(host)
        if error:
            with contextlib.suppress(OSError, ValueError):
                print(f"[shield] a request to {host} could not be checked ({error})", file=sys.stderr, flush=True)
        if app is None:
            return  # not an AI app: nothing was to be checked
        policy = self._policy or {}
        if app in (policy.get("blocked_apps") or ()):
            _refuse(flow, BLOCKED_APP_MESSAGE)
            return
        if policy.get("mode") == "observe":  # it goes out, and the record says it went unread
            self._log("chat.request", target=host, app=app, verdict="observe", redactions=[], flags=["flag:unreadable"])
            flow.metadata["shield_app"] = app
            return
        _refuse(flow, "Shield could not read this message, so it was not sent.")
        self._log("verdict.denied", target=host, app=app, verdict="blocked", flags=["flag:unreadable"])

    def _request(self, flow) -> None:
        if _names_two_apps(flow):
            if self.policy()["mode"] != "observe":
                self._unreadable(flow)
                return
            if self.policy().get("blocked_apps"):  # a block holds in every mode, and this could be for that app
                _refuse(flow, BLOCKED_APP_MESSAGE)
                return
        if self._blocked_send(flow):
            return
        app = self._governed(flow)
        if app is None:
            host = _host_of(flow)
            reason = not_covered_reason(host)
            if reason and _clean_host(host) not in self._noted:
                self._noted.add(_clean_host(host))
                self._log("meta", target=host, app=None, not_covered=reason)
            elif not reason and app_for_host(host) is None:
                self._discover(flow, _clean_host(host))
            return
        host = _host_of(flow)
        if _match(flow, MEANS):
            self._log("meta", target=host, app=app, path=_path(flow)[:120])
            return
        if not _match(flow, INTERESTING):
            if self._attachment(flow, app, host):
                return
            self._canary(flow, app, host)
            return
        self._inspected[host] = time.time()
        is_mcp = MCP_PATH.search(_path(flow)) is not None
        if is_mcp:
            self._mcp(flow.request, app, host, "request")
        policy = self.policy()
        mode = policy["mode"]
        raw = flow.request.get_text(strict=False) or ""
        try:
            body = json.loads(raw)
        except ValueError:
            body = {}
        every = all_message_text(body) if isinstance(body, dict) else ""
        text = message_text(body) if isinstance(body, dict) else ""
        # The decision looks at every turn the body carries (``every``, the same fields
        # redaction rewrites), so a secret in earlier history can't ride along.
        found = flags_for(every, replies=False, policy=policy)
        action, rules = evaluate(every, policy, flags=found)
        # An app on the firm's register (signed register_apps) is stopped or warned about whatever the text holds.
        action, rules = apply_register(action, rules, policy, app, host)
        extra = [flag_of(r) for r in rules]
        # What is kept about this app: its scope's decision in the signed policy, else the policy-wide values.
        records = records_for(policy, app, host)
        sig = (signature_fields(host, _path(flow), body)
               if _match(flow, SIGNATURE_PATHS) else {})

        def facts_for_row() -> dict:
            facts = inspect_text(text, policy, flags=found if text == every else None, records=records)
            facts["flags"] = list(dict.fromkeys([*facts["flags"], *extra]))
            return facts

        if action == "block":
            reg = register_for(policy, app, host)
            stopped = [label_of(r, policy) for r in rules
                       if (reg and reg[1]["action"] == "block" if r == "register_app" else action_for(r, policy) == "block")]
            _refuse(flow, "Stopped on this computer: " + ", ".join(stopped))  # first: nothing below may undo it
            self._log("verdict.denied", target=host, app=app, verdict="blocked",
                      **sig, **facts_for_row())
            return
        if is_mcp:
            # MCP traffic keeps the block check it had on main (the whole body is
            # walked), but is recorded only as MCP rows, never as a chat request.
            # Redaction rewrites chat message fields, which a JSON-RPC body has none of.
            return

        redactions: list[str] = []
        if action in ("redact", "warn"):  # warn has no UI here: it redacts
            new_raw, redactions = redact_json_body(raw, policy)
            if redactions:
                flow.request.set_text(new_raw)
        # Rule hits come from the text as typed, so the record says what was
        # caught; the fingerprint is of that same text.
        verdict = f"redacted({len(redactions)})" if redactions else mode
        extra_fields = {"action": "warn"} if action == "warn" else {}
        self._log("chat.request", target=host, app=app, verdict=verdict,
                  redactions=redactions, **extra_fields, **sig, **facts_for_row())
        flow.metadata["shield_app"] = app
        if sig:
            flow.metadata["shield_sig"] = {k: sig[k] for k in ("provider", "deployment")}

    def _mcp(self, message, app: str, host: str, direction: str) -> None:
        """Ledger rows for what shield_mcp_detect saw in one MCP body.

        A ``tools/call`` is recorded as a request (a ``desktop.chat.response``
        marked ``mcp``, which the envelope adapter turns into
        ``ai.tool_call.requested`` rows only). A body the detector could not
        read in full is a ``desktop.meta`` row with ``not_covered``. A result is
        never recorded as an execution."""
        from .shield_mcp_detect import detect_mcp

        try:
            body = message.get_text(strict=False) or ""
        except ValueError:
            body = None
        headers = getattr(message, "headers", None)
        ctype = headers.get("content-type") if headers is not None else None
        if body is None:
            self._log("meta", target=host, app=app, not_covered="undecodable body")
            return
        det = detect_mcp(body, direction, ctype, host=host, pending=self._mcp_pending)
        tools: list[str] = []
        for row in det.rows:
            if row.get("ai_event_type") == "ai.tool_call.requested":
                tools.append(row.get("tool", {}).get("name") or UNNAMED_TOOL)
            elif row.get("evidence_level") == "unobservable_payload":
                self._log("meta", target=host, app=app,
                          not_covered=row.get("not_covered") or "not inspected")
            else:  # tools/list: the server was reached, nothing more
                self._log("meta", target=host, app=app, path="/mcp/tools/list")
        for i in range(0, len(tools), MCP_TOOLS_PER_ROW):
            self._log("chat.response", target=host, app=app, mcp=True,
                      tools=tools[i:i + MCP_TOOLS_PER_ROW])

    def response(self, flow) -> None:
        app = flow.metadata.get("shield_app")
        if app is None or flow.response is None:
            return
        if MCP_PATH.search(_path(flow)):
            self._mcp(flow.response, app, _host_of(flow), "response")
            return
        try:
            raw = flow.response.get_text(strict=False) or ""
        except ValueError:
            raw = ""
        text = reply_text(raw)
        policy = self.policy()
        facts = inspect_text(text, policy, rules="reply",
                             records=records_for(policy, app, _host_of(flow)))
        sig = flow.metadata.get("shield_sig")
        if sig:
            facts.update(sig)
            facts.update(observe_reply(_host_of(flow), _path(flow), raw))
        self._log("chat.response", target=_host_of(flow),
                  app=app, status=flow.response.status_code, **facts)


BLOCKED_APP_MESSAGE = ("Your workspace administrator blocked this app. Messages to it are stopped on this "
                       "computer. Ask your administrator if you need access.")


def _refuse(flow, message: str) -> None:
    """Answer the app locally; the request never leaves the machine."""
    from mitmproxy import (  # pyright: ignore[reportMissingImports]  # optional dependency, not installed in CI
        http,
    )

    flow.response = http.Response.make(
        403,
        json.dumps({"error": {"type": "coriqo_shield_blocked",
                              "message": message}}).encode(),
        {"Content-Type": "application/json", "x-coriqo-shield": "blocked"},
    )

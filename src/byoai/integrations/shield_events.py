"""Map existing Shield rows to Shield event envelope v1 (docs/shield-event-envelope.md).

Pure functions: no network, no ledger writes, no input mutation. Fields not on
the allowlist are dropped (message text included). A model name is only used
when the row itself carries one; execution is never inferred.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, MutableSet
from typing import Any

from byoai.shield_signatures import model_view

# Existing row fields an envelope row may keep. Everything else is dropped,
# including `preview` (message-derived) and a raw file `name`.
_KEEP = (
    "wall_clock", "chars", "wire", "sent_at", "row_id", "send_id", "stage",
    "gate_id", "flags", "redactions", "verdict", "tools", "sources", "mime",
    "bytes", "sha256", "name_hash", "scanned", "rules_version", "ok", "status",
    "action", "text_hmac", "not_covered", "call_id", "payload_hash",
    "mandate_verdict", "error_type", "child_status", "response_chars", "response_sha256",
    "reported_by",
)


#: The one keyed-hash format (`shield.fingerprint`): text_hmac, name_hash.
HMAC_PATTERN = r"hmac-sha256:[0-9a-f]{64}"
HMAC_RE = re.compile(HMAC_PATTERN)


def _rx(pattern: str, limit: int = 0):
    rx = re.compile(pattern)
    return lambda v: isinstance(v, str) and (not limit or len(v) <= limit) and rx.fullmatch(v) is not None


def _lst(item, limit: int):
    return lambda v: isinstance(v, list) and len(v) <= limit and all(item(x) for x in v)


def _int(lo: int, hi: int):
    return lambda v: isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _opt(check):
    return lambda v: v is None or check(v)


# One check per pass-through field, mirroring `legacy_fields` in the envelope schema. A row whose
# field is present but fails its check is stripped (the event is still emitted): never copied.
_CHECKS = {
    "wall_clock": _rx(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"),
    "chars": _int(0, 9999999),
    "wire": lambda v: isinstance(v, str) and len(v) <= 60,
    "sent_at": lambda v: isinstance(v, str) and len(v) <= 40,
    "row_id": _rx(r"[A-Za-z0-9_-]{8,64}"),
    "send_id": _rx(r"[A-Za-z0-9-]{8,64}"),
    "gate_id": _rx(r"[A-Za-z0-9-]{8,64}"),
    "stage": lambda v: v in ("input", "network"),
    "flags": _lst(_rx(r"(secret|pii|flag):[a-z0-9_]{1,40}"), 60),
    "redactions": _lst(_rx(r"[a-z0-9_]{1,40}"), 60),
    "verdict": _rx(r"(observe|redact|block|blocked|allowed|cancelled|redacted\(\d{1,2}\)"
                   r"|warned(\u2192|->)(sent|redacted|cancelled|uploaded|removed))", 40),
    "tools": _lst(_rx(r"[A-Za-z0-9_.:-]{1,48}"), 12),
    "sources": _int(0, 1000),
    "mime": _opt(_rx(r"[A-Za-z0-9!#$&^_.+-]{1,60}/[A-Za-z0-9!#$&^_.+-]{1,80}", 141)),
    "bytes": _int(0, 1099511627775),
    "sha256": _rx(r"[0-9a-f]{64}"),
    "name_hash": _opt(_rx(HMAC_PATTERN)),
    "scanned": lambda v: isinstance(v, bool),
    "rules_version": _rx(r"[0-9a-f]{12}"),
    "ok": lambda v: isinstance(v, bool),
    "status": _int(-1, 999),
    "action": lambda v: v == "warn",
    "text_hmac": _opt(_rx(HMAC_PATTERN)),
    "not_covered": _rx(r"[A-Za-z0-9_ .:-]{1,60}"),
    "call_id": _rx(r"[A-Za-z0-9_-]{1,64}"),
    "payload_hash": _rx(r"(sha256:)?[0-9a-f]{64}"),
    "mandate_verdict": lambda v: v in ("allowed", "flagged", "blocked", "pending_approval"),
    "error_type": _rx(r"[a-z0-9_]{1,40}", 40),
    "child_status": lambda v: v in ("ok", "tool_error", "rpc_error", "no_answer"),
    "response_chars": _int(0, 99999999),
    "response_sha256": _rx(r"[0-9a-f]{64}"),
    "reported_by": lambda v: v == "app",
}
_COMMON = {"wall_clock", "chars", "verdict", "flags", "redactions", "status", "sha256", "bytes",
           "mime", "scanned", "rules_version", "name_hash"}
_ALLOWED = {  # which pass-through fields each row family may carry (schema propertyNames)
    "browser": _COMMON | {"wire", "sent_at", "row_id", "send_id", "gate_id", "stage", "tools",
                          "sources", "ok", "text_hmac"},
    "desktop": _COMMON | {"action", "not_covered", "text_hmac"},
    "tool": {"wall_clock", "call_id", "chars", "payload_hash", "mandate_verdict", "error_type",
             "child_status", "response_chars", "response_sha256", "reported_by"},
}
#: The schema's evidence_level vocabulary, weakest first. A test holds this to the
#: schema enum, so a new level can't be added without placing it here.
EVIDENCE_STRENGTH = ("unattested", "unobservable_payload", "inferred", "observed_requested",
                     "observed", "verified")
_ANSWER_ONLY = ("child_status", "response_chars", "response_sha256")
_GATE_ONLY = ("payload_hash", "mandate_verdict", "error_type")
_REPLIES = ("browser.chat.reply", "desktop.chat.response")
_APP = re.compile(r"^[a-z0-9_]{1,40}$")
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}$")
_TOOL = re.compile(r"^[A-Za-z0-9_.:-]{1,48}$")
_CALL = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HOST = re.compile(r"^[a-z0-9._:-]{1,253}$")
_REASON = re.compile(r"^[a-z_]{1,40}$")
_PROVIDER = re.compile(r"^[a-z0-9_]{1,40}$")

_MANDATE = {"allowed": ("allow", "allowed"), "flagged": ("flag", "allowed"),
            "blocked": ("block", "denied"), "pending_approval": ("pending_approval", "unknown")}
#: Policy modes written as the verdict of a send no rule touched: nothing was enforced.
_MODE_WORDS = ("redact", "block")

_BROWSER_VERDICT = {"blocked": ("block", "blocked"), "observe": ("observe", "sent"),
                    "redact": ("none", "sent"), "block": ("none", "sent"),
                    "warned->sent": ("warn", "sent"), "warned->cancelled": ("warn", "cancelled")}

_FIXED = {  # kind -> (ai_event_type, collector)
    "browser.chat.request": ("ai.model.requested", "browser_extension"),
    "browser.chat.reply": ("ai.model.response", "browser_extension"),
    "browser.chat.status": ("ai.model.response", "browser_extension"),
    "browser.chat.attachment": ("ai.data.attachment", "browser_extension"),
    "browser.health.unmatched": ("ai.collector.health", "browser_extension"),
    "browser.health.core_missing": ("ai.collector.health", "browser_extension"),
    "browser.health.paused": ("ai.collector.health", "browser_extension"),
    "desktop.chat.request": ("ai.model.requested", "desktop_proxy"),
    "desktop.chat.response": ("ai.model.response", "desktop_proxy"),
    "desktop.chat.attachment": ("ai.data.attachment", "desktop_proxy"),
    "desktop.verdict.denied": ("ai.policy.enforced", "desktop_proxy"),
    "desktop.meta": ("ai.app.visited", "desktop_proxy"),
    "desktop.health.unmatched": ("ai.collector.health", "desktop_proxy"),
    "tool.call": ("ai.tool_call.requested", "mcp_interposer"),
    "tool.result": ("ai.tool.result", "mcp_interposer"),
    "tool.error": ("ai.tool.result", "mcp_interposer"),
    # The interposer saw the child server answer (ok / tool_error), or did not
    # (rpc_error / no_answer); resolved per row in adapt_row.
    "tool.answered": ("ai.tool.executed", "governed_tool"),
    # An agent framework said a tool ran: self-reported, never verified.
    "tool.reported": ("ai.tool.executed", "governed_tool"),
}

#: Rows that reach an existing kind another way than its usual collector: the row's ``via``
#: says which (``shield_claude_hook``, ``shield_claude_transcripts``).
_VIA = {"claude_hook": "agent_hook", "claude_transcript": "agent_transcript"}
_VIA_KINDS = ("desktop.chat.request", "desktop.verdict.denied", "desktop.meta", "tool.call")


def _model(row: Mapping[str, Any], source: str) -> dict[str, str]:
    """The envelope ``model`` object. The schema has no top-level ``provider`` or
    ``deployment``: a provider rides in ``model.provider`` and ``deployment`` is dropped.
    A provider without a model name read from the payload is ``inferred`` (a host says
    who the provider is, never which model); ``unknown`` is never recorded as a provider."""
    name = row.get("model")
    raw = row.get("provider")
    provider = raw if isinstance(raw, str) and raw != "unknown" and _PROVIDER.fullmatch(raw) \
        else None
    # A name that does not fit its provider's family (a gateway or page naming another
    # vendor's model) is dropped, not sealed as observed.
    if isinstance(name, str) and _MODEL.fullmatch(name) \
            and model_view(provider, name)["identification"] == "observed":
        out = {"identification": "observed", "name": name, "source": source}
        if provider:
            out["provider"] = provider
        return out
    if provider:
        return {"identification": "inferred", "provider": provider}
    return {"identification": "unknown"}


def _lenient(verdict: Any) -> Any:
    """Fold a verdict that fails the strict emit check onto the nearest policy word.

    Non-strings pass through (the callers ignore them). A redact or block is never lost.
    The bare mode names ``redact`` and ``block`` pass through too: the proxy and the
    extension write the policy mode as the verdict of a send no rule touched, so folding
    them would turn every clean send into a redaction or a block.
    """
    if not isinstance(verdict, str):
        return verdict
    v = verdict.strip().lower()
    if v in _MODE_WORDS:
        return v
    if v.startswith("redact"):
        return "redacted(1)"
    if v.startswith("block"):
        return "blocked"
    return verdict


def _decision(kind: str, row: Mapping[str, Any]) -> tuple[str, str]:
    """(policy_action, outcome) for one existing row."""
    verdict = _lenient(row.get("verdict"))
    if verdict in _MODE_WORDS and row.get("redactions"):
        verdict = "redacted(1)"  # a mode word beside real redactions: the redaction stands
    if isinstance(verdict, str):
        verdict = verdict.replace("\u2192", "->")
    if kind == "browser.chat.request":
        if isinstance(verdict, str) and verdict.startswith("redacted("):
            return "redact", "sent_redacted"
        return _BROWSER_VERDICT.get(verdict, ("none", "unknown")) if isinstance(verdict, str) \
            else ("none", "unknown")
    if kind == "desktop.chat.request":
        if row.get("action") == "warn":
            return "warn", "sent_redacted" if row.get("redactions") else "sent"
        if isinstance(verdict, str) and verdict.startswith("redacted("):
            return "redact", "sent_redacted"
        if verdict == "observe":
            return "observe", "sent"
        if verdict == "blocked":
            return "block", "blocked"
        return "none", "sent"
    if kind in ("browser.chat.attachment", "desktop.chat.attachment"):
        return {"allowed": ("allow", "uploaded"), "blocked": ("block", "blocked")}.get(
            verdict if isinstance(verdict, str) else "", ("none", "unknown"))
    if kind == "desktop.verdict.denied":
        return "block", "blocked"
    if kind in ("browser.chat.reply", "desktop.chat.response"):
        return "none", "answered"
    if kind == "browser.chat.status":
        return "none", "failed" if row.get("ok") is False else "answered"
    if kind == "tool.call":
        word = row.get("mandate_verdict")
        return _MANDATE.get(word, ("none", "unknown")) if isinstance(word, str) \
            else ("none", "unknown")
    if kind == "tool.result":
        word = row.get("mandate_verdict")
        return _MANDATE.get(word, ("allow", "allowed")) if isinstance(word, str) \
            else ("allow", "allowed")
    if kind == "tool.error":
        err = row.get("error_type")
        word = err[len("mandate_"):] if isinstance(err, str) and err.startswith("mandate_") else ""
        if word == "pending_approval":
            return "pending_approval", "unknown"
        if word in ("blocked", "flagged"):
            return "block", "denied"
        return "none", "failed"  # a runtime failure, not a policy denial
    return "none", "not_applicable"


def _tool(name: Any, status: str, call_id: Any = None) -> dict[str, str]:
    out: dict[str, str] = {"status": status}
    if isinstance(name, str) and _TOOL.fullmatch(name):
        out["name"] = name
    if isinstance(call_id, str) and _CALL.fullmatch(call_id):
        out["call_id"] = call_id
    return out


def adapt_row(row: Mapping[str, Any],
              seen_visits: MutableSet[tuple[str, str]] | None = None) -> list[dict[str, Any]]:
    """Envelope rows for one ledger row (browser.*, desktop.*, tool.*).

    Returns ``[]`` for a kind it does not know. A reply row with ``tools[]``
    yields its response envelope plus one ``ai.tool_call.requested`` per tool.
    When ``seen_visits`` is given, a request row also yields one
    ``ai.app.visited`` envelope per (app, day), recorded in that set.
    """
    if not isinstance(row, Mapping):
        return []
    kind = row.get("kind")
    if not isinstance(kind, str) or kind not in _FIXED:
        return []
    event_type, collector = _FIXED[kind]
    via = row.get("via")
    if kind in _VIA_KINDS and isinstance(via, str):
        collector = _VIA.get(via, collector)
    evidence = "observed"
    if kind == "tool.call":
        evidence = "observed_requested"
    family = kind.split(".", 1)[0]
    base: dict[str, Any] = {}
    for k in _KEEP:
        if k not in row:
            continue
        if k == "not_covered" and row[k] in (False, None, ""):
            continue  # an explicit "covered" marker, not a discovery
        if k not in _ALLOWED[family] or (k == "tools" and kind not in _REPLIES):
            continue  # foreign to this row family: not copied
        if k in _ANSWER_ONLY and kind != "tool.answered":
            continue
        if k == "reported_by" and kind != "tool.reported":
            continue
        if k in _GATE_ONLY and kind in ("tool.answered", "tool.reported"):
            continue
        if k == "not_covered" and isinstance(row[k], str):
            # Real proxy reasons carry commas and the like; fold them onto the schema's
            # character set instead of losing the discovery.
            clean = re.sub(r"[^A-Za-z0-9_ .:-]", " ", row[k])[:60].strip()
            if clean:
                base[k] = clean
            continue
        if k == "text_hmac" and family == "browser" and (kind != "browser.chat.request"
                                                         or not isinstance(row[k], str)):
            continue  # v2: only a request row's real hash; a null says nothing
        if not _CHECKS[k](row[k]):
            continue  # malformed: strip this field only; the event and its verdict still go out
        base[k] = row[k]
    if kind == "desktop.meta" and "not_covered" in base:
        event_type, evidence = "ai.app.discovered", "unobservable_payload"

    app_raw = row.get("app")
    if isinstance(app_raw, str):
        # Schema tags are [a-z0-9_]; fold other spellings (extra-site names,
        # hosts) onto that rather than losing the app.
        tag = re.sub(r"[^a-z0-9_]", "_", app_raw.lower())[:40]
        if _APP.fullmatch(tag):
            base["app"] = tag
    # path/target/reason are free text in the source rows; keep only safe shapes.
    path = row.get("path")
    if isinstance(path, str):
        base["path"] = re.sub(r"[^A-Za-z0-9/_.:-]", "?", re.split(r"[?#]", path, maxsplit=1)[0])[:60]
    target = row.get("target")
    if isinstance(target, str) and _HOST.fullmatch(target.lower()):
        base["target"] = target.lower()
    reason = row.get("reason")
    if isinstance(reason, str) and _REASON.fullmatch(reason):
        base["reason"] = reason
    ident = row.get("identity")
    client = ident.get("client_name") if isinstance(ident, Mapping) else None
    if isinstance(client, str) and _CALL.fullmatch(client):
        base["identity"] = {"client_name": client}  # nested object: keep only this key
    # Decided from the raw row (leniently), so a malformed unrelated field cannot downgrade
    # a block, redact or warn; only the emitted copy is stripped.
    policy, outcome = _decision(kind, row)
    # 2 only where it adds something (a browser request's text_hmac); every other
    # row stays byte-identical v1, so v1 readers are unaffected.
    version = 2 if family == "browser" and "text_hmac" in base else 1
    env: dict[str, Any] = {**base, "kind": kind, "envelope_version": version,
                           "ai_event_type": event_type, "evidence_level": evidence,
                           "collector": collector, "policy_action": policy, "outcome": outcome}
    if kind in ("browser.chat.request", "desktop.chat.request"):
        env["model"] = _model(row, "request_field")
    elif kind in ("browser.chat.reply", "desktop.chat.response"):
        env["model"] = _model(row, "response_field")
    elif kind == "tool.answered":
        # Only the interposer writes this row, after the child server answered. An
        # answer row without a call_id, a valid tool name, a known child_status and
        # the response's size and hash is not evidence of anything.
        named = isinstance(row.get("tool"), str) and _TOOL.fullmatch(row["tool"]) is not None
        status = base.get("child_status")
        if not (named and "call_id" in base and status and "response_chars" in base
                and "response_sha256" in base):
            return []
        if status in ("ok", "tool_error"):
            env["tool"] = {**_tool(row["tool"], "executed", row.get("call_id")),
                           "execution_source": "mcp_child_answer"}
            env["evidence_level"] = "verified"
            env["policy_action"], env["outcome"] = "none", "answered" if status == "ok" else "failed"
        else:
            env.update(ai_event_type="ai.tool.result", collector="mcp_interposer",
                       evidence_level="observed", policy_action="none", outcome="failed")
            env["tool"] = _tool(row["tool"], "result", row.get("call_id"))
    elif kind == "tool.reported":
        named = isinstance(row.get("tool"), str) and _TOOL.fullmatch(row["tool"]) is not None
        if not (named and "call_id" in base and base.get("reported_by") == "app"):
            return []
        env["tool"] = {**_tool(row["tool"], "executed", row.get("call_id")),
                       "execution_source": "instrumented_telemetry"}
        env["evidence_level"] = "observed"  # reported by the app, never verified
        env["policy_action"] = "none"
        env["outcome"] = "failed" if row.get("ok") is False else "answered"
    elif kind.startswith("tool."):
        env["tool"] = _tool(row.get("tool"), "requested" if kind == "tool.call" else "result",
                            row.get("call_id"))
    out = [env]
    if kind == "desktop.chat.response" and row.get("mcp") is True:
        # The proxy's MCP detector (shield_mcp_detect) saw tools/call requests, not a
        # model reply: only the derived tool_call.requested rows go out, never a response.
        # No valid tool name left: fail closed as seen-not-inspected, never silently [].
        out = []
        tools = row.get("tools")
        if not (isinstance(tools, list)
                and any(isinstance(t, str) and _TOOL.fullmatch(t) for t in tools)):
            meta = {k: env[k] for k in ("app", "target", "wall_clock") if k in env}
            return [{**meta, "kind": "desktop.meta", "envelope_version": 1,
                     "ai_event_type": "ai.app.discovered",
                     "evidence_level": "unobservable_payload", "collector": "desktop_proxy",
                     "policy_action": "none", "outcome": "not_applicable",
                     "not_covered": "mcp tools unreadable"}]

    if kind in ("browser.chat.reply", "desktop.chat.response"):
        # Schema: any row with a non-empty tools[] is a tool_call.requested row,
        # so the response envelope drops the list and the derived rows carry it.
        tools = row.get("tools")
        env.pop("tools", None)
        for name in (tools if isinstance(tools, list) else []):
            if isinstance(name, str) and _TOOL.fullmatch(name):
                out.append({**{k: v for k, v in env.items() if k not in ("model", "tool")},
                            "ai_event_type": "ai.tool_call.requested",
                            "evidence_level": "observed_requested",
                            "policy_action": "none", "outcome": "not_applicable",
                            "tool": _tool(name, "requested")})

    app, clock = env.get("app"), row.get("wall_clock")
    if (seen_visits is not None and kind in ("browser.chat.request", "desktop.chat.request")
            and isinstance(app, str) and isinstance(clock, str)):
        key = (app, clock[:10])
        if key not in seen_visits:
            seen_visits.add(key)
            out.append({"kind": kind, "app": app, "envelope_version": 1,
                        "ai_event_type": "ai.app.visited", "evidence_level": "observed",
                        "collector": collector, "policy_action": "none",
                        "outcome": "not_applicable",
                        "wall_clock": clock})
    return out


def _get(event: Any, name: str) -> Any:
    try:
        return event.get(name) if isinstance(event, Mapping) else getattr(event, name, None)
    except Exception:  # noqa: BLE001 - a hostile object must not break the caller
        return None


def adapt_agent_event(event: Any, governed: bool = False) -> dict[str, Any] | None:
    """Derived envelope for a recorder ``AgentEvent`` (or a dict of its fields).

    Never written back into the event payload. ``governed`` marks a
    ``tool_result`` that came from ``@governed_tool``; ``ai.tool.executed`` is used only
    then, and only for a named tool whose result is not an error. Never raises. Other event kinds return ``None``.
    """
    try:
        return _adapt_agent_event(event, governed)
    except Exception:  # noqa: BLE001 - adapters never raise into the recorder
        return None


def _adapt_agent_event(event: Any, governed: bool) -> dict[str, Any] | None:
    kind = _get(event, "kind")
    if kind not in ("tool_use", "tool_result", "mandate_verdict"):
        return None
    env: dict[str, Any] = {"kind": kind, "envelope_version": 1, "collector": "recorder",
                           "evidence_level": "observed", "policy_action": "none",
                           "outcome": "not_applicable"}
    name = _get(event, "tool_name")
    if kind == "tool_use":
        env |= {"ai_event_type": "ai.tool_call.requested", "evidence_level": "observed_requested",
                "tool": _tool(name, "requested", _get(event, "tool_use_id"))}
        model = _get(event, "model")
        if isinstance(model, str) and _MODEL.fullmatch(model):
            m = {"identification": "observed", "name": model, "source": "event_field"}
            provider = _get(event, "provider")
            if isinstance(provider, str) and _PROVIDER.fullmatch(provider):
                m["provider"] = provider
            env["model"] = m
        else:
            env["model"] = {"identification": "unknown"}
    elif kind == "tool_result":
        call_id = _get(event, "tool_use_id")
        payload = _get(event, "payload")
        errored = isinstance(payload, Mapping) and bool(payload.get("is_error"))
        named = isinstance(name, str) and _TOOL.fullmatch(name) is not None
        if governed and named and not errored:
            env |= {"ai_event_type": "ai.tool.executed", "collector": "governed_tool",
                    "evidence_level": "verified",
                    "tool": {**_tool(name, "executed", call_id),
                             "execution_source": "governed_tool"}}
        else:
            env |= {"ai_event_type": "ai.tool.result", "tool": _tool(name, "result", call_id)}
            if errored:
                env["outcome"] = "failed"
    else:
        payload = _get(event, "payload")
        word = payload.get("verdict") if isinstance(payload, Mapping) else None
        policy, outcome = _MANDATE.get(word, ("none", "unknown")) if isinstance(word, str) \
            else ("none", "unknown")
        env |= {"ai_event_type": "ai.policy.evaluated", "policy_action": policy,
                "outcome": outcome}  # no tool: status=requested would force observed_requested
    return env

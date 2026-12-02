"""Recognise a model-API call by the shape of its body, whatever the host.

Pure: no network, no I/O, no input mutation, never raises. Fails closed: any
doubt returns ``None``. Only a short model identifier is ever returned from the
body; no prompt, text or path is copied out.

Shapes (see tests/fixtures/coriqo_contract/desktop.ai.discovered.json):
``chat_messages``, ``prompt_completion``, ``generate_content``, ``sse_delta``.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_BODY_BYTES = 1_048_576
MAX_HEAD_BYTES = 65_536
MAX_DEPTH = 32
MAX_LIST = 10_000
MAX_NODES = 200_000

def _no_constant(_name: str):
    raise ValueError("NaN and Infinity are not JSON")


_MODEL = re.compile(r"[A-Za-z0-9._:/-]{1,64}")  # used with fullmatch: "$" would also accept a trailing newline
#: The model id shape, public for the browser rows Shield ingests (shield.clean_discovered_row). Use with fullmatch.
MODEL_RE = _MODEL
_ROLES = frozenset({"system", "user", "assistant", "tool", "developer", "function", "model"})
_CALLERS = frozenset({"user", "system", "developer"})


def _bounded(obj: Any) -> bool:
    """True if depth, list sizes and node count are within limits."""
    stack = [(obj, 1)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > MAX_DEPTH or nodes > MAX_NODES:
            return False
        if isinstance(cur, dict):
            if len(cur) > MAX_LIST:
                return False
            stack.extend((v, depth + 1) for v in cur.values())
        elif isinstance(cur, list):
            if len(cur) > MAX_LIST:
                return False
            stack.extend((v, depth + 1) for v in cur)
    return True


def _model(doc: dict[str, Any]) -> str | None:
    m = doc.get("model")
    return m if isinstance(m, str) and _MODEL.fullmatch(m) else None


def _is_chat(msgs: Any) -> bool:
    if not isinstance(msgs, list) or not msgs:
        return False
    seen_caller = False
    for m in msgs:
        if not isinstance(m, dict):
            return False
        role = m.get("role")
        if not isinstance(role, str) or role not in _ROLES:
            return False
        if "content" not in m and "tool_calls" not in m and "parts" not in m:
            return False
        if role in _CALLERS:
            seen_caller = True
    return seen_caller


def _is_generate(contents: Any) -> bool:
    if not isinstance(contents, list) or not contents:
        return False
    for c in contents:
        if not isinstance(c, dict):
            return False
        parts = c.get("parts")
        if not isinstance(parts, list) or not parts:
            return False
        if not all(isinstance(p, dict) for p in parts):
            return False
        role = c.get("role")
        if role is not None and role not in _ROLES:
            return False
    return True


def _is_prompt(doc: dict[str, Any]) -> bool:
    p = doc.get("prompt")
    if isinstance(p, str):
        ok = True
    elif isinstance(p, list) and p:
        ok = all(isinstance(x, str) for x in p)
    else:
        ok = False
    return ok and _model(doc) is not None


def _sse(response_head: Any) -> dict[str, Any] | None:
    if isinstance(response_head, (bytes, bytearray)):
        raw = bytes(response_head[:MAX_HEAD_BYTES])
        text = raw.decode("utf-8", "replace")
    elif isinstance(response_head, str):
        text = response_head[:MAX_HEAD_BYTES]
    else:
        return None
    head, sep, rest = text.partition("\r\n\r\n")
    if not sep:
        head, sep, rest = text.partition("\n\n")
    if "text/event-stream" not in head.lower():
        return None
    for line in rest.splitlines()[:50]:
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            doc = json.loads(payload, parse_constant=_no_constant)
        except (ValueError, RecursionError):
            continue
        if not isinstance(doc, dict) or not _bounded(doc):
            continue
        ch = doc.get("choices")
        if isinstance(ch, list) and ch and isinstance(ch[0], dict) and isinstance(ch[0].get("delta"), dict):
            return {"shape": "sse_delta", "model": _model(doc)}
        if doc.get("type") == "content_block_delta" and isinstance(doc.get("delta"), dict):
            return {"shape": "sse_delta", "model": None}
    return None


def detect_shape(
    method: Any,
    content_type: Any,
    body_bytes: Any,
    *,
    response_head: Any = None,
) -> dict[str, Any] | None:
    """Return ``{"shape", "model"}`` if the request/response looks like a model API call."""
    try:
        if response_head is not None:
            hit = _sse(response_head)
            if hit:
                return hit
        if not isinstance(method, str) or method.upper() != "POST":
            return None
        if not isinstance(content_type, str) or "json" not in content_type.lower():
            return None
        if not isinstance(body_bytes, (bytes, bytearray)):
            return None
        if not body_bytes or len(body_bytes) > MAX_BODY_BYTES:
            return None
        try:
            doc = json.loads(bytes(body_bytes), parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return None
        if not isinstance(doc, dict) or not _bounded(doc):
            return None
        if _is_chat(doc.get("messages")):
            return {"shape": "chat_messages", "model": _model(doc)}
        if _is_generate(doc.get("contents")):
            return {"shape": "generate_content", "model": _model(doc)}
        if _is_prompt(doc):
            return {"shape": "prompt_completion", "model": _model(doc)}
        return None
    except Exception:  # noqa: BLE001 - fail closed
        return None

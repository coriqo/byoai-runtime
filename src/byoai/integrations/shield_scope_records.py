"""What is kept about one AI app, decided by a firm's records decision (FINRA P-6).

Coriqo puts a ``scope_records`` block inside the signed managed policy, next to ``register_apps``::

    "scope_records": {"<app name>": {"keep_text": bool, "retention_days": 7|30|90|365, "set_by": "<=100 chars"}}

For an app with an entry, ``keep_text`` and ``retention_days`` replace the policy-wide values for records about that
app. An app without one, or with an entry a device cannot read, uses the policy-wide values. A device reads the
block only when ``scope_records`` is in the signed document's ``locked`` list; a local file can neither set it nor
weaken it. Fields it does not know are ignored; at most 500 entries. A record still carries no page text unless
``keep_text`` is true for its scope. Apps are matched the way ``register_apps`` is (app id, label, host).
Contract: ``docs/internal/p6-scope-records-contract.md`` in the Coriqo repository.
"""
from __future__ import annotations

from typing import Any

from byoai.integrations.shield_register_apps import NAME_MAX, _expand, normalise

KEY = "scope_records"
RETENTION_CHOICES = (7, 30, 90, 365)
MAX_ENTRIES = 500
SET_BY_MAX = 100
#: What a record says when the approver's name is not in the entry.
UNNAMED = "a Coriqo approver"


def _entry(raw: object) -> dict[str, Any] | None:
    """One entry as a device uses it, or None when it cannot be read (the policy-wide values apply)."""
    if not isinstance(raw, dict):
        return None
    keep, days = raw.get("keep_text"), raw.get("retention_days")
    if not isinstance(keep, bool) or isinstance(days, bool) or days not in RETENTION_CHOICES:
        return None
    by = " ".join(raw["set_by"].split())[:SET_BY_MAX] if isinstance(raw.get("set_by"), str) else ""
    return {"keep_text": keep, "retention_days": days, "set_by": by or UNNAMED}


def clean_scope_records(raw: object) -> dict[str, dict[str, Any]] | None:
    """The block as a device will use it: only readable entries, at most 500 (the first 500 by name), unknown
    fields dropped. None when nothing is left. Raises nothing."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, dict[str, Any]] = {}
    for name in sorted(k for k in raw if isinstance(k, str) and 1 <= len(k) <= NAME_MAX and normalise(k)):
        entry = _entry(raw[name])
        if entry:
            out[name] = entry
        if len(out) >= MAX_ENTRIES:
            break
    return out or None


def validate_scope_records(raw: object) -> dict[str, dict[str, Any]]:
    """The strict check for a server that accepts the block: ValueError on anything outside the contract."""
    if not isinstance(raw, dict):
        raise ValueError("scope_records must be an object mapping app name to a records decision")
    if len(raw) > MAX_ENTRIES:
        raise ValueError(f"scope_records holds at most {MAX_ENTRIES} apps")
    out: dict[str, dict[str, Any]] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX or not normalise(name):
            raise ValueError(f"scope_records names are 1 to {NAME_MAX} characters")
        if not isinstance(entry, dict) or _entry(entry) is None:
            raise ValueError("each scope_records entry needs keep_text true or false and retention_days of "
                             + ", ".join(map(str, RETENTION_CHOICES)))
        by = entry.get("set_by", "")
        if not isinstance(by, str) or len(by) > SET_BY_MAX:
            raise ValueError(f"scope_records set_by is text of at most {SET_BY_MAX} characters")
        out[name] = {"keep_text": entry["keep_text"], "retention_days": entry["retention_days"], "set_by": by}
    return out


def match(block: object, *names: str | None) -> tuple[str, dict[str, Any]] | None:
    """(scope name, entry) for the app named by any of ``names`` (an app id, its label, a host; hosts match by the
    same rule as ``register_apps``, so ``chat`` never matches ``chat.example.com``). When two scope names
    normalise alike the stricter entry wins: no text beats text, then the shorter retention."""
    block = clean_scope_records(block)
    if not block:
        return None
    wanted = {normalise(n) for n in _expand(names)}  # type: ignore[arg-type]
    wanted.discard("")
    hits = [(k, v) for k, v in block.items() if normalise(k) in wanted]
    if not hits:
        return None
    hits.sort(key=lambda kv: (kv[1]["keep_text"], kv[1]["retention_days"], kv[0]))
    return hits[0]


def resolve(policy: dict | None, *names: str | None) -> dict[str, Any]:
    """What is kept for a record about this app, and under which decision::

        {"keep_text": bool, "retention_days": int, "scope": <name> | None, "set_by": <text> | None}

    The scope's values when the signed policy has an entry for the app, else the policy-wide values."""
    policy = policy or {}
    hit = match(policy.get(KEY), *names)
    if hit:
        return {"keep_text": hit[1]["keep_text"], "retention_days": hit[1]["retention_days"],
                "scope": hit[0], "set_by": hit[1]["set_by"]}
    days = policy.get("retention_days")
    return {"keep_text": bool(policy.get("keep_text")),
            "retention_days": days if days in RETENTION_CHOICES else 30, "scope": None, "set_by": None}


def stamp(rec: dict[str, Any]) -> dict[str, Any]:
    """The part of :func:`resolve` a record stores: the values it was made under and, for a scoped app, who decided
    ("set by the records decision on <name>" is shown from ``scope``). Never text."""
    out: dict[str, Any] = {"keep_text": rec["keep_text"], "retention_days": rec["retention_days"]}
    if rec["scope"]:
        out["scope"] = rec["scope"]
        out["set_by"] = rec["set_by"]
    return out

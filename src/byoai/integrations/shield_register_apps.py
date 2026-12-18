"""AI apps a firm's tool register has prohibited or restricted (FINRA P-4b).

Coriqo puts a ``register_apps`` block inside the signed managed policy, next to ``apps`` (which stays a
name -> true/false map where false means "not governed")::

    "register_apps": {"<app name>": {"action": "warn" | "block", "reason": "<=200 chars", "decided_by": "<=100 chars"}}

A device reads the block only when ``register_apps`` is in the document's ``locked`` list. A device that does not
know an action treats it as ``warn``; fields it does not know are ignored. At most 500 entries. A record made here
carries the app name and the action, never any page text. Contract:
``docs/internal/p4b-register-apps-contract.md`` in the Coriqo repository.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

KEY = "register_apps"
ACTIONS = ("warn", "block")
MAX_ENTRIES = 500
NAME_MAX = 256
REASON_MAX = 200
DECIDER_MAX = 100
#: The rule name a record carries when an app is on the register.
RULE = "register_app"
_ALNUM = re.compile(r"[^\W_]+")


def _text(value: Any, limit: int) -> str:
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def clean_register_apps(raw: object) -> dict[str, dict[str, str]] | None:
    """The block as a device will use it: only well-formed entries, an unknown action read as ``warn``, text cut to
    its limit, at most 500 entries (the first 500 by name). None when nothing is left. Raises nothing."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, dict[str, str]] = {}
    for name in sorted(k for k in raw if isinstance(k, str) and 1 <= len(k) <= NAME_MAX and normalise(k)):
        entry = raw[name]
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        out[name] = {"action": action if action in ACTIONS else "warn",
                     "reason": _text(entry.get("reason"), REASON_MAX),
                     "decided_by": _text(entry.get("decided_by"), DECIDER_MAX)}
        if len(out) >= MAX_ENTRIES:
            break
    return out or None


EXCEPTION_KEY = "register_exception"
EXCEPTION_REASON_MAX = 500
EXCEPTION_NOTICE = "Tool register is not enforced on computers in observe mode"


def clean_register_exception(raw: object) -> dict[str, str] | None:
    """The signed ``register_exception`` (``{"observe_allowed": true, "reason": "<=500 chars"}``, not locked) as a
    notice: ``{"title", "reason"}``, or None when absent or not switched on. Raises nothing. Shown, never applied."""
    if not isinstance(raw, dict) or not (raw.get("observe_allowed") is True or raw.get("enabled") is True):
        return None
    return {"title": EXCEPTION_NOTICE, "reason": _text(raw.get("reason"), EXCEPTION_REASON_MAX)}


def validate_register_apps(raw: object) -> dict[str, dict[str, str]]:
    """The strict check for a server that accepts the block: ValueError on anything outside the contract."""
    if not isinstance(raw, dict):
        raise ValueError("register_apps must be an object mapping app name to a decision")
    if len(raw) > MAX_ENTRIES:
        raise ValueError(f"register_apps holds at most {MAX_ENTRIES} apps")
    out: dict[str, dict[str, str]] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX or not normalise(name):
            raise ValueError(f"register_apps names are 1 to {NAME_MAX} characters")
        if not isinstance(entry, dict) or entry.get("action") not in ACTIONS:
            raise ValueError("each register_apps entry needs an action of warn or block")
        reason, by = entry.get("reason", ""), entry.get("decided_by", "")
        if not isinstance(reason, str) or len(reason) > REASON_MAX:
            raise ValueError(f"register_apps reason is text of at most {REASON_MAX} characters")
        if not isinstance(by, str) or len(by) > DECIDER_MAX:
            raise ValueError(f"register_apps decided_by is text of at most {DECIDER_MAX} characters")
        out[name] = {"action": entry["action"], "reason": reason, "decided_by": by}
    return out


def normalise(name: str) -> str:
    """The form names are compared in: NFKC, lower case, letters and digits only ("Claude.ai" == "claude ai")."""
    return "".join(_ALNUM.findall(unicodedata.normalize("NFKC", name).casefold()))


_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac"}


def host_names(host: str) -> list[str]:
    """What a host can be called in the register: the host, without ``www.``, each parent domain with at least two
    labels, and the name of the registrable domain (``perplexity`` for ``chat.perplexity.ai``). A subdomain label on
    its own (``chat``) and substrings never count, so a short register name cannot stop an unrelated host."""
    labels = [x for x in host.lower().strip(".").split(".") if x]
    if len(labels) < 2:
        return [host]
    if labels[0] == "www":
        labels = labels[1:]
    out = [".".join(labels[i:]) for i in range(len(labels) - 1)]
    core = labels[-3] if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2 else labels[-2]
    return [*out, core]


def _expand(names: tuple) -> list[str]:
    out: list[str] = []
    for n in names:
        if isinstance(n, str) and n:
            out.extend(host_names(n) if "." in n else [n])
    return out


def match(block: object, *names: str | None) -> tuple[str, dict[str, str]] | None:
    """(register name, entry) for the first of ``names`` (an app id, its label, a host; see :func:`host_names`) the block lists. When two
    register names normalise alike, ``block`` wins over ``warn``."""
    block = clean_register_apps(block)
    if not block:
        return None
    wanted = {normalise(n) for n in _expand(names)}
    wanted.discard("")
    hits = [(k, v) for k, v in block.items() if normalise(k) in wanted]
    if not hits:
        return None
    hits.sort(key=lambda kv: kv[1]["action"] != "block")
    return hits[0]


def apply(action: str, rules: list[str], policy: dict | None, *names: str | None) -> tuple[str, list[str]]:
    """``(action, rules)`` from the text rules, made stricter when the app is on the register. Observe mode only
    logs, as it does for every rule. The added rule is :data:`RULE`: a record shows the app and the action, nothing
    else."""
    policy = policy or {}
    hit = match(policy.get(KEY), *names)
    if not hit:
        return action, rules
    if policy.get("mode") == "observe":
        return action, rules
    stricter = {"log": 0, "redact": 1, "warn": 2, "block": 3}  # the same order as shield.ACTIONS: warn outranks redact
    act = hit[1]["action"]
    return (act if stricter[act] > stricter.get(action, 0) else action), [*rules, RULE]

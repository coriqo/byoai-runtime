"""Work-scope policy keys: ``work_domains``, ``work_tenant_ids``, ``discovery_mode``,
``on_personal_account``.

An admin names the domains and tenant ids that count as work, and whether
discovery of unknown AI hosts is on. The same rules are applied by the
extension (``work-scope.js``); anything that does not validate is refused
here (never coerced) and dropped when reading a stored value.
"""

from __future__ import annotations

import re
from typing import Any

MAX_ITEMS = 1000
DISCOVERY_MODES = ("off", "proxy", "broad")
PERSONAL_APPS = ("claude", "chatgpt", "gemini", "copilot")
PERSONAL_ACTIONS = ("log", "warn", "block")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_TENANT = re.compile(r"^[a-z0-9._:-]{1,128}$")


def _valid_domain(value: Any) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    labels = value.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        return False
    return not labels[-1].isdigit()


def _valid_tenant(value: Any) -> bool:
    return isinstance(value, str) and bool(_TENANT.fullmatch(value))


def _validate_list(raw: Any, key: str, ok, what: str) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError(f"{key} must be a list")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"{key} can list at most {MAX_ITEMS} entries")
    seen: set[str] = set()
    for item in raw:
        if not ok(item):
            raise ValueError(f"{key} entries must be {what}")
        if item in seen:
            raise ValueError(f"{key} lists {item} twice")
        seen.add(item)
    return list(raw)


def validate_work_domains(raw: Any) -> list[str]:
    return _validate_list(raw, "work_domains", _valid_domain,
                          "lower-case bare DNS names with at least two labels")


def validate_work_tenant_ids(raw: Any) -> list[str]:
    return _validate_list(raw, "work_tenant_ids", _valid_tenant,
                          "1 to 128 characters of a-z, 0-9, dot, underscore, colon or hyphen")


def validate_discovery_mode(raw: Any) -> str:
    if raw not in DISCOVERY_MODES:
        raise ValueError("discovery_mode must be " + " or ".join(DISCOVERY_MODES))
    return raw


def _clean_list(raw: Any, ok) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw[:MAX_ITEMS]:
        if ok(item) and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def clean_work_domains(raw: Any) -> list[str]:
    return _clean_list(raw, _valid_domain)


def clean_work_tenant_ids(raw: Any) -> list[str]:
    return _clean_list(raw, _valid_tenant)


def clean_discovery_mode(raw: Any) -> str:
    return raw if raw in DISCOVERY_MODES else "proxy"


def validate_on_personal_account(raw: Any) -> dict[str, str]:
    """``{app: log|warn|block}`` for the apps the account check covers."""
    if not isinstance(raw, dict):
        raise ValueError("on_personal_account must map app names to an action")
    for app, action in raw.items():
        if app not in PERSONAL_APPS:
            raise ValueError("on_personal_account apps must be " + ", ".join(PERSONAL_APPS))
        if action not in PERSONAL_ACTIONS:
            raise ValueError("on_personal_account actions must be " + ", ".join(PERSONAL_ACTIONS))
    return dict(raw)


def clean_on_personal_account(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {a: v for a, v in raw.items() if a in PERSONAL_APPS and v in PERSONAL_ACTIONS}

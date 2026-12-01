"""Site profiles: extra ways to find the message box, send button and send
path on the chat apps the extension already covers, for the ``site_profiles``
policy key.

Chat sites change their pages. A profile lets Shield's policy add selectors
and send paths so the extension keeps up without a new release. A profile
only adds: the extension tries its built-in selectors and paths first and
these after them, so no profile can make a check weaker. It names only apps
the extension already runs on, so it can never make the extension run
somewhere new.

Selectors must name an ``#id`` or an ``[attribute]``; send paths are exact
paths, matched whole. Shape::

    {"chatgpt": {"compose": ["textarea#mobile-composer-prompt"],
                 "send": ["button[data-testid=send-button]"],
                 "chat_paths": ["/backend-anon/f/conversation"]}}
"""

from __future__ import annotations

import re
from typing import Any

SITE_PROFILE_APPS = ("claude", "chatgpt", "gemini", "copilot")
MAX_ITEMS = 5
MAX_SELECTOR_CHARS = 200
_KEYS = ("compose", "send", "chat_paths")
# An exact send path (matched whole by the extension, never as a prefix): starts
# with "/", plain path characters only, no query, looks like a send and is not
# an upload.
_PATH = re.compile(r"/[A-Za-z0-9/_.-]{1,79}")
_SENDISH = re.compile(r"conversation|completion|chat|messages", re.I)
_UPLOADISH = re.compile(r"(^|/)(files?|uploads?|attachments?)(/|$)", re.I)
# One simple selector part: optional tag, then #id / .class / [attr] pieces.
_PART = re.compile(r'(?:[a-z][a-z0-9-]*)?(?:#[A-Za-z0-9_-]+|\.[A-Za-z0-9_-]+'
                   r'|\[[A-Za-z0-9_-]+(?:[~|^$*]?=(?:"[^"\\\[\]]*"|[A-Za-z0-9_-]+))?\])+')
_SPLIT = re.compile(r"\s*>\s*|\s+")

# The same rules as browser_extension/site-profiles.js; a test keeps them in step.


def _good(item: str, key: str) -> bool:
    if key == "chat_paths":
        return bool(_PATH.fullmatch(item) and _SENDISH.search(item) and not _UPLOADISH.search(item))
    # Simple parts joined by a space or ">", each naming an #id or an [attribute]:
    # no commas or :not(), so a selector can never match a bare "button" and make
    # Shield click the wrong thing when it re-sends a cleaned message.
    if not 0 < len(item) <= MAX_SELECTOR_CHARS:
        return False
    return all(_PART.fullmatch(p) and ("#" in p or "[" in p) for p in _SPLIT.split(item))


def _items(value: Any, app: str, key: str, *, strict: bool) -> list[str]:
    if not isinstance(value, list) or (strict and len(value) > MAX_ITEMS):
        if strict:
            raise ValueError(f"site_profiles {app}.{key} must be a list of at most {MAX_ITEMS} items")
        return []
    out: list[str] = []
    for raw in value:
        item = raw.strip(" \t") if isinstance(raw, str) else None  # the same as the extension
        if item is None or not _good(item, key):
            if strict:
                raise ValueError(
                    f"site_profiles {app}.chat_paths items must be exact paths starting with / "
                    "(letters, digits, / _ . -, at most 80 characters, no query) that look like a send and are not an upload" if key == "chat_paths"
                    else f"site_profiles {app}.{key} selectors must be plain CSS of at most "
                         f"{MAX_SELECTOR_CHARS} characters: simple parts joined by a space or >, each naming an #id or an [attribute]")
            continue
        if item not in out:
            out.append(item)
        if len(out) == MAX_ITEMS:
            break
    return out


def _parse(raw: Any, *, strict: bool) -> dict[str, dict[str, list[str]]]:
    if not isinstance(raw, dict):
        if strict:
            raise ValueError("site_profiles must be an object keyed by app")
        return {}
    out: dict[str, dict[str, list[str]]] = {}
    for app, prof in raw.items():
        if app not in SITE_PROFILE_APPS:
            if strict:
                raise ValueError(f"site_profiles app must be one of {', '.join(SITE_PROFILE_APPS)}")
            continue
        if not isinstance(prof, dict) or set(prof) - set(_KEYS):
            if strict:
                raise ValueError(f"site_profiles {app} is an object with compose, send and chat_paths only")
            if not isinstance(prof, dict):
                continue
        entry = {key: _items(prof.get(key), app, key, strict=strict) for key in _KEYS if key in prof}
        if any(entry.values()):
            out[app] = {k: v for k, v in entry.items() if v}
    return out


def validate_site_profiles(raw: Any) -> dict[str, dict[str, list[str]]]:
    """Normalised profiles, or ValueError naming the first bad field (the
    policy write API and the signed policy)."""
    return _parse(raw, strict=True)


def clean_site_profiles(raw: Any) -> dict[str, dict[str, list[str]]]:
    """A stored policy: bad items are dropped one by one (never the whole app),
    at most MAX_ITEMS kept, the same as the extension's cleaner. Never raises."""
    try:
        return _parse(raw, strict=False)
    except Exception:  # noqa: BLE001 - a stored policy must never stop Shield
        return {}

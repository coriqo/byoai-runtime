"""Apps a workspace administrator has blocked ("block this app", ESP-5).

Coriqo puts ``blocked_apps`` inside the signed managed policy, next to ``apps``::

    "blocked_apps": ["chatgpt", "claude"]      # sorted, each a key of the same policy's ``apps``

A device reads the field only when ``blocked_apps`` is in the document's ``locked`` list. Absent means no block
(Coriqo never sends ``[]``). ``apps: {name: false}`` still means "not checked"; a blocked app is refused whatever
``apps`` says about it. The names a device enforces are also what its ``stop_ack`` reports, so both read the same
function: :func:`enforced_names`. Wire shape: ``docs/shield-sync-protocol.md``. A record made here names the app,
never any message text.
"""
from __future__ import annotations

from typing import Any

KEY = "blocked_apps"
CAPABILITY = "blocked_apps"
MAX_NAMES = 50
NAME_MAX = 64
#: Reported as a capability only while this build refuses sends to a blocked app.
ENFORCED = True
#: The only ``shield.protection_state`` reasons that leave a block enforced (record-only mode and no app switched on do
#: not stop the proxy refusing a blocked app). Any other reason, known or not, means the proxy is not checking.
BENIGN_REASONS = frozenset({"policy_monitor_only", "no_apps_enabled"})


def clean_blocked_apps(raw: object, apps: object) -> list[str] | None:
    """The names a device will refuse: strings of 1 to 64 characters that are keys of the same policy's ``apps``,
    de-duplicated and sorted, at most 50. Anything else (not a list, unknown names, non-strings) is ignored.
    None when nothing is left. Raises nothing."""
    if not isinstance(raw, list) or not isinstance(apps, dict):
        return None
    names = sorted({n for n in raw if isinstance(n, str) and 1 <= len(n) <= NAME_MAX and n in apps})
    return names[:MAX_NAMES] or None


def enforced_names(document: Any) -> list[str] | None:
    """The blocked names a stored, signed policy document carries, or None. Only a document that locks the key and
    carries a policy counts, so a document without the field (a newer version that lifted the block) blocks nothing."""
    if not isinstance(document, dict) or KEY not in (document.get("locked") or []):
        return None
    policy = document.get("policy")
    if not isinstance(policy, dict):
        return None
    return clean_blocked_apps(policy.get(KEY), policy.get("apps"))


def enforcing(protection: object) -> bool:
    """Is this Mac refusing sends to a blocked app right now? True only when this build enforces, the protection
    check answered, and every reason it gives is in ``BENIGN_REASONS`` (none at all counts). A failed check, an
    unreadable answer or a reason this code does not know is not enforcing. Raises nothing."""
    try:
        if not ENFORCED or not isinstance(protection, dict):
            return False
        reasons = protection.get("reasons") or []
        return isinstance(reasons, (list, tuple)) and all(str(r) in BENIGN_REASONS for r in reasons)
    except Exception:  # noqa: BLE001
        return False

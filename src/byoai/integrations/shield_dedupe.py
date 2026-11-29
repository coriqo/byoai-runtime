"""Merge one message seen by two collectors into one finding (envelope v2).

A library for consumers of envelope events (Coriqo, an export); local Shield
does not call it today. The browser extension and the desktop proxy can both
see the same send. Their request rows share exactly one content key:
``text_hmac``, the device's keyed hash of the message (``shield.fingerprint``).
An event joins an open finding only when all of these hold:

- same device and the same ``text_hmac`` (a real hash; missing or null never matches),
- the finding has no event from this collector yet (one collector seeing the
  same text twice is two sends),
- within ``window_s`` seconds of the finding's first event.

Of the findings that qualify, the event joins the one closest in time, so a
repeated message is matched to its own send, not an earlier one. Time alone
never merges, and the same second with a different hash never merges. The
merged ``evidence_level`` is the strongest of that one send's inputs, never
stronger: agreement of two collectors is not promoted to ``verified``.

Pure functions: no I/O, inputs are not mutated.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from byoai.integrations.shield_events import EVIDENCE_STRENGTH, HMAC_RE

DEFAULT_WINDOW_S = 5.0
REQUEST_KINDS = frozenset({"browser.chat.request", "desktop.chat.request"})
_FMT = "%Y-%m-%d %H:%M:%S"


def _rank(level: object) -> int:
    """Strength of a level; an unknown one is weakest (below every known level)."""
    return EVIDENCE_STRENGTH.index(level) if level in EVIDENCE_STRENGTH else -1


def strongest(levels: Iterable[object]) -> object:
    """The strongest of ``levels``. Unknown levels count as weakest but are kept:
    if nothing known is present, the (first) unknown one is returned, never dropped."""
    return max(levels, key=_rank, default=None)


def _parse(wc: object) -> datetime | None:
    try:
        return datetime.strptime(wc, _FMT) if isinstance(wc, str) else None
    except ValueError:
        return None


def _key(event: Mapping[str, Any], when: datetime | None) -> tuple[str, str] | None:
    """(device, text_hmac) when this event may merge at all, else None."""
    device = event.get("device_id")
    mac = event.get("text_hmac")
    if (event.get("kind") not in REQUEST_KINDS or not isinstance(device, str) or not device
            or not isinstance(mac, str) or not HMAC_RE.fullmatch(mac)
            or not isinstance(event.get("collector"), str) or when is None):
        return None
    return device, mac


def _finding(group: list[tuple[datetime | None, Mapping[str, Any]]]) -> dict[str, Any]:
    times = [t for t, _ in group if t is not None]
    events = [e for _, e in group]
    first = events[0]
    return {
        "device_id": first.get("device_id"),
        "text_hmac": first.get("text_hmac"),
        "collectors": sorted({e["collector"] for e in events if isinstance(e.get("collector"), str)}),
        "evidence_level": strongest(e.get("evidence_level") for e in events),
        "first_seen": min(times).strftime(_FMT) if times else None,
        "last_seen": max(times).strftime(_FMT) if times else None,
        "events": [dict(e) for e in events],
    }


def dedupe(events: Iterable[Mapping[str, Any]], *,
           window_s: float = DEFAULT_WINDOW_S) -> list[dict[str, Any]]:
    """Group envelope events into findings, in order of each finding's first event.

    Each event needs ``device_id`` (added by the caller: envelopes do not carry
    it), ``kind``, ``collector``, ``wall_clock`` and, to merge, ``text_hmac``.
    An event that cannot merge is a finding on its own.
    """
    if window_s < 0:
        raise ValueError("window_s must be >= 0")
    parsed = [(i, _parse(e.get("wall_clock")), e) for i, e in enumerate(events)]  # once each
    parsed.sort(key=lambda p: (p[1] or datetime.min, p[0]))
    groups: list[list[tuple[datetime | None, Mapping[str, Any]]]] = []
    open_by_key: dict[tuple[str, str], list[list[tuple[datetime | None, Mapping[str, Any]]]]] = {}
    for _, when, ev in parsed:
        key = _key(ev, when)
        if key is None:
            groups.append([(when, ev)])
            continue
        best, best_gap = None, None
        for g in open_by_key.get(key, []):
            first = g[0][0]
            if when is None or first is None:  # _key already refused these
                continue
            gap = abs((when - first).total_seconds())
            if gap <= window_s and ev["collector"] not in {e["collector"] for _, e in g} \
                    and (best_gap is None or gap < best_gap):
                best, best_gap = g, gap
        if best is None:
            best = [(when, ev)]
            groups.append(best)
            open_by_key.setdefault(key, []).append(best)
        else:
            best.append((when, ev))
    return [_finding(g) for g in groups]

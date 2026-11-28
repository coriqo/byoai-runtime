"""Read-only list of the AI apps this device's Shield has seen (U3.5).

One org, one device: it reads this Shield's own ledger, turns each row into its
envelope (``adapt_row``) and groups by app. The evidence level and collector come
from the envelope. An app seen at more than one level shows the *weakest*, so the
screen never claims more than every row behind it carries. Names are matched to the
app catalog by host first, then by app tag; anything else goes to ``unclassified``.
Nothing here raises, and no prompt text, path or host list leaves the process.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from byoai.integrations.shield_events import adapt_row
from byoai.shield_signatures import AppCatalog, AppEntry, load_app_catalog

#: Weakest first. Unknown levels sort as weakest so they are never promoted.
STRENGTH = ("unattested", "unobservable_payload", "inferred", "observed_requested",
            "observed", "verified")
_MAX_BYTES = 8_000_000  # newest part of the ledger only
_SLUG_DROP = re.compile(r"-(web|app|api|api-host|hub|chat)$")

_catalog: AppCatalog | None = None


def _cat() -> AppCatalog:
    global _catalog
    if _catalog is None:
        _catalog = load_app_catalog()
    return _catalog


def _rank(level: str) -> int:
    return STRENGTH.index(level) if level in STRENGTH else -1


def _slug(entry: AppEntry) -> str:
    return _SLUG_DROP.sub("", entry.id.rsplit(".", 1)[-1])


def classify(cat: AppCatalog, tag: str | None, host: str | None) -> AppEntry | None:
    """Catalog entry for a row, or None. A tag must match exactly one entry."""
    candidates = [h for h in (host, tag.replace("_", ".") if tag else None) if h and "." in h]
    for h in candidates:
        for e in cat.entries:
            if h in e.hosts:
                return e
    if tag:
        want = tag.replace("_", "-")
        hits = [e for e in cat.entries if _slug(e) == want]
        if len(hits) == 1:
            return hits[0]
    return None


def _read_rows(ledger: Path) -> list[dict]:
    try:
        with ledger.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - _MAX_BYTES))
            raw = f.read()
    except OSError:
        return []
    lines = raw.decode("utf-8", "replace").splitlines()
    if size > _MAX_BYTES:
        lines = lines[1:]  # first line is cut
    out: list[dict] = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


def build_apps(rows: Iterable[Mapping[str, Any]], cat: AppCatalog | None = None) -> dict[str, Any]:
    cat = cat if cat is not None else _cat()
    groups: dict[str, dict[str, Any]] = {}
    seen_visits: set[tuple[str, str]] = set()
    for row in rows:
        try:
            envs = adapt_row(row, seen_visits)
        except Exception:  # noqa: BLE001 - one bad row must not hide the rest
            continue
        for env in envs:
            if env.get("ai_event_type") == "ai.collector.health":
                continue
            tag, host = env.get("app"), env.get("target")
            tag = tag if isinstance(tag, str) else None
            host = host if isinstance(host, str) else None
            if not tag and not host:
                continue
            entry = classify(cat, tag, host)
            key = entry.id if entry else f"unclassified:{tag or host}"
            g = groups.setdefault(key, {
                "key": key, "name": tag or host, "catalog_id": None, "vendor": None,
                "category": None, "nature": None, "tier": None, "verified": False,
                "evidence_levels": set(), "collectors": set(), "events": 0,
                "first_seen": None, "last_seen": None,
            })
            if entry:
                g.update(name=_slug(entry), catalog_id=entry.id,
                         vendor=entry.vendor, category=entry.category, nature=entry.nature,
                         tier=entry.tier, verified=entry.verified)
            if isinstance(env.get("evidence_level"), str):
                g["evidence_levels"].add(env["evidence_level"])
            if isinstance(env.get("collector"), str):
                g["collectors"].add(env["collector"])
            g["events"] += 1
            clock = env.get("wall_clock")
            if isinstance(clock, str):
                g["first_seen"] = min(filter(None, (g["first_seen"], clock)))
                g["last_seen"] = max(filter(None, (g["last_seen"], clock)))
    apps = []
    for g in groups.values():
        levels = sorted(g.pop("evidence_levels"), key=_rank)
        g["evidence_levels"] = levels
        g["evidence"] = levels[0] if levels else "unattested"
        g["collectors"] = sorted(g["collectors"])
        apps.append(g)
    apps.sort(key=lambda a: (a["catalog_id"] is None, -a["events"], a["key"]))
    return {
        "apps": [a for a in apps if a["catalog_id"]],
        "unclassified": [a for a in apps if not a["catalog_id"]],
        "catalog_error": cat.error,
    }


_cache: dict[Path, tuple[tuple[int, int], dict[str, Any]]] = {}


def apps_view(ledger: Path) -> dict[str, Any]:
    """What ``GET /api/seen-apps`` returns. Cached per ledger until its size or mtime changes,
    so the screen's poll does not re-parse an unchanged ledger. Callers must not mutate it."""
    try:
        st = ledger.stat()
        sig = (st.st_size, st.st_mtime_ns)
    except OSError:
        _cache.pop(ledger, None)
        return build_apps([])
    hit = _cache.get(ledger)
    if hit and hit[0] == sig:
        return hit[1]
    out = build_apps(_read_rows(ledger))
    _cache[ledger] = (sig, out)
    return out

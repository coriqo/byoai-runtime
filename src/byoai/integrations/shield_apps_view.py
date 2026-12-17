"""Read-only list of the AI apps this device's Shield has seen (U3.5).

One org, one device: it reads this Shield's own ledger, turns each row into its
envelope (``adapt_row``) and groups by app. The evidence level and collector come
from the envelope. An app seen at more than one level shows the *weakest*, so the
screen never claims more than every row behind it carries. Names are matched to the
app catalog by host first, then by app tag; anything else goes to ``unclassified``.
Nothing here raises, and no prompt text, path or host list leaves the process.

Per app it also derives the local approval status (``shield_policy_outcome``), the apps a
``byoai-shield discover`` report found installed (labelled as not seen in traffic) and a
policy outcome. Employee, department and device filters are org-level, not here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from byoai.integrations import shield_netwatch as netwatch
from byoai.integrations import shield_policy_outcome as po
from byoai.integrations.shield_events import adapt_row
from byoai.shield_signatures import AppCatalog, AppEntry, load_app_catalog, model_host_entry

#: Weakest first. Unknown levels sort as weakest so they are never promoted.
STRENGTH = ("unattested", "unobservable_payload", "inferred", "observed_requested",
            "observed", "verified")
_MAX_BYTES = 8_000_000  # newest part of the ledger only
_SLUG_DROP = re.compile(r"-(web|app|api|api-host|hub|chat)$")

#: Entries that come from the model-endpoint list (not the app list); named by vendor.
_MODEL_FILE_IDS = frozenset({"model.openai.api", "model.anthropic.messages",
                             "model.google.generate-content", "model.mistral.chat-completions",
                             "model.azure-openai.chat"})

_catalog: AppCatalog | None = None


def _cat() -> AppCatalog:
    global _catalog
    if _catalog is None:
        _catalog = load_app_catalog()
    return _catalog


def catalog() -> AppCatalog:
    return _cat()


def _rank(level: str) -> int:
    return STRENGTH.index(level) if level in STRENGTH else -1


def _slug(entry: AppEntry) -> str:
    if entry.id.startswith("model.") and entry.id in _MODEL_FILE_IDS:
        return entry.id.split(".")[1]  # model.azure-openai.chat -> azure-openai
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
    # Last: the model-API list (OpenAI, Anthropic, Gemini API, Azure OpenAI hosts). The
    # app catalog wins, and an unknown host or tag still falls through to None.
    return model_host_entry(host, tag) if host else (model_host_entry(None, tag) if tag else None)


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


DISCOVER_FILE = "discover.json"  # `byoai-shield discover --out <ledger dir>/discover.json`
_UNMATCHED = "chat traffic not recognised"


def _clock(env: Mapping[str, Any]) -> str | None:
    """Local ``YYYY-MM-DD HH:MM:SS`` for an envelope: ``wall_clock``, else a browser row's
    UTC ``sent_at`` converted the way the feed shows it."""
    c = env.get("wall_clock")
    if isinstance(c, str):
        return c
    sent = env.get("sent_at")
    if isinstance(sent, str):
        try:
            when = datetime.fromisoformat(sent.replace("Z", "+00:00"))
            return (when.astimezone() if when.tzinfo else when).strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OverflowError, OSError):
            return None
    return None


def _group(groups: dict[str, dict[str, Any]], cat: AppCatalog, tag: str | None,
           host: str | None) -> dict[str, Any]:
    entry = classify(cat, tag, host)
    key = entry.id if entry else f"unclassified:{tag or host}"
    from_model_list = entry is not None and entry.id in _MODEL_FILE_IDS
    if from_model_list and entry is not None:
        # Per-tenant hosts: one group per host, so one approval cannot cover every tenant.
        key = f"{entry.id}:{host or tag}"
    g = groups.setdefault(key, {
        "key": key, "name": tag or host, "catalog_id": None, "vendor": None,
        "category": None, "nature": None, "tier": None, "verified": False,
        "evidence_levels": set(), "collectors": set(), "events": 0, "messages": 0,
        "first_seen": None, "last_seen": None, "installed": False,
        "programs": set(), "_tags": set(), "_gaps": set(), "_enforced": 0, "_unreadable": 0, "_slug": None,
    })
    if entry:
        g.update(name=_slug(entry), catalog_id=entry.id, vendor=entry.vendor,
                 category=entry.category, nature=entry.nature, tier=entry.tier,
                 verified=entry.verified, _slug=None if from_model_list else _slug(entry))
        if from_model_list:
            g["name"] = host or tag
    return g


def build_apps(rows: Iterable[Mapping[str, Any]], cat: AppCatalog | None = None, *,
               approvals: Mapping[str, str] | None = None,
               discovered: Iterable[Mapping[str, Any]] = (),
               since: str = "", until: str = "") -> dict[str, Any]:
    """Inventory from ledger rows (oldest first). ``since``/``until`` are inclusive local
    dates; only rows in that period count. ``discovered`` are scanner items: an app found
    there but not in traffic lands in ``installed_only``."""
    from byoai.integrations.shield import COVERED_APPS  # lazy: shield imports this module

    cat = cat if cat is not None else _cat()
    approvals = approvals or {}
    groups: dict[str, dict[str, Any]] = {}
    seen_visits: set[tuple[str, str]] = set()
    unmatched: dict[str, str] = {}  # app tag -> reason, cleared when a send reads again
    for row in rows:
        if isinstance(row, Mapping) and row.get("kind") == netwatch.KIND:
            _add_connection(groups, cat, row, since, until)
            continue
        try:
            envs = adapt_row(row, seen_visits)
        except Exception:  # noqa: BLE001 - one bad row must not hide the rest
            continue
        raw_kind = row.get("kind") if isinstance(row, Mapping) else None
        for env in envs:
            tag, host = env.get("app"), env.get("target")
            tag = tag if isinstance(tag, str) else None
            host = host if isinstance(host, str) else None
            if not tag and not host:
                continue
            clock = _clock(env)
            if (since or until) and not (
                    clock and (not since or clock[:10] >= since)
                    and (not until or clock[:10] <= until)):
                continue
            health = env.get("ai_event_type") == "ai.collector.health"
            if health:
                if tag and env.get("kind") == "browser.health.unmatched":
                    unmatched[tag] = _UNMATCHED
                    _group(groups, cat, tag, host)["_gaps"].add(_UNMATCHED)
                continue
            g = _group(groups, cat, tag, host)
            if tag:
                g["_tags"].add(tag)
                if env.get("kind") == "browser.chat.request" and tag in unmatched \
                        and env.get("chars") is not None:
                    del unmatched[tag]
                    g["_gaps"].discard(_UNMATCHED)
            if isinstance(env.get("evidence_level"), str):
                g["evidence_levels"].add(env["evidence_level"])
            if isinstance(env.get("collector"), str):
                g["collectors"].add(env["collector"])
            if env.get("ai_event_type") == "ai.app.discovered" or env.get("not_covered"):
                g["_gaps"].add(str(env.get("not_covered") or "not inspected"))
            if env.get("ai_event_type") == "ai.model.requested":
                g["messages"] += 1
            if env.get("policy_action") in ("block", "redact", "warn") \
                    and env.get("outcome") != "unknown":
                g["_enforced"] += 1
            if isinstance(raw_kind, str) and po.row_unreadable(raw_kind, row) \
                    and env.get("ai_event_type") != "ai.app.visited":
                g["_unreadable"] += 1
            g["events"] += 1
            if clock:
                g["first_seen"] = min(filter(None, (g["first_seen"], clock)))
                g["last_seen"] = max(filter(None, (g["last_seen"], clock)))
    installed_only = _fold_discovered(groups, cat, discovered, since, until)

    apps = []
    for g in groups.values():
        levels = sorted(g.pop("evidence_levels"), key=_rank)
        g["evidence_levels"] = levels
        g["evidence"] = levels[0] if levels else "unattested"
        g["collectors"] = sorted(g["collectors"])
        g["programs"] = sorted(g["programs"])
        _finish(g, approvals, COVERED_APPS, unmatched)
        apps.append(g)
    apps.sort(key=lambda a: (a["catalog_id"] is None, -a["events"], a["key"]))
    return {
        "apps": [a for a in apps if a["catalog_id"]],
        "unclassified": [a for a in apps if not a["catalog_id"]],
        "installed_only": [_finish_installed(g, approvals) for g in installed_only],
        "catalog_error": cat.error,
    }


def _add_connection(groups: dict[str, dict[str, Any]], cat: AppCatalog, row: Mapping[str, Any],
                    since: str, until: str) -> None:
    """A connection ``shield_netwatch`` saw. Not an envelope row: that contract has no collector
    for it. It shows the app was connected, never a message, so the evidence is ``inferred``."""
    seen = netwatch.clean_row(dict(row))
    clock = _clock(row)
    if seen is None or ((since or until) and not (
            clock and (not since or clock[:10] >= since) and (not until or clock[:10] <= until))):
        return
    g = _group(groups, cat, None, seen["host"])
    possible = seen["match"] == "shared_address"
    name = netwatch.PROGRAM_LABEL.get(seen["program"], seen["program"])
    g["programs"].add(f"{name} (possible)" if possible else name)
    g["evidence_levels"].add("inferred")
    g["collectors"].add("network_watch")
    g["_gaps"].add("address shared with other sites" if possible else "connection seen, content not read")
    g["events"] += 1
    if clock:
        g["first_seen"] = min(filter(None, (g["first_seen"], clock)))
        g["last_seen"] = max(filter(None, (g["last_seen"], clock)))


def _fold_discovered(groups: dict[str, dict[str, Any]], cat: AppCatalog,
                     discovered: Iterable[Mapping[str, Any]], since: str,
                     until: str) -> list[dict[str, Any]]:
    """Mark apps the scanner found. An app also in traffic gains the ``scanner`` collector
    and ``installed``; one not in traffic is returned for ``installed_only``. A report is
    a point in time, so a period filter drops it unless the report falls inside."""
    found: dict[str, dict[str, Any]] = {}
    for item in discovered:
        if not isinstance(item, Mapping) or item.get("kind") not in ("app", "runtime"):
            continue
        tag = item.get("app") if item.get("kind") == "app" else item.get("runtime")
        if not isinstance(tag, str) or not tag:
            continue
        at = item.get("_found_at")
        if (since and isinstance(at, str) and at[:10] < since) or (
                until and isinstance(at, str) and at[:10] > until):
            continue
        entry = classify(cat, tag, None)
        key = entry.id if entry else f"unclassified:{tag}"
        if key in groups:
            groups[key]["installed"] = True
            groups[key]["collectors"].add("scanner")
            continue
        g = found.get(key)
        if g is None:
            g = found[key] = {
                "key": key, "name": _slug(entry) if entry else tag,
                "catalog_id": entry.id if entry else None,
                "vendor": entry.vendor if entry else None,
                "category": entry.category if entry else None,
                "nature": entry.nature if entry else None,
                "tier": entry.tier if entry else None,
                "verified": entry.verified if entry else False,
                "found_at": at if isinstance(at, str) else None, "_tag": tag,
                "_slug": _slug(entry) if entry else None,
            }
    return list(found.values())


def _status(approvals: Mapping[str, str], g: Mapping[str, Any], tag: str | None) -> str:
    return po.approval_for(approvals, g.get("catalog_id"), g.get("_slug"), tag, *(g.get("_tags") or ()))


def _finish(g: dict[str, Any], approvals: Mapping[str, str],
            covered_apps: tuple[str, ...], unmatched: Mapping[str, str]) -> None:
    tags = g.pop("_tags")
    gaps = g.pop("_gaps")
    enforced, unreadable = g.pop("_enforced"), g.pop("_unreadable")
    slug = g.pop("_slug")
    g["approval"] = po.approval_for(approvals, g["catalog_id"], slug, g["name"], *tags)
    reasons = sorted(gaps)
    # Covered only if every tag a collector wrote for this app is one Shield reads. An app
    # seen only by host (no tag), or only as a not-covered meta row, is not covered.
    covered = bool(tags) and all(t in covered_apps for t in tags) and not reasons
    if not tags:
        reasons.append("not inspected by any collector")
    elif not all(t in covered_apps for t in tags):
        reasons.append("payload not readable for this app")
    g["coverage"] = {"covered": covered, "gaps": sorted(set(reasons))}
    d = po.decide(enforced=enforced > 0, restricted=g["approval"] == "unapproved",
                  covered=covered, readable=unreadable == 0)
    g["policy"] = {**d, "enforced_events": enforced, "unreadable_events": unreadable}


def _finish_installed(g: dict[str, Any], approvals: Mapping[str, str]) -> dict[str, Any]:
    tag = g.pop("_tag")
    slug = g.pop("_slug")
    g["approval"] = po.approval_for(approvals, g["catalog_id"], slug, g["name"], tag)
    g["status"] = "found installed, not seen in traffic"
    # Installed is not used: no violation can be shown, and nothing was looked at.
    g["policy"] = {"outcome": "insufficient_evidence", "reasons": ["not_seen_in_traffic"],
                   "enforced_events": 0, "unreadable_events": 0}
    return g


def filter_view(view: dict[str, Any], *, app: str = "", vendor: str = "",
                approval: str = "") -> dict[str, Any]:
    """Apply the app, vendor and approval filters. Matching is exact and case-insensitive:
    ``app`` against the app name, key or catalog id."""
    app, vendor = app.strip().lower(), vendor.strip().lower()

    def ok(a: Mapping[str, Any]) -> bool:
        return ((not app or app in (str(a.get("name", "")).lower(), str(a.get("key", "")).lower(),
                                    str(a.get("catalog_id") or "").lower()))
                and (not vendor or str(a.get("vendor") or "").lower() == vendor)
                and (approval not in po.APPROVALS or a.get("approval") == approval))

    return {**view, **{k: [a for a in view[k] if ok(a)]
                       for k in ("apps", "unclassified", "installed_only")}}


def _read_discovered(path: Path) -> list[dict[str, Any]]:
    """Items of a local ``byoai-shield discover`` report, each stamped with when the report
    was made. Paths and arguments in the report are never copied out. Never raises."""
    try:
        if path.stat().st_size > 2_000_000:
            return []
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = doc.get("items") if isinstance(doc, dict) else None
    at = doc.get("generated_at") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return []
    if not (isinstance(at, str) and po.SAFE_DATE.fullmatch(at)):
        at = None

    def safe(v: Any) -> str | None:
        return v if isinstance(v, str) and po.SAFE_TAG.fullmatch(v) else None

    return [{"kind": i.get("kind"), "app": safe(i.get("app")), "runtime": safe(i.get("runtime")),
             "_found_at": at} for i in items if isinstance(i, dict)]


def _sig(path: Path) -> tuple[int, int]:
    try:
        st = path.stat()
        return (st.st_size, st.st_mtime_ns)
    except OSError:
        return (0, 0)


_cache: dict[tuple[Path, str, str], tuple[tuple, dict[str, Any]]] = {}


def apps_view(ledger: Path, params: Mapping[str, str] | None = None) -> dict[str, Any]:
    """What ``GET /api/seen-apps`` returns. ``params`` (all optional): ``since`` and
    ``until`` (local dates, inclusive), ``app``, ``vendor``, ``approval``. Cached per
    ledger and period until the ledger, approval list or discover report changes, so the
    screen's poll does not re-parse an unchanged ledger. Callers must not mutate it."""
    params = params or {}
    since, until = params.get("since", "")[:10], params.get("until", "")[:10]
    approval_path = ledger.parent / po.APPROVAL_FILE
    discover_path = ledger.parent / DISCOVER_FILE
    sig = (_sig(ledger), _sig(approval_path), _sig(discover_path))
    hit = _cache.get((ledger, since, until))
    if hit and hit[0] == sig:
        base = hit[1]
    else:
        loaded = po.load_approvals(approval_path)
        rows = _read_rows(ledger) if sig[0] != (0, 0) else []
        base = build_apps(rows, approvals=loaded["entries"], since=since, until=until,
                          discovered=_read_discovered(discover_path))
        base["approval_error"] = loaded["error"]
        base["approvals_configured"] = bool(loaded["entries"])
        base["scope"] = "this computer"
        base["org_filters"] = "Employee, department and device filters are org-level (Coriqo)."
        _cache[(ledger, since, until)] = (sig, base)
        if len(_cache) > 32:
            _cache.pop(next(iter(_cache)))
    if not any(params.get(k) for k in ("app", "vendor", "approval")):
        return base
    return filter_view(base, app=params.get("app", ""), vendor=params.get("vendor", ""),
                       approval=params.get("approval", ""))

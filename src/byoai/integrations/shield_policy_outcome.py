"""Per-computer policy outcomes and the local application approval list.

Three outcomes, never ``compliant``:

* ``violation``: an enforced rule actually fired (a blocked or redacted secret, a stopped
  file, an app the local approval list marks ``unapproved``).
* ``no_violation_observed``: the app was covered, the payload was read, and nothing fired.
  It says what Shield saw, not that the activity was fine.
* ``insufficient_evidence``: Shield could not look (an app on a not-covered list, a payload it
  could not read, a rule that was never run). A missing collector never reads clean.

Precedence is violation, then insufficient_evidence, then no_violation_observed. Nothing here
raises, reads message text, or touches the ledger, seal or policy bytes.

The approval list is a local file, ``app_approval.json`` next to the ledger::

    {"approved": ["app.anthropic.claude-web"], "unapproved": ["chatgpt"]}

Each entry is an app catalog id or the app tag a collector writes. Anything not listed is
``unreviewed``; an entry in both lists is ``unapproved``. A file that cannot be read leaves
everything ``unreviewed`` and says so (``error``); it never approves anything.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

OUTCOMES = ("violation", "no_violation_observed", "insufficient_evidence")
APPROVALS = ("approved", "unapproved", "unreviewed")
APPROVAL_FILE = "app_approval.json"
_MAX_BYTES = 200_000
_ENTRY = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,100}$")

#: Enforcement words a feed row's ``verdict`` can carry. The bare mode names ``observe``,
#: ``redact`` and ``block`` are not among them: the proxy and the extension write the
#: policy mode as the verdict of a send no rule touched, so they mean "nothing fired".
_ENFORCED = re.compile(r"^(blocked|redacted\(\d+\)|warned(?:->|\u2192).*)$")


#: What a discover item's app name and a report's timestamp must look like to be shown.
SAFE_TAG = _ENTRY
SAFE_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ][0-9:.]{4,12}Z?$")


def row_unreadable(kind: str, r: Mapping[str, Any]) -> bool:
    """True when Shield could not check this row's payload: a send with no rule names, a
    file it did not scan. The same test serves the feed and the app inventory."""
    if kind == "desktop.chat.request":
        return r.get("flags") is None and not isinstance(r.get("prompt"), str)
    if kind == "browser.chat.request":
        return not isinstance(r.get("flags"), list)
    if kind in ("browser.chat.attachment", "desktop.chat.attachment"):
        return r.get("scanned") is not True
    if kind == "tool.call":
        return r.get("flags") is None and not isinstance(r.get("input_preview"), str)
    return False


def load_approvals(path: Path | None) -> dict[str, Any]:
    """``{"entries": {id: approved|unapproved}, "error": str | None}``. Never raises."""
    if path is None or not path.exists():
        return {"entries": {}, "error": None}
    try:
        if path.stat().st_size > _MAX_BYTES:
            return {"entries": {}, "error": "approval list too large"}
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"entries": {}, "error": "approval list unreadable"}
    if not isinstance(doc, dict):
        return {"entries": {}, "error": "approval list is not an object"}
    entries: dict[str, str] = {}
    for status in ("approved", "unapproved"):  # unapproved last: it wins a conflict
        names = doc.get(status, [])
        if not isinstance(names, list):
            return {"entries": {}, "error": f"'{status}' must be a list"}
        for n in names:
            if isinstance(n, str) and _ENTRY.fullmatch(n.strip().lower()):
                entries[n.strip().lower()] = status
    return {"entries": entries, "error": None}


def approval_for(entries: Mapping[str, str], *names: str | None) -> str:
    """Status for an app known by any of ``names`` (catalog id, tag, slug). An unapproved
    match beats an approved one, so a broad entry cannot hide a restriction."""
    hits = {entries[n.lower()] for n in names if n and n.lower() in entries}
    if "unapproved" in hits:
        return "unapproved"
    return "approved" if "approved" in hits else "unreviewed"


def decide(*, enforced: bool, restricted: bool, covered: bool, readable: bool,
           rule_hit: bool = False) -> dict[str, Any]:
    """The outcome and the reasons behind it. Violation > insufficient > no violation."""
    reasons: list[str] = []
    if enforced:
        reasons.append("enforced_rule_fired")
    if restricted:
        reasons.append("restricted_app")
    if not covered:
        reasons.append("app_not_covered")
    if not readable:
        reasons.append("payload_not_read")
    if enforced or restricted:
        outcome = "violation"
    elif not covered or not readable:
        outcome = "insufficient_evidence"
    else:
        outcome = "no_violation_observed"
        if rule_hit:
            reasons.append("rule_hit_not_enforced")
    return {"outcome": outcome, "reasons": reasons}


def item_outcome(item: Mapping[str, Any], *, approval: str, covered_apps: tuple[str, ...],
                 uncovered_reason: str | None) -> dict[str, Any]:
    """Outcome for one feed row. ``item`` is a Feed item with the private ``_app`` and
    ``_unreadable`` markers set when the row was absorbed."""
    verdict = item.get("verdict")
    enforced = (item.get("status") == "blocked" or bool(item.get("_warned"))
                or (isinstance(verdict, str) and _ENFORCED.fullmatch(verdict) is not None))
    rule_hit = bool(item.get("flags"))
    app = item.get("_app")
    if item.get("source") == "mcp":
        # The MCP gateway is the collector for a tool call: judged on what its row shows.
        return decide(enforced=enforced, restricted=False, covered=True,
                      readable=not item.get("_unreadable"), rule_hit=rule_hit)
    covered = bool(app) and app in covered_apps and not uncovered_reason
    readable = not item.get("_unreadable")
    return decide(enforced=enforced, restricted=approval == "unapproved",
                  covered=covered, readable=readable, rule_hit=rule_hit)

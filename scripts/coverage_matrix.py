#!/usr/bin/env python3
"""Print what Shield covers, derived from the code and nothing else.

    python3 scripts/coverage_matrix.py

Inputs, read at run time (nothing is copied by hand):
  - HOSTS and NOT_COVERED in src/byoai/integrations/shield_proxy.py
  - the site table in src/byoai/browser_extension/shield-sites.js

Every cell is one of: pass, honest-gap, fail. When the code does not prove a
cell, it is honest-gap. This script runs no traffic, so every basis is
"by code"; nothing printed here means "tested live". Exit 0 unless the inputs
cannot be read. See docs/coverage.md for what each cell means.
"""
from __future__ import annotations

import fnmatch
import functools
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITES_JS = ROOT / "src" / "byoai" / "browser_extension" / "shield-sites.js"

if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from byoai.integrations.shield_proxy import HOSTS, NOT_COVERED, app_for_host  # noqa: E402

PASS, GAP, FAIL = "pass", "honest-gap", "fail"
BASIS = "by code"

SCENARIOS: tuple[tuple[str, str], ...] = (
    ("personal_chat", "Personal chat site"),
    ("pasted_details", "Pasted customer details"),
    ("native_desktop", "Native desktop app"),
    ("mcp_tool", "Agent calling an MCP tool"),
    ("auditor_proof", "Proof for an auditor"),
)


@dataclass(frozen=True)
class Subject:
    kind: str                 # "browser" (extension gate), "proxy", "pinned"
    host: str
    app: str
    verified: bool = False    # proxy: format checked against live traffic
    gate_ready: bool = False  # browser: message box and send selectors exist
    optional: bool = False    # browser: site table marks it optional
    contradicts: bool = False  # pinned: also matches a covered host pattern


@functools.lru_cache(maxsize=1)
def load_sites() -> list[dict]:
    """The `sites` array from the generated JS literal, parsed as JSON."""
    text = SITES_JS.read_text(encoding="utf-8")
    match = re.search(r"const sites = (\{.*?\n  \})\n", text, re.S)
    if match is None:
        raise SystemExit(f"coverage_matrix: no sites literal in {SITES_JS}")
    return json.loads(match.group(1))["sites"]


def subjects() -> list[Subject]:
    rows: list[Subject] = []
    sites = load_sites()
    for site in sites:
        for host in site.get("hosts", []):
            rows.append(Subject(
                kind="browser",
                host=host,
                app=site["app"],
                gate_ready=bool(site.get("compose")) and bool(site.get("send")),
                optional=bool(site.get("optional", False)),
            ))
    for entry in HOSTS:
        rows.append(Subject(
            kind="proxy",
            host=entry["host"],
            app=entry["app"],
            verified=bool(entry["verified"]),
        ))
    for entry in NOT_COVERED:
        bare = entry["host"].lstrip("*.")
        parts = bare.split(".")
        name = parts[-2] if len(parts) >= 2 else bare
        rows.append(Subject(
            kind="pinned",
            host=entry["host"],
            app=name.capitalize(),
            contradicts=app_for_host(bare) is not None,
        ))
    return rows


def browser_apps() -> set[str]:
    return {site["app"] for site in load_sites()}


def is_pinned(host: str) -> bool:
    return any(fnmatch.fnmatch(host, e["host"]) or host == e["host"].lstrip("*.") for e in NOT_COVERED)


def cell(scenario: str, s: Subject, chat_apps: set[str]) -> str:
    """One cell. Anything the code does not prove is honest-gap, never pass."""
    if s.kind == "pinned":
        return FAIL if s.contradicts else GAP
    if is_pinned(s.host):
        return FAIL  # a pinned app cannot be inspected; a row that claims it is a contradiction
    if s.kind == "browser":
        if scenario in ("personal_chat", "pasted_details"):
            if s.gate_ready:
                return PASS
            return GAP if s.optional else FAIL
        return GAP
    # proxy host
    if scenario in ("native_desktop", "auditor_proof"):
        return GAP
    if not s.verified:
        return GAP  # fixture from public docs, never captured
    if scenario == "pasted_details":
        return PASS  # the proxy parses request bodies on verified hosts
    return GAP  # personal_chat and mcp_tool: nothing in the code ties this host to that path


def rollup(cells: list[str]) -> str:
    if FAIL in cells:
        return FAIL
    if cells and all(c == PASS for c in cells):
        return PASS
    return GAP


def main() -> int:
    subs = subjects()
    chat_apps = browser_apps()
    grid = {
        (key, i): cell(key, s, chat_apps) for key, _ in SCENARIOS for i, s in enumerate(subs)
    }

    print("Shield coverage matrix. Cells: pass, honest-gap, fail. Basis: by code (no traffic run).")
    print()
    print("## Scenarios")
    print()
    print("| Scenario | Cell | Basis | Hosts pass / gap / fail |")
    print("|---|---|---|---|")
    for key, label in SCENARIOS:
        cells = [grid[(key, i)] for i in range(len(subs))]
        counts = (cells.count(PASS), cells.count(GAP), cells.count(FAIL))
        print(f"| {label} | {rollup(cells)} | {BASIS} | {counts[0]} / {counts[1]} / {counts[2]} |")
    print()
    print("## Hosts")
    print()
    header = ["Host", "Kind", "App"] + [label for _, label in SCENARIOS] + ["Basis"]
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for i, s in enumerate(subs):
        row = [s.host, s.kind, s.app] + [grid[(key, i)] for key, _ in SCENARIOS] + [BASIS]
        print("| " + " | ".join(row) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())

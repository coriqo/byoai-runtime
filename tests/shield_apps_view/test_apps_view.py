"""U3.5: the Applications tab's data. Evidence never rises above what a row carries."""

from __future__ import annotations

import json

from byoai.integrations.shield_apps_view import STRENGTH, apps_view, build_apps, classify
from byoai.shield_signatures import load_app_catalog

CAT = load_app_catalog()


def row(kind, app=None, target=None, clock="2026-11-28 10:00:00", **kw):
    r = {"kind": kind, "wall_clock": clock, **kw}
    if app:
        r["app"] = app
    if target:
        r["target"] = target
    return r


def by_key(out):
    return {a["key"]: a for a in out["apps"] + out["unclassified"]}


def test_catalog_loads():
    assert CAT.error is None and CAT.entries


def test_host_match_beats_tag():
    e = classify(CAT, "whatever", "claude.ai")
    assert e is not None and e.id == "app.anthropic.claude-web"


def test_tag_matches_exactly_one_entry():
    e = classify(CAT, "claude", None)
    assert e is not None and e.id == "app.anthropic.claude-web"
    assert classify(CAT, "no_such_app_zzz", None) is None


def test_known_app_gets_collector_and_evidence():
    out = build_apps([row("browser.chat.request", app="claude", chars=5)], CAT)
    a = by_key(out)["app.anthropic.claude-web"]
    assert a["collectors"] == ["browser_extension"]
    assert a["evidence"] == "observed" and a["vendor"] == "Anthropic"
    assert out["unclassified"] == []


def test_weakest_level_is_the_headline():
    out = build_apps([
        row("browser.chat.request", app="claude"),
        row("tool.call", app="claude", tool={"name": "x"}, call_id="c1"),
    ], CAT)
    a = by_key(out)["app.anthropic.claude-web"]
    assert set(a["evidence_levels"]) >= {"observed", "observed_requested"}
    assert a["evidence"] == "observed_requested"
    assert STRENGTH.index(a["evidence"]) == min(STRENGTH.index(v) for v in a["evidence_levels"])


def test_unknown_app_goes_to_unclassified():
    out = build_apps([row("desktop.chat.request", app="mystery_tool")], CAT)
    assert out["apps"] == []
    u = out["unclassified"][0]
    assert u["catalog_id"] is None and u["collectors"] == ["desktop_proxy"]


def test_rows_without_app_or_garbage_are_skipped():
    out = build_apps([row("browser.chat.request"), {"kind": 5}, "x", None], CAT)  # type: ignore[list-item]
    assert out["apps"] == [] and out["unclassified"] == []


def test_no_prompt_text_or_wording_leaks(tmp_path):
    p = tmp_path / "ledger.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in [
        row("browser.chat.request", app="chatgpt", prompt="SECRET-PROMPT"),
        row("desktop.chat.request", app="zzz_unknown"),
    ]) + "\nnot json\n")
    text = json.dumps(apps_view(p))
    assert "SECRET-PROMPT" not in text and "compliant" not in text.lower()


def test_missing_ledger_is_empty(tmp_path):
    v = apps_view(tmp_path / "none.jsonl")
    assert v["apps"] == [] and v["unclassified"] == [] and v["installed_only"] == []
    assert v["catalog_error"] is None


def test_view_is_cached_until_the_ledger_changes(tmp_path):
    p = tmp_path / "l.jsonl"
    p.write_text(json.dumps(row("browser.chat.request", app="claude")) + "\n")
    first = apps_view(p)
    assert apps_view(p) is first
    p.write_text(p.read_text() + json.dumps(row("desktop.chat.request", app="zzz_unknown")) + "\n")
    assert apps_view(p) is not first and apps_view(p)["unclassified"]

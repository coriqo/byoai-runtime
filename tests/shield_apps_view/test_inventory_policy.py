"""Per-computer app inventory (approval, scanner, filters) and the three policy outcomes."""

from __future__ import annotations

import json

from byoai.integrations.shield import Feed, ShieldConfig, feed_page
from byoai.integrations.shield_apps_view import apps_view, build_apps
from byoai.integrations.shield_policy_outcome import load_approvals

H = "hmac-sha256:" + "a" * 64


def desk(app="claude", clock="2026-11-20 10:00:00", **kw):
    return {"kind": "desktop.chat.request", "app": app, "wall_clock": clock,
            "chars": 12, "flags": [], "verdict": "observe", "text_hmac": H, **kw}


def brow(app="claude", sent="2026-11-21T09:00:00Z", **kw):
    return {"kind": "browser.chat.request", "app": app, "sent_at": sent, "chars": 5,
            "flags": [], "verdict": "observe", **kw}


def make_feed(tmp_path, rows, approval=None):
    ledger = tmp_path / "captures.jsonl"
    ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    if approval is not None:
        (tmp_path / "app_approval.json").write_text(json.dumps(approval))
    cfg = ShieldConfig(ledger=ledger, seal_path=tmp_path / "sealchain.json",
                       key_dir=tmp_path / "keys", policy_path=tmp_path / "policy.json",
                       managed_policy_path=tmp_path / "m.json", sig_every=4)
    feed = Feed(cfg)
    feed.scan_initial()
    return feed


def outcomes(feed):
    return [(it["surface"], it["outcome"], it["outcome_reasons"])
            for it in feed_page(feed, {})["items"]]


def one(feed):
    items = feed_page(feed, {})["items"]
    assert len(items) == 1
    return items[0]


# ---------------------------------------------------------------- inventory

def test_browser_and_desktop_rows_merge_into_one_app():
    out = build_apps([desk(clock="2026-11-20 10:00:00"), desk(clock="2026-11-22 08:00:00"),
                      brow(sent="2026-11-21T09:00:00Z")])
    assert len(out["apps"]) == 1
    a = out["apps"][0]
    assert a["catalog_id"] == "app.anthropic.claude-web" and a["vendor"] == "Anthropic"
    assert a["collectors"] == ["browser_extension", "desktop_proxy"]
    assert a["messages"] == 3
    assert a["first_seen"].startswith("2026-11-20") and a["last_seen"].startswith("2026-11-22")


def test_default_is_unreviewed_and_unapproved_wins(tmp_path):
    assert build_apps([desk()])["apps"][0]["approval"] == "unreviewed"
    p = tmp_path / "app_approval.json"
    p.write_text(json.dumps({"approved": ["claude", "app.openai.chatgpt-web"],
                             "unapproved": ["app.anthropic.claude-web", "ChatGPT"]}))
    ent = load_approvals(p)["entries"]
    out = build_apps([desk(), desk("chatgpt")], approvals=ent)
    assert {a["name"]: a["approval"] for a in out["apps"]} == {
        "claude": "unapproved", "chatgpt": "unapproved"}


def test_bad_approval_file_approves_nothing(tmp_path):
    p = tmp_path / "app_approval.json"
    p.write_text("{nope")
    r = load_approvals(p)
    assert r["entries"] == {} and r["error"]
    p.write_text(json.dumps({"approved": "claude"}))
    assert load_approvals(p)["entries"] == {}


def test_discovered_app_not_in_traffic_is_labelled():
    out = build_apps([desk()], discovered=[
        {"kind": "app", "app": "cursor", "_found_at": "2026-11-25T00:00:00Z"},
        {"kind": "app", "app": "claude", "_found_at": "2026-11-25T00:00:00Z"},
        {"kind": "mcp_server", "app": "x"}])
    assert [a["name"] for a in out["installed_only"]] == ["cursor"]
    inst = out["installed_only"][0]
    assert inst["status"] == "found installed, not seen in traffic"
    assert inst["policy"]["outcome"] == "insufficient_evidence"
    assert "scanner" in out["apps"][0]["collectors"] and out["apps"][0]["installed"]


def test_apps_view_filters_and_period(tmp_path):
    led = tmp_path / "captures.jsonl"
    led.write_text("\n".join(json.dumps(r) for r in [
        desk(clock="2026-11-01 10:00:00"), desk("chatgpt", clock="2026-11-20 10:00:00")]) + "\n")
    (tmp_path / "app_approval.json").write_text(json.dumps({"unapproved": ["chatgpt"]}))
    names = lambda v: sorted(a["name"] for a in v["apps"])  # noqa: E731
    assert names(apps_view(led)) == ["chatgpt", "claude"]
    assert names(apps_view(led, {"vendor": "openai"})) == ["chatgpt"]
    assert names(apps_view(led, {"approval": "unreviewed"})) == ["claude"]
    assert names(apps_view(led, {"app": "claude"})) == ["claude"]
    assert names(apps_view(led, {"since": "2026-11-10"})) == ["chatgpt"]
    assert names(apps_view(led, {"until": "2026-11-10"})) == ["claude"]
    assert "org-level" in apps_view(led)["org_filters"]


def test_uncovered_app_reads_insufficient_in_inventory():
    meta = {"kind": "desktop.meta", "target": "api2.cursor.sh", "wall_clock": "2026-11-20 10:00:00",
            "not_covered": "pinned or binary protocol"}
    out = build_apps([meta, desk("gemini"), desk()])
    by = {a["name"]: a for a in out["apps"] + out["unclassified"]}
    assert by["gemini"]["policy"]["outcome"] == "insufficient_evidence"
    cursor = [a for a in out["apps"] + out["unclassified"] if a["name"] not in ("gemini", "claude")]
    assert cursor and cursor[0]["policy"]["outcome"] == "insufficient_evidence"
    assert by["claude"]["policy"]["outcome"] == "no_violation_observed"


def test_inventory_violation_from_enforced_row():
    out = build_apps([desk(verdict="blocked", flags=["secret:aws_key"]) | {"kind": "desktop.verdict.denied"}])
    assert out["apps"][0]["policy"]["outcome"] == "violation"


# ----------------------------------------------------------------- outcomes

def test_covered_clean_row_is_no_violation_observed(tmp_path):
    it = one(make_feed(tmp_path, [desk()]))
    assert it["outcome"] == "no_violation_observed" and it["approval"] == "unreviewed"


def test_blocked_secret_is_violation(tmp_path):
    feed = make_feed(tmp_path, [desk(verdict="blocked", flags=["secret:aws_key"])])
    it = one(feed)
    assert it["outcome"] == "violation" and "enforced_rule_fired" in it["outcome_reasons"]


def test_clean_send_in_redact_or_block_mode_is_no_violation(tmp_path):
    # E2E bug: a benign chat in redact mode carries verdict "redact" and read as a violation.
    feed = make_feed(tmp_path, [desk(verdict="redact"), brow(verdict="block")])
    assert [o for _, o, _ in outcomes(feed)] == ["no_violation_observed"] * 2
    apps = build_apps([desk(verdict="redact"), brow(verdict="block")])["apps"]
    assert apps[0]["policy"]["outcome"] == "no_violation_observed"
    assert apps[0]["policy"]["enforced_events"] == 0


def test_redacted_secret_is_violation(tmp_path):
    it = one(make_feed(tmp_path, [desk(verdict="redacted(2)", flags=["secret:aws_key"])]))
    assert it["outcome"] == "violation"


def test_restricted_app_is_violation_even_when_clean(tmp_path):
    it = one(make_feed(tmp_path, [desk()], approval={"unapproved": ["claude"]}))
    assert it["outcome"] == "violation" and it["approval"] == "unapproved"
    assert "restricted_app" in it["outcome_reasons"]


def test_unapproved_does_not_hide_by_catalog_id(tmp_path):
    it = one(make_feed(tmp_path, [desk()], approval={"unapproved": ["app.anthropic.claude-web"]}))
    assert it["outcome"] == "violation"


def test_input_only_app_is_insufficient_never_clean(tmp_path):
    it = one(make_feed(tmp_path, [brow("gemini")]))
    assert it["outcome"] == "insufficient_evidence" and "app_not_covered" in it["outcome_reasons"]


def test_unread_payload_is_insufficient(tmp_path):
    # An old extension row carries no rule names: nothing was checked.
    r = brow()
    del r["flags"]
    assert one(make_feed(tmp_path, [r]))["outcome"] == "insufficient_evidence"
    unscanned = {"kind": "desktop.chat.attachment", "app": "claude", "wall_clock": "2026-11-20 10:00:00",
                 "sha256": "b" * 64, "scanned": False, "verdict": "allowed"}
    assert one(make_feed(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path,
                         [unscanned]))["outcome"] == "insufficient_evidence"


def test_unmatched_canary_makes_app_insufficient_until_inspected_again(tmp_path):
    rows = [{"kind": "browser.health.unmatched", "app": "claude", "sent_at": "2026-11-21T08:00:00Z"},
            brow(sent="2026-11-21T09:00:00Z", chars=None)]
    feed = make_feed(tmp_path, rows)
    assert one(feed)["outcome"] == "insufficient_evidence"
    (tmp_path / "b").mkdir()
    feed2 = make_feed(tmp_path / "b", [*rows, brow(sent="2026-11-21T10:00:00Z")])
    assert [i["outcome"] for i in feed_page(feed2, {})["items"]][0] == "no_violation_observed"


def test_violation_beats_uncovered(tmp_path):
    it = one(make_feed(tmp_path, [brow("gemini", verdict="blocked", flags=["secret:aws_key"])]))
    assert it["outcome"] == "violation"


def test_flag_not_enforced_is_visible_not_silent(tmp_path):
    it = one(make_feed(tmp_path, [desk(flags=["pii:email"])]))
    assert it["outcome"] == "no_violation_observed" and "rule_hit_not_enforced" in it["outcome_reasons"]


def test_outcome_filter_and_summary(tmp_path):
    feed = make_feed(tmp_path, [desk(), brow("gemini"), desk(verdict="blocked", flags=["secret:aws_key"])])
    page = feed_page(feed, {"outcome": ["insufficient_evidence"], "summary_since": [""]})
    assert [i["outcome"] for i in page["items"]] == ["insufficient_evidence"]
    assert page["summary"]["outcomes"] == {"violation": 1, "no_violation_observed": 1,
                                            "insufficient_evidence": 1}


# ------------------------------------------------------------------ privacy

def test_no_message_text_and_never_compliant(tmp_path):
    secret = "SECRET-PROMPT-TEXT"
    led = tmp_path / "captures.jsonl"
    rows = [desk(prompt=secret, preview=secret), brow(preview=secret), desk("gemini", prompt=secret)]
    led.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    feed = make_feed(tmp_path, [])  # same dir, empty feed: uses its own ledger path below
    del feed
    blob = json.dumps(apps_view(led)) + json.dumps(feed_page(make_feed(tmp_path, rows), {}))
    assert secret not in blob and "compliant" not in blob.replace("no_violation_observed", "")


# ----------------------------------------------------- review regressions

def test_hostile_rows_do_not_crash(tmp_path):
    rows = [{"kind": 5, "app": "claude"}, brow(sent="0001-01-01T00:00:00+14:00"), desk()]
    feed = make_feed(tmp_path, [r for r in rows if r.get("kind") != "browser.chat.request"])
    assert feed_page(feed, {})["items"]
    build_apps(rows)


def test_unicode_warn_arrow_and_desktop_warn_are_violations(tmp_path):
    assert one(make_feed(tmp_path, [brow(verdict="warned→sent")]))["outcome"] == "violation"
    (tmp_path / "w").mkdir()
    assert one(make_feed(tmp_path / "w", [desk(action="warn")]))["outcome"] == "violation"


def test_discover_report_paths_never_shown(tmp_path):
    from byoai.integrations.shield_apps_view import _read_discovered
    p = tmp_path / "d.json"
    p.write_text(json.dumps({"generated_at": "/Users/a/Secret.docx", "items": [
        {"kind": "app", "app": "/Users/a/Secret Plans.docx --token=abc"}]}))
    items = _read_discovered(p)
    assert items[0]["app"] is None and items[0]["_found_at"] is None

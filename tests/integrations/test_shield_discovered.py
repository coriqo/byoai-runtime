"""Broad-mode sightings from the extension (`browser.ai.discovered`) and the admin's `nudge` policy key.

Rows are checked against the shared wire-contract fixtures (tests/fixtures/coriqo_contract/), sealed into the local
record, and synced to Coriqo as `app_seen` with source "browser" and the existing closed event fields only.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from byoai.integrations import shield
from byoai.integrations.shield import (
    BROWSER_DISCOVERED_KIND,
    apply_policy_update,
    clean_browser_row,
    clean_discovered_row,
    load_policy,
    merge_policy,
)
from byoai.integrations.shield_sync import EVENT_FIELDS, aggregate_daily, build_event
from byoai.integrations.shield_work_scope import clean_nudge, validate_nudge

from .test_shield import _get, _post, _serve, make_cfg

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "coriqo_contract"
CONTRACT = json.loads((FIX / "browser.ai.discovered.json").read_text())
POLICY = json.loads((FIX / "policy_keys.json").read_text())
EXT = {"Content-Type": "application/json", "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop"}


def _row(**kw):
    return {"kind": BROWSER_DISCOVERED_KIND, "v": 1, "domain": "chat.example-ai.com",
            "signal": ["request_shape"], "confidence": 0.9, "first_seen": 1764400000000, **kw}


@pytest.mark.parametrize("row", CONTRACT["valid"], ids=lambda r: str(r.get("model")))
def test_contract_valid_rows_are_kept(row):
    out = clean_browser_row({"kind": BROWSER_DISCOVERED_KIND, **row})
    assert out is not None
    for k in ("domain", "signal", "confidence", "first_seen"):
        assert out[k] == row[k]
    assert out.get("model") == row.get("model")
    assert "v" not in out and "last_seen" not in out


@pytest.mark.parametrize("bad", CONTRACT["invalid"], ids=lambda b: b["why"])
def test_contract_invalid_rows_are_refused(bad):
    assert clean_browser_row({"kind": BROWSER_DISCOVERED_KIND, **bad["row"]}) is None


@pytest.mark.parametrize("change", [
    {"domain": "https://chat.example-ai.com"}, {"domain": "localhost"}, {"domain": "Chat.Example.com"},
    {"domain": "chat.example.com:443"}, {"signal": []}, {"signal": "request_shape"}, {"confidence": True},
    {"confidence": -0.1}, {"confidence": float("nan")}, {"first_seen": 1.5}, {"first_seen": -1},
    {"first_seen": True}, {"model": "a" * 65}, {"model": "two words"}, {"v": 2}, {"url": "https://x.example/p"},
    {"text": "hello"}, {"path": "/c/1"}, {"last_seen": 1},
])
def test_any_bad_or_extra_field_refuses_the_whole_row(change):
    assert clean_browser_row(_row(**change)) is None


def test_the_ledger_row_keeps_only_host_level_facts():
    out = clean_browser_row(_row(model="gpt-4o", sent_at="2026-12-01T10:00:00.000Z", row_id="abcd-1234",
                                 wall_clock="1999-01-01 00:00:00"))
    assert set(out) == {"kind", "wall_clock", "domain", "signal", "confidence", "first_seen", "model",
                        "sent_at", "row_id"}
    assert out["wall_clock"] != "1999-01-01 00:00:00"  # the server's clock, never the page's
    assert clean_discovered_row(_row(signal=["dom", "dom"]))["signal"] == ["dom"]


def _feed(tmp_path, rows):
    cfg = shield.ShieldConfig(ledger=tmp_path / "c.jsonl", seal_path=tmp_path / "s.json", key_dir=tmp_path / "keys")
    cfg.ledger.write_text("".join(json.dumps(r) + "\n" for r in rows))
    feed = shield.Feed(cfg)
    feed.scan_initial()
    return feed


def test_feed_seals_every_row_and_keeps_one_sighting_per_host_per_day(tmp_path):
    rows = [clean_discovered_row(_row(first_seen=1764400000000 + i), wall_clock=f"2026-12-0{d} 10:00:0{i}")
            for d in (1, 2) for i in range(3)]
    feed = _feed(tmp_path, rows)
    assert list(feed.items) == []  # not a message
    assert feed.seals.total == 6
    sightings = sorted(feed.sightings.values(), key=lambda s: s["date"])
    assert [s["date"] for s in sightings] == ["2026-12-01", "2026-12-02"]
    assert all(s["source"] == "browser" and s["host"] == "chat.example-ai.com" and s["seal"] for s in sightings)
    # A restart replays the ledger: nothing is sealed twice.
    again = _feed(tmp_path, rows)
    assert again.seals.total == 6


def test_a_desktop_and_a_browser_sighting_of_one_host_are_both_kept(tmp_path):
    rows = [{"kind": "desktop.meta", "wall_clock": "2026-12-01 10:00:00", "target": "chat.example-ai.com",
             "app": None, "not_covered": "pinned"},
            clean_discovered_row(_row(), wall_clock="2026-12-01 10:00:01")]
    feed = _feed(tmp_path, rows)
    assert sorted(s.get("source", "desktop") for s in feed.sightings.values()) == ["browser", "desktop"]


def test_sync_sends_app_seen_from_the_browser_with_the_closed_fields_only(tmp_path):
    feed = _feed(tmp_path, [clean_discovered_row(_row(model="example-1"), wall_clock="2026-12-01 10:00:00")])
    (item,) = feed.sightings.values()
    ev = build_event(item, device_id="dev_1")
    assert set(ev) == set(EVENT_FIELDS)
    assert (ev["kind"], ev["source"], ev["app"], ev["covered"], ev["seal"], ev["model"]) == (
        "app_seen", "browser", "chat.example-ai.com", False, None, None)
    assert aggregate_daily([ev]) == []


def test_shield_ingests_seals_and_dedupes_by_row_id(tmp_path):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    base = _serve(cfg)
    row = _row(row_id="row-00001", sent_at="2026-12-01T10:00:00Z", text="never kept")
    code, out = _post(base + "/api/browser", {"rows": [row]}, EXT)
    assert code == 200 and out["accepted"] == 0  # an extra field refuses the row
    del row["text"]
    code, out = _post(base + "/api/browser", {"rows": [row, row]}, EXT)
    assert code == 200 and out["accepted"] == 1 and out["sealed_total"] == 1
    stored = [json.loads(x) for x in cfg.ledger.read_text().splitlines()]
    assert [r["kind"] for r in stored] == [BROWSER_DISCOVERED_KIND]
    assert json.loads(_get(base + "/api/verify")[2])["sealed_total"] == 1


@pytest.mark.parametrize("mode,kept", [("broad", 1), ("proxy", 0), ("off", 0), (None, 0)])
def test_shield_keeps_sightings_only_when_its_own_policy_says_broad(tmp_path, mode, kept):
    cfg = make_cfg(tmp_path)
    if mode is not None:
        cfg.policy_path.write_text(json.dumps({"discovery_mode": mode}))
    base = _serve(cfg)
    code, out = _post(base + "/api/browser", {"rows": [_row(row_id="row-00002")]}, EXT)
    assert code == 200 and out["accepted"] == kept and out["sealed_total"] == kept
    # A dropped sighting is said in the reply, so the extension does not count it as reported.
    assert out.get("skipped") == (None if kept else {BROWSER_DISCOVERED_KIND: 1})


def test_the_reply_only_adds_keys_when_nothing_was_skipped(tmp_path):
    base = _serve(make_cfg(tmp_path))
    code, out = _post(base + "/api/browser", {"rows": [{"kind": "browser.chat.request", "app": "claude", "chars": 3,
                                                         "row_id": "row-00003"}]}, EXT)
    assert code == 200 and out == {"accepted": 1, "sealed_total": 1, "discovered_kept": []}


def test_a_retried_batch_after_a_lost_reply_is_confirmed_as_kept(tmp_path):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    base = _serve(cfg)
    batch = {"rows": [_row(row_id="row-10001"), _row(domain="b.example.com", row_id="row-10002")]}
    code, out = _post(base + "/api/browser", batch, EXT)
    assert out["accepted"] == 2 and out["discovered_kept"] == ["row-10001", "row-10002"]
    code, out = _post(base + "/api/browser", batch, EXT)  # the same batch again: the first reply was lost
    assert out["accepted"] == 0 and out["sealed_total"] == 2
    assert out["discovered_kept"] == ["row-10001", "row-10002"]  # sealed the first time
    assert "skipped" not in out


def test_a_retried_batch_is_skipped_again_when_not_broad_and_a_skip_never_enters_the_dedupe(tmp_path):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "proxy"}))
    base = _serve(cfg)
    batch = {"rows": [_row(row_id="row-20001")]}
    for _ in range(2):
        code, out = _post(base + "/api/browser", batch, EXT)
        assert out["accepted"] == 0 and out["discovered_kept"] == []
        assert out["skipped"] == {BROWSER_DISCOVERED_KIND: 1}
    # the admin turns broad on: the same row_id is now kept, as it never entered the dedupe set
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    code, out = _post(base + "/api/browser", batch, EXT)
    assert out["accepted"] == 1 and out["discovered_kept"] == ["row-20001"]


def test_a_failed_write_is_written_on_retry_and_named_only_once_sealed(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    base = _serve(cfg)
    real = shield.append_row
    calls = {"n": 0}

    def flaky(ledger, rec):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full")
        return real(ledger, rec)

    monkeypatch.setattr(shield, "append_row", flaky)
    batch = {"rows": [{"kind": "browser.chat.request", "app": "claude", "chars": 1, "row_id": "row-50001"},
                      _row(row_id="row-50002")]}
    code, out = _post(base + "/api/browser", batch, EXT)
    assert code == 503  # the spotted-site row was not written, so nothing names it
    assert json.loads(_get(base + "/api/verify")[2])["sealed_total"] == 1
    code, out = _post(base + "/api/browser", batch, EXT)  # the extension retries the whole batch
    assert code == 200 and out["accepted"] == 1 and out["discovered_kept"] == ["row-50002"]
    assert out["sealed_total"] == 2
    stored = [json.loads(x)["kind"] for x in cfg.ledger.read_text().splitlines()]
    assert stored == ["browser.chat.request", BROWSER_DISCOVERED_KIND]  # each written once


def test_a_row_past_the_200_cap_or_refused_is_not_named_as_kept(tmp_path):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    base = _serve(cfg)
    rows = [{"kind": "browser.chat.request", "app": "claude", "chars": 1, "row_id": f"row-3{i:04d}"} for i in range(200)]
    rows.append(_row(row_id="row-39999"))
    code, out = _post(base + "/api/browser", {"rows": rows}, EXT)
    assert code == 200 and out["discovered_kept"] == []
    code, out = _post(base + "/api/browser", {"rows": [_row(row_id="row-40000", text="x")]}, EXT)
    assert out["discovered_kept"] == []


# ------------------------------------------------------------------ nudge policy key


def test_nudge_follows_the_contract_fixture():
    for pol in POLICY["valid"]:
        if "nudge" in pol:
            assert validate_nudge(pol["nudge"]) == pol["nudge"] == clean_nudge(pol["nudge"])
    for bad in POLICY["invalid"]:
        if "nudge" in bad["row"]:
            with pytest.raises(ValueError):
                validate_nudge(bad["row"]["nudge"])
            assert clean_nudge(bad["row"]["nudge"]) is None


GOOD = {"target_app": "claude", "url": "https://claude.ai/new?x=1", "message": "Use the approved assistant."}


@pytest.mark.parametrize("bad", [
    {**GOOD, "url": "javascript:alert(1)"}, {**GOOD, "url": "https://"}, {**GOOD, "url": "https://a b.com"},
    {**GOOD, "url": "https://x.com/" + "a" * 290}, {**GOOD, "message": ""}, {**GOOD, "message": "a\nb"},
    {**GOOD, "message": "é" * 201}, {**GOOD, "target_app": "two words"}, {**GOOD, "extra": 1},
    {"target_app": "claude", "url": "https://claude.ai"}, "text", [GOOD],
])
def test_bad_nudges_are_refused_never_fixed(bad):
    with pytest.raises(ValueError):
        validate_nudge(bad)
    assert clean_nudge(bad) is None


def test_nudge_is_stored_merged_and_cleared():
    assert validate_nudge({**GOOD, "message": "é" * 200})  # 200 characters, counted as characters
    assert merge_policy({"nudge": GOOD})["nudge"] == GOOD
    assert merge_policy({"nudge": {**GOOD, "url": "http://x.com"}})["nudge"] is None
    assert merge_policy({})["nudge"] is None
    policy = merge_policy({})
    out = apply_policy_update(policy, {"nudge": GOOD})
    assert out["nudge"] == GOOD
    assert apply_policy_update(out, {"nudge": None})["nudge"] is None
    with pytest.raises(ValueError):
        apply_policy_update(policy, {"nudge": {**GOOD, "url": "http://claude.ai"}})


def test_nudge_reaches_the_extension_through_get_policy(tmp_path):
    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"nudge": GOOD}))
    assert load_policy(cfg)["nudge"] == GOOD
    base = _serve(cfg)
    assert json.loads(_get(base + "/api/policy")[2])["nudge"] == GOOD


def test_two_overlapping_requests_with_one_row_id_write_it_once(tmp_path, monkeypatch):
    """Shield serves each request on its own thread: two sends of one batch that overlap (a retry while the first is
    still writing) must not both pass the row_id check and write the row twice."""
    import threading
    import time as _t

    cfg = make_cfg(tmp_path)
    cfg.policy_path.write_text(json.dumps({"discovery_mode": "broad"}))
    base = _serve(cfg)
    real = shield.append_row

    def slow(ledger, rec):
        _t.sleep(0.3)  # the first request is still writing when the second checks the row_id
        return real(ledger, rec)

    monkeypatch.setattr(shield, "append_row", slow)
    batch = {"rows": [_row(row_id="row-60001")]}
    outs = []
    threads = [threading.Thread(target=lambda: outs.append(_post(base + "/api/browser", batch, EXT))) for _ in range(2)]
    for t in threads:
        t.start()
        _t.sleep(0.05)
    for t in threads:
        t.join()
    assert [code for code, _ in outs] == [200, 200]
    stored = [x for x in cfg.ledger.read_text().splitlines() if x.strip()]
    assert len(stored) == 1, f"written {len(stored)} times"
    assert all(out["discovered_kept"] == ["row-60001"] for _, out in outs)

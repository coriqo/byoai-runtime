"""FINRA P-6, device side: the records decisions in the signed policy's ``scope_records`` block (Coriqo contract
``docs/internal/p6-scope-records-contract.md``): acceptance, limits, matching, and what a record keeps."""
from __future__ import annotations

import json
import time

import pytest

from byoai.integrations import shield as sh
from byoai.integrations import shield_scope_records as sr
from byoai.shield_guard import check, check_raw
from byoai.shield_server import policy as server_policy

SCOPE = {"keep_text": True, "retention_days": 90, "set_by": "Dana Okafor"}
BODY = {"messages": [{"role": "user", "content": "hello there"}]}


def _policy(block, **kw):
    p = sh.default_policy()
    p["scope_records"] = block
    p.update(kw)
    return p


def _managed(tmp_path, policy, locked, local=None):
    cfg = sh.default_paths(tmp_path / "ledger.jsonl")
    cfg.policy_path = tmp_path / "policy.json"
    if local is not None:
        cfg.policy_path.write_text(json.dumps(local))
    cfg.managed_policy_path = tmp_path / "managed.json"
    cfg.managed_policy_path.write_text(json.dumps({"envelope": {"document": {"policy": policy, "locked": locked}}}))
    return cfg


def test_clean_keeps_readable_entries_only_and_ignores_unknown_fields():
    out = sr.clean_scope_records({
        "Claude": {**SCOPE, "extra": 1}, "": SCOPE, "x": "bad",
        "bad days": {**SCOPE, "retention_days": 31}, "bad text": {**SCOPE, "keep_text": "yes"},
        "bool days": {**SCOPE, "retention_days": True}, 5: SCOPE, "noname": {"keep_text": True, "retention_days": 7}})
    assert out == {"Claude": SCOPE, "noname": {"keep_text": True, "retention_days": 7, "set_by": sr.UNNAMED}}
    assert sr.clean_scope_records(None) is None and sr.clean_scope_records({}) is None and sr.clean_scope_records([]) is None


def test_clean_caps_entries_and_set_by():
    big = {f"app{i:04d}": SCOPE for i in range(sr.MAX_ENTRIES + 20)}
    out = sr.clean_scope_records(big)
    assert len(out) == sr.MAX_ENTRIES and "app0000" in out and f"app{sr.MAX_ENTRIES + 5:04d}" not in out
    assert len(sr.clean_scope_records({"a": {**SCOPE, "set_by": "d" * 300}})["a"]["set_by"]) == sr.SET_BY_MAX


def test_validate_is_strict_and_the_server_accepts_it():
    assert sr.validate_scope_records({"Claude": SCOPE}) == {"Claude": SCOPE}
    for bad in ([], {"": SCOPE}, {"Claude": {**SCOPE, "retention_days": 5}}, {"Claude": {**SCOPE, "keep_text": 1}},
                {"Claude": {**SCOPE, "set_by": "d" * 101}}, {"Claude": "x"}):
        with pytest.raises(ValueError):
            sr.validate_scope_records(bad)
    assert "scope_records" in server_policy.LOCKABLE_KEYS and "scope_records" in sh.MANAGED_LOCKABLE_KEYS
    base = {"mode": "redact", "apps": {"claude": True}, "keep_text": False, "retention_days": 30, "notice": True}
    assert server_policy.validate_policy({**base, "scope_records": {"Claude": SCOPE}})["scope_records"] == {"Claude": SCOPE}
    with pytest.raises(server_policy.PolicyValidationError):
        server_policy.validate_policy({**base, "scope_records": {"Claude": {"keep_text": True}}})
    sh._validate_managed_policy({"scope_records": {"Claude": SCOPE, "unreadable": "x"}})  # a bad sibling is not a refusal
    with pytest.raises(ValueError):
        sh._validate_managed_policy({"scope_records": ["Claude"]})


def test_a_local_file_cannot_set_or_weaken_it(tmp_path):
    # A local file that carries the block, or tries to loosen what the signed one set, is ignored.
    local = {"mode": "redact", "keep_text": True, "retention_days": 365, "scope_records": {"Claude": SCOPE}}
    (tmp_path / "policy.json").write_text(json.dumps(local))
    assert "scope_records" not in sh.read_policy(tmp_path / "policy.json")
    signed = {"mode": "redact", "scope_records": {"Claude": {"keep_text": False, "retention_days": 7, "set_by": "Dana"}}}
    cfg = _managed(tmp_path, signed, ["scope_records"], local=local)
    got = sh.load_policy(cfg)
    assert got["scope_records"]["Claude"]["keep_text"] is False
    rec = sh.records_for(got, "claude", "claude.ai")
    assert (rec["keep_text"], rec["retention_days"], rec["scope"]) == (False, 7, "Claude")  # not the file's True / 365
    # Not locked, or a locked block that is not readable: nothing applies, and the policy-wide values stay.
    for locked, block in (([], signed["scope_records"]), (["mode"], signed["scope_records"]),
                          (["scope_records"], "junk"), (["scope_records"], {"Claude": "x"})):
        cfg = _managed(tmp_path, {**signed, "scope_records": block}, locked, local=local)
        assert "scope_records" not in sh.load_policy(cfg)


def test_default_is_unchanged_without_a_block():
    rec = sh.records_for(sh.default_policy(), "claude", "claude.ai")
    assert rec == {"keep_text": False, "retention_days": 30, "scope": None, "set_by": None}
    assert sr.stamp(rec) == {"keep_text": False, "retention_days": 30}
    rec = sh.records_for({"keep_text": True, "retention_days": 365}, "claude")
    assert (rec["keep_text"], rec["retention_days"]) == (True, 365)  # the policy-wide answer for an unscoped app


def test_scope_replaces_the_policy_wide_values_only_for_its_app():
    pol = _policy({"Claude": SCOPE}, keep_text=False, retention_days=7)
    rec = sh.records_for(pol, "claude", "claude.ai")
    assert (rec["keep_text"], rec["retention_days"], rec["scope"], rec["set_by"]) == (True, 90, "Claude", "Dana Okafor")
    assert sr.stamp(rec) == {"keep_text": True, "retention_days": 90, "scope": "Claude", "set_by": "Dana Okafor"}
    other = sh.records_for(pol, "chatgpt", "chatgpt.com")
    assert (other["keep_text"], other["retention_days"], other["scope"]) == (False, 7, None)


def test_a_scope_never_matches_an_unrelated_host():
    block = {"Perplexity": SCOPE, "Chat": SCOPE, "Per": SCOPE}
    for host in ("perplexity.ai", "www.perplexity.ai", "chat.perplexity.ai"):
        assert sr.match(block, None, None, host)[0] == "Perplexity", host
    for near in ("perplexityfake.ai", "notperplexity.ai", "perplexity.ai.evil.com", "chat.openai.com"):
        assert sr.match(block, None, None, near) is None, near
    assert sr.match({"Claude": SCOPE}, "claude") and sr.match({"claude.ai": SCOPE}, "gemini", None, "claude.ai")
    assert sh.records_for(_policy({"Claude": SCOPE}), "gemini", "gemini.google.com")["scope"] is None


def test_the_stricter_entry_wins_when_two_names_are_alike():
    block = {"Claude.ai": {**SCOPE, "keep_text": True, "retention_days": 7}, "claude ai": {**SCOPE, "keep_text": False, "retention_days": 365},
             "CLAUDE-AI": {**SCOPE, "keep_text": False, "retention_days": 30}}
    assert sr.match(block, None, None, "claude.ai")[0] == "CLAUDE-AI"  # no text beats text, then the shorter period


def test_guard_decisions_carry_the_values_and_no_text():
    pol = _policy({"Claude": SCOPE})
    d = check(BODY, policy=pol, app="claude")
    assert d.records == {"keep_text": True, "retention_days": 90, "scope": "Claude", "set_by": "Dana Okafor"}
    assert "hello" not in json.dumps(d.records) and d.action == "allow"
    assert check(BODY, policy=pol, app="chatgpt").records == {"keep_text": False, "retention_days": 30}
    assert check(BODY, policy=pol).records == {"keep_text": False, "retention_days": 30}  # no app known: policy-wide
    raw = check_raw(b"not json at all", policy=pol, app="claude").decision
    assert raw.records["scope"] == "Claude"


def test_a_record_keeps_text_only_when_keep_text_is_true_for_its_scope():
    text = "email j.rivers@gmail.com"
    pol = _policy({"Claude": {**SCOPE, "keep_text": False}}, keep_text=True)  # policy-wide yes, scope no
    rec = sh.records_for(pol, "claude")
    out = sh.inspect_text(text, pol, records=rec)
    assert "preview" not in out and out["records"] == {"keep_text": False, "retention_days": 90, "scope": "Claude", "set_by": "Dana Okafor"}
    assert "j.rivers" not in json.dumps(out)
    pol = _policy({"Claude": SCOPE}, keep_text=False)  # policy-wide no, scope yes
    out = sh.inspect_text(text, pol, records=sh.records_for(pol, "claude"))
    assert out["preview"] and "j.rivers" not in out["preview"]  # kept, but redacted
    plain = sh.inspect_text(text, sh.default_policy())  # no scope at all: no text, values stored
    assert "preview" not in plain and plain["records"] == {"keep_text": False, "retention_days": 30}


def test_retention_follows_the_scope_per_row(tmp_path):
    cfg = sh.default_paths(tmp_path / "ledger.jsonl")
    cfg.policy_path = tmp_path / "policy.json"
    cfg.managed_policy_path = tmp_path / "managed.json"
    cfg.managed_policy_path.write_text(json.dumps({"envelope": {"document": {
        "policy": {"mode": "redact", "scope_records": {"Claude": {"keep_text": False, "retention_days": 7, "set_by": "Dana"}}},
        "locked": ["scope_records"]}}}))

    def day(n):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - n * 86400))
    rows = [{"wall_clock": day(10), "kind": "desktop.chat.request", "app": "claude", "target": "claude.ai"},     # past 7
            {"wall_clock": day(10), "kind": "desktop.chat.request", "app": "chatgpt", "target": "chatgpt.com"},  # within 30
            {"wall_clock": day(40), "kind": "desktop.chat.request", "app": "chatgpt", "target": "chatgpt.com"},  # past 30
            {"wall_clock": day(3), "kind": "desktop.chat.request", "app": "claude", "target": "claude.ai"}]
    cfg.ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    assert sh.privacy_report(cfg)["rows_past_retention"] == 2
    assert sh.scrub_ledger(cfg, tmp_path / "k", scrub_text=False)["deleted"] == 2
    kept = [json.loads(x) for x in cfg.ledger.read_text().splitlines()]
    assert [(r["app"], r["wall_clock"][:10]) for r in kept] == [("chatgpt", day(10)[:10]), ("claude", day(3)[:10])]


def test_the_seal_resolves_records_by_the_rows_host_like_the_preview(tmp_path):
    """A scope keyed by host (app id does not match its name) must govern the sealed payload too."""
    cfg = _managed(tmp_path, {"mode": "redact", "keep_text": True,
                              "scope_records": {"chat.example.com": {"keep_text": False, "retention_days": 7, "set_by": "Dana"}}},
                   ["keep_text", "scope_records"])
    cfg.ledger.write_text(json.dumps({
        "wall_clock": "2026-11-29 10:00:00", "kind": "desktop.chat.request", "app": "otherapp",
        "target": "chat.example.com", "chars": 11, "preview": "hello there"}) + "\n")
    feed = sh.Feed(cfg)
    feed.scan_initial()
    item = feed.items[0]
    payload = item["_seal_payload"]
    assert "text_redacted" not in payload
    assert payload["records"]["keep_text"] is False and payload["records"]["retention_days"] == 7


def test_one_identity_for_every_reader():
    ident = sh.records_identity
    assert ident({"kind": "desktop.chat.request", "app": "claude", "target": "claude.ai"}) == ("claude", "claude.ai")
    assert ident({"kind": "desktop.chat.request"}) == ("claude", None)  # the feed's default app
    assert ident({"kind": "tool.call", "app": "x", "target": "h"}) == (None, "h")
    assert ident({"kind": sh.BROWSER_DISCOVERED_KIND, "domain": "ai.example.com"}) == (None, "ai.example.com")


def test_a_browser_row_with_no_host_matches_a_host_keyed_scope(tmp_path):
    pol = _policy({"claude.ai": {"keep_text": False, "retention_days": 7, "set_by": "Dana"},
                   "chat.example.com": {"keep_text": False, "retention_days": 7, "set_by": "Dana"}}, keep_text=True)
    row = {"kind": "browser.chat.request", "app": "claude", "wall_clock": "2026-11-29 10:00:00"}
    assert sh.records_for(pol, *sh.records_identity(row))["scope"] == "claude.ai"
    assert sh.records_for(pol, "chatgpt")["scope"] is None
    # retention: the same row, ten days old, is past the host-keyed scope's 7 days
    old = {**row, "wall_clock": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 10 * 86400))}
    cut = sh._row_cutoff(pol, old, {})
    assert sh._row_date(old) < cut
    assert not sh._row_date(old) < sh._row_cutoff(pol, {**old, "app": "chatgpt"}, {})  # tenant default 30
    # and the clean browser row of a known host resolves the same way
    clean = sh.clean_browser_row({"kind": "browser.chat.request", "app": "claude.ai", "chars": 3})
    assert sh.records_for(pol, *sh.records_identity(clean))["scope"] == "claude.ai"


def test_preview_and_seal_resolve_the_same_identity(tmp_path):
    """A non-tool row with no app is listed under claude for the preview and the seal alike."""
    cfg = _managed(tmp_path, {"mode": "redact", "keep_text": False,
                              "scope_records": {"Claude": {"keep_text": True, "retention_days": 90, "set_by": "Dana"}}},
                   ["keep_text", "scope_records"])
    cfg.ledger.write_text(json.dumps({
        "wall_clock": "2026-11-29 10:00:00", "kind": "desktop.chat.request", "chars": 11, "preview": "hello there"}) + "\n")
    feed = sh.Feed(cfg)
    feed.scan_initial()
    item = feed.items[0]
    assert item["_seal_payload"]["records"]["scope"] == "Claude" and "text_redacted" in item["_seal_payload"]
    assert item["verb"] == "hello there"  # the preview is shown under the same scope


def test_a_scope_that_keeps_text_makes_the_policy_less_private_and_the_report_lists_it(tmp_path):
    assert not sh.is_less_private(sh.default_policy())
    assert not sh.is_less_private(_policy({"Claude": {**SCOPE, "keep_text": False}}))
    assert sh.is_less_private(_policy({"Claude": SCOPE}))
    cfg = _managed(tmp_path, {"mode": "redact", "scope_records": {"Claude": SCOPE}}, ["scope_records"])
    rep = sh.privacy_report(cfg)
    assert rep["less_private"] is True and rep["keep_text"] is False
    assert rep["scope_records"] == [{"app": "Claude", "scope": "Claude", "keep_text": True, "retention_days": 90, "set_by": "Dana Okafor"}]
    assert sh.privacy_report(sh.default_paths(tmp_path / "other.jsonl"))["scope_records"] == []

"""Firm sensitive terms (spec P-1b), device side: matching, actions, records, signed-policy handling.

The fixture ``tests/fixtures/shield_firm_rules_cases.json`` is shared with the extension test
(``web/tests/extension/firm-rules.test.mjs``); its digests are Coriqo's own output
(``api/domains/shield/sensitive_terms.py`` ``normalise_tokens`` + ``token_digest``)."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import unicodedata
from pathlib import Path

import pytest

from byoai.integrations import shield as sh
from byoai.integrations import shield_firm_rules as fr
from byoai.shield_guard import check, check_raw

FIX = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "shield_firm_rules_cases.json").read_text())
BLOCK = FIX["block"]


def _policy(**kw):
    p = sh.default_policy()
    p["firm_rules"] = copy.deepcopy(BLOCK)
    p.update(kw)
    return p


def test_normalise_and_digest_match_coriqo_vectors():
    # Coriqo's rule, written out again here: if either side changes, this fixed vector fails.
    def coriqo(t):
        return re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", t).casefold())
    for v in FIX["normalise_vectors"]:
        assert fr.normalise_tokens(v["text"]) == v["tokens"] == coriqo(v["text"])
    for v in FIX["digest_vectors"]:
        assert fr.token_digest(v["key"], v["token"]) == v["digest"]
        assert hmac.new(bytes.fromhex(v["key"]), v["token"].encode(), hashlib.sha256).hexdigest() == v["digest"]


@pytest.mark.parametrize("case", FIX["cases"], ids=lambda c: c["text"][:30])
def test_cases(case):
    got = [h["id"] for h in fr.find(case["text"], BLOCK)]
    assert got == case["rules"]


def test_actions_flags_and_no_matched_text():
    p = _policy()
    d = check({"messages": [{"role": "user", "content": "about Project Falcon"}]}, policy=p)
    assert d.action == "block" and d.rules == ["firm:fr_00000001"] and d.labels == ["Project Falcon"]
    assert d.body is None
    assert "falcon" not in json.dumps(d.to_dict()).lower().replace("project falcon", "")
    # flag: recorded only
    d = check({"messages": [{"role": "user", "content": "atlas migration"}]}, policy=p)
    assert d.action == "allow" and d.rules == ["firm:fr_00000004"]
    facts = sh.inspect_text("atlas migration", p)
    assert facts["flags"] == ["firm:fr_00000004"] and "atlas" not in json.dumps(facts)


def test_redact_and_warn():
    p = _policy()
    d = check({"messages": [{"role": "user", "content": "on ABC-123 today"}]}, policy=p)
    assert d.action == "redact" and "ABC" not in json.dumps(d.body) and "[FIRM_1]" in json.dumps(d.body)
    # warn blocks on a server, and redacts only when the caller asks and a placeholder exists (a warn has none for a regex)
    d = check({"messages": [{"role": "user", "content": "ACCT-123456"}]}, policy=p)
    assert d.action == "block" and d.labels == ["Account format"]


def test_observe_logs_everything():
    d = check({"messages": [{"role": "user", "content": "project falcon"}]}, policy=_policy(mode="observe"))
    assert d.action == "allow" and d.rules == ["firm:fr_00000001"]


def test_non_json_body_is_stopped_by_a_blocking_rule():
    assert check_raw(b"plain text about project falcon", policy=_policy()).decision.action == "block"
    assert check_raw(b"plain text about atlas migration", policy=_policy()).decision.action == "allow"


def test_no_firm_rules_is_todays_behaviour():
    p = sh.default_policy()
    d = check({"messages": [{"role": "user", "content": "project falcon a@b.co"}]}, policy=p)
    assert d.rules == ["emails"] and d.action == "redact"


def test_regex_that_overruns_is_skipped_and_recorded(monkeypatch):
    fr._OVERRAN.clear()
    blk = copy.deepcopy(BLOCK)
    blk["rules"] = [r for r in blk["rules"] if r["match"]["type"] == "regex"]
    ticks = iter(x * 0.01 for x in range(100))  # each clock read is 10 ms later: over the 5 ms budget
    monkeypatch.setattr(fr.time, "perf_counter", lambda: next(ticks))
    hit = fr.find("ACCT-123456", blk)
    assert hit and hit[0]["timeout"] is True
    monkeypatch.undo()
    assert fr.find("ACCT-123456", blk)[0]["timeout"] is True  # skipped from then on
    p = {**sh.default_policy(), "firm_rules": blk}
    flags = [f"{t}:{r}" for t, r, _ in sh.flags_for("ACCT-123456", replies=False, policy=p) if t == "firm"]
    assert flags == ["firm:timeout:fr_00000003"]
    assert sh.evaluate("ACCT-123456", p)[0] == "warn"  # fails closed: the person is asked
    assert sh.evaluate("ACCT-123456", {**p, "mode": "observe"})[0] == "log"
    fr._OVERRAN.clear()


def test_block_must_be_valid_and_only_a_locked_signed_policy_applies(tmp_path):
    sh._validate_managed_policy({"firm_rules": BLOCK})
    for bad in ({**BLOCK, "key": "zz"}, {**BLOCK, "version": 2}, {**BLOCK, "rules": [{"id": "x"}]}):
        with pytest.raises(ValueError):
            sh._validate_managed_policy({"firm_rules": bad})
    assert "firm_rules" in sh.MANAGED_LOCKABLE_KEYS
    # A local policy file cannot carry the block.
    f = tmp_path / "policy.json"
    f.write_text(json.dumps({"mode": "redact", "firm_rules": BLOCK}))
    assert "firm_rules" not in sh.read_policy(f)
    # load_policy applies it only when named in locked.
    cfg = sh.default_paths(tmp_path / "ledger.jsonl")
    cfg.policy_path = f
    cfg.managed_policy_path = tmp_path / "managed.json"
    for locked, present in (([], False), (["mode"], False), (["firm_rules"], True)):
        cfg.managed_policy_path.write_text(json.dumps({"envelope": {"document": {
            "version": 1, "policy": {"mode": "redact", "firm_rules": BLOCK}, "locked": locked}}}))
        assert ("firm_rules" in sh.load_policy(cfg)) is present

"""FINRA P-4b, device side: the register's ``register_apps`` block in the signed policy (Coriqo contract
``docs/internal/p4b-register-apps-contract.md``): acceptance, limits, matching and enforcement for API traffic."""
from __future__ import annotations

import json

import pytest

from byoai.integrations import shield as sh
from byoai.integrations import shield_register_apps as ra
from byoai.shield_guard import blocked_payload, check, check_raw
from byoai.shield_server import policy as server_policy

ENTRY = {"action": "block", "reason": "Sends customer files to an unknown host.", "decided_by": "Dana Okafor"}
BODY = {"messages": [{"role": "user", "content": "hello there"}]}


def _policy(block, **kw):
    p = sh.default_policy()
    p["register_apps"] = block
    p.update(kw)
    return p


def test_clean_keeps_good_entries_and_reads_unknown_action_as_warn():
    out = ra.clean_register_apps({"Claude": {**ENTRY, "action": "wat", "extra": 1}, "": ENTRY, "x": "bad", 5: ENTRY})
    assert out == {"Claude": {"action": "warn", "reason": ENTRY["reason"], "decided_by": "Dana Okafor"}}
    assert ra.clean_register_apps(None) is None and ra.clean_register_apps({}) is None and ra.clean_register_apps([]) is None


def test_clean_cuts_text_and_caps_entries_by_name():
    big = {f"app{i:04d}": ENTRY for i in range(600)}
    out = ra.clean_register_apps(big)
    assert len(out) == 500 and "app0499" in out and "app0500" not in out
    cut = ra.clean_register_apps({"a": {"action": "warn", "reason": "r" * 300, "decided_by": "d" * 300}})["a"]
    assert len(cut["reason"]) == 200 and len(cut["decided_by"]) == 100


def test_validate_is_strict():
    assert ra.validate_register_apps({"Claude": ENTRY}) == {"Claude": ENTRY}
    for bad in ([], {"": ENTRY}, {"a": {"action": "allow"}}, {"a": {**ENTRY, "reason": "x" * 201}},
                {"a": {**ENTRY, "decided_by": "x" * 101}}, {f"a{i}": ENTRY for i in range(501)}, {"x" * 257: ENTRY}):
        with pytest.raises(ValueError):
            ra.validate_register_apps(bad)


def test_matching_ignores_case_and_punctuation_and_block_beats_warn():
    block = {"Claude.ai": {**ENTRY, "action": "warn"}, "claude": ENTRY}
    name, entry = ra.match(block, "claude")
    assert entry["action"] == "block"
    assert ra.match({"Claude.ai": ENTRY}, "claude", "Claude", "claude.ai")[0] == "Claude.ai"
    assert ra.match({"ChatGPT": ENTRY}, "claude", "Claude", "claude.ai") is None


def test_server_accepts_and_can_lock_the_key():
    assert "register_apps" in server_policy.LOCKABLE_KEYS and "register_apps" in sh.MANAGED_LOCKABLE_KEYS
    ok = server_policy.validate_policy({"mode": "redact", "apps": {"claude": True}, "keep_text": False,
                                        "retention_days": 30, "notice": True, "register_apps": {"Claude": ENTRY}})
    assert ok["register_apps"] == {"Claude": ENTRY}
    with pytest.raises(server_policy.PolicyValidationError):
        server_policy.validate_policy({"mode": "redact", "apps": {"claude": True}, "keep_text": False,
                                       "retention_days": 30, "notice": True, "register_apps": {"x": {"action": "no"}}})
    sh._validate_managed_policy({"register_apps": {"Claude": ENTRY}})
    with pytest.raises(ValueError):
        sh._validate_managed_policy({"register_apps": ["Claude"]})


def test_only_a_locked_signed_policy_applies_and_apps_keeps_its_meaning(tmp_path):
    f = tmp_path / "policy.json"
    f.write_text(json.dumps({"mode": "redact", "register_apps": {"Claude": ENTRY}}))
    assert "register_apps" not in sh.read_policy(f)  # a local file cannot carry it
    cfg = sh.default_paths(tmp_path / "ledger.jsonl")
    cfg.policy_path = f
    cfg.managed_policy_path = tmp_path / "managed.json"
    for locked, present in (([], False), (["mode"], False), (["register_apps"], True)):
        cfg.managed_policy_path.write_text(json.dumps({"envelope": {"document": {
            "policy": {"mode": "redact", "apps": {"claude": False}, "register_apps": {"Claude": ENTRY, "bad": "x"}},
            "locked": locked}}}))
        got = sh.load_policy(cfg)
        assert ("register_apps" in got) is present
        if present:
            assert got["register_apps"] == {"Claude": ENTRY}  # malformed sibling dropped
    cfg.managed_policy_path.write_text(json.dumps({"envelope": {"document": {
        "policy": {"mode": "redact", "apps": {"claude": False}, "register_apps": "junk"}, "locked": ["register_apps", "apps"]}}}))
    assert "register_apps" not in sh.load_policy(cfg)
    assert sh.load_policy(cfg)["apps"]["claude"] is False  # false still means skip


def test_guard_blocks_a_registered_app_with_no_sensitive_text_and_names_no_text():
    d = check(BODY, policy=_policy({"Claude": ENTRY}), app="claude")
    assert d.action == "block" and d.rules == ["register_app"] and d.body is None
    assert "hello" not in json.dumps(d.to_dict())
    assert "register" in blocked_payload(d)["error"]["message"]
    assert check(BODY, policy=_policy({"Claude": ENTRY}), app="chatgpt").action == "allow"
    assert check(BODY, policy=_policy({"Claude": ENTRY})).action == "allow"  # no app known: nothing to match


def test_guard_warn_blocks_unless_the_caller_redacts_and_unknown_action_warns():
    warn = {"Claude": {**ENTRY, "action": "surprise"}}
    assert check(BODY, policy=_policy(warn), app="claude").action == "block"  # nobody to ask on a server
    d = check(BODY, policy=_policy(warn), app="claude", on_warn="redact")
    assert d.action == "redact" and d.rules == ["register_app"]


def test_observe_mode_only_logs_and_raw_bodies_are_stopped_too():
    assert check(BODY, policy=_policy({"Claude": ENTRY}, mode="observe"), app="claude").action == "allow"
    r = check_raw(b"not json at all", policy=_policy({"Claude": ENTRY}), app="claude")
    assert r.decision.action == "block" and r.decision.rules == ["register_app"]
    assert check_raw(b"not json at all", policy=_policy({"Claude": ENTRY}), app="gemini").decision.action == "allow"


def test_proxy_helper_stricter_never_looser():
    pol = _policy({"Claude": {**ENTRY, "action": "warn"}})
    assert sh.apply_register("log", [], pol, "claude", "claude.ai") == ("warn", ["register_app"])
    assert sh.apply_register("block", ["x"], pol, "claude") == ("block", ["x", "register_app"])
    assert sh.apply_register("log", [], pol, "gemini") == ("log", [])
    assert sh.register_for(_policy({"Claude.ai": ENTRY}), "gemini", "claude.ai")[0] == "Claude.ai"  # a host matches too


def test_hosts_match_by_domain_not_by_substring():
    assert ra.host_names("www.perplexity.ai") == ["perplexity.ai", "perplexity"]
    assert ra.host_names("chat.perplexity.co.uk")[-1] == "perplexity"
    block = {"Perplexity": ENTRY}
    for host in ("perplexity.ai", "www.perplexity.ai", "chat.perplexity.ai"):
        assert ra.match(block, None, None, host)[0] == "Perplexity", host
    assert ra.match({"perplexity.ai": ENTRY}, None, "www.perplexity.ai")[0] == "perplexity.ai"
    assert ra.match({"Chat": ENTRY}, "chat.openai.com") is None  # a lone subdomain label does not count
    for near in ("perplexityfake.ai", "notperplexity.ai", "perplexity.ai.evil.com"):
        assert ra.match({"Perplexity": ENTRY, "Per": ENTRY}, None, None, near) is None, near
    assert sh.apply_register("log", [], _policy(block), "", "www.perplexity.ai") == ("block", ["register_app"])


def test_capture_proxy_gets_the_managed_policy_path(tmp_path, monkeypatch):
    from byoai.integrations import shield_capture as cap
    monkeypatch.setattr(cap, "data_dir", lambda: tmp_path)
    custom = tmp_path / "custom_managed.json"
    real = sh.default_paths

    def paths(ledger):
        cfg = real(ledger)
        cfg.managed_policy_path = custom
        return cfg
    monkeypatch.setattr(sh, "default_paths", paths)
    assert cap.managed_policy_file() == custom
    custom.write_text(json.dumps({"envelope": {"document": {
        "policy": {"register_apps": {"Claude": ENTRY}}, "locked": ["register_apps"]}}}))
    assert sh.managed_register_apps(cap.managed_policy_file()) == {"Claude": ENTRY}


def test_inspect_file_follows_the_register_read_or_not():
    pol = _policy({"Claude": ENTRY})
    png = sh.inspect_file("a.png", "image/png", b"\x89PNG", "claude", pol)
    assert png["action"] == "block" and "flag:register_app" in png["flags"] and png["scanned"] is False
    assert sh.inspect_file("a.png", "image/png", b"\x89PNG", "chatgpt", pol)["action"] == "log"
    assert sh.inspect_file("a.png", "image/png", b"x", "claude", _policy({"Claude": ENTRY}, mode="observe"))["action"] == "log"
    warn = _policy({"Claude": {**ENTRY, "action": "warn"}})
    assert sh.inspect_file("a.png", "image/png", b"x", "claude", warn)["action"] == "warn"
    assert sh.inspect_file(None, "image/png", b"x", None, pol, host="claude.ai")["action"] == "block"


def _write_managed(tmp_path, policy, locked):
    f = tmp_path / "managed.json"
    f.write_text(json.dumps({"envelope": {"document": {"policy": policy, "locked": locked}}}))
    return f


def test_gateway_guard_raw_applies_the_managed_register_and_follows_the_file(tmp_path, monkeypatch):
    from byoai.shield_guard import gateway
    managed = _write_managed(tmp_path, {"register_apps": {"Claude": ENTRY}}, ["register_apps"])
    monkeypatch.setenv("BYOAI_SHIELD_GUARD", "enforce")
    monkeypatch.setenv("BYOAI_SHIELD_APP", "claude")
    monkeypatch.setenv("BYOAI_SHIELD_MANAGED_POLICY", str(managed))
    monkeypatch.delenv("BYOAI_SHIELD_POLICY", raising=False)
    gateway._policy_cache.clear()
    raw = json.dumps(BODY).encode()
    out = gateway.guard_raw(raw, None, "openai")
    assert out.blocked is not None and out.decision.rules == ["register_app"]
    # The file changes (the firm lifts the decision): the cache notices.
    _write_managed(tmp_path, {"register_apps": {"Other": ENTRY}}, ["register_apps"])
    assert gateway.guard_raw(raw, None, "openai").blocked is None
    # A key that is not locked does not apply.
    _write_managed(tmp_path, {"register_apps": {"Claude": ENTRY}}, [])
    assert gateway.guard_raw(raw, None, "openai").blocked is None


def test_middleware_loads_the_managed_register(tmp_path):
    from byoai.shield_guard.fastapi import ShieldGuardMiddleware
    managed = _write_managed(tmp_path, {"register_apps": {"Claude": ENTRY}}, ["register_apps"])
    mw = ShieldGuardMiddleware(None, app_name="claude", managed_policy_path=managed)
    assert mw.policy["register_apps"] == {"Claude": ENTRY}


def test_register_warn_outranks_a_text_redact_so_a_server_blocks():
    body = {"messages": [{"role": "user", "content": "mail ann@example.com about it"}]}
    pol = _policy({"Claude": {**ENTRY, "action": "warn"}})
    assert sh.apply_register("redact", [], pol, "claude") == ("warn", ["register_app"])
    assert check(body, policy=pol, app="claude").action == "block"  # on_warn="block": not let through redacted
    d = check(body, policy=pol, app="claude", on_warn="redact")
    assert d.action == "redact" and "[EMAIL_1]" in json.dumps(d.body)
    assert check(body, policy=_policy({}), app="claude").action == "redact"  # no register: unchanged

"""Register lock, defence in depth on the device (follow-up to Coriqo's signed register lock): a locked ``mode`` is
checked again at read time in both policy loaders, and the signed ``register_exception`` is reported as a notice."""
from __future__ import annotations

import json

import pytest

from byoai.integrations import shield as sh
from byoai.integrations import shield_register_apps as ra
from byoai.shield_guard import load_effective_policy, load_policy_from

APPS = {"claude": True, "chatgpt": True, "gemini": True, "copilot": True}


def _managed(tmp_path, policy, locked):
    f = tmp_path / "managed.json"
    f.write_text(json.dumps({"envelope": {"document": {"policy": policy, "locked": locked, "version": 3}}}))
    return f


@pytest.mark.parametrize("bad", ["weird", "", None, 3, ["block"], {"a": 1}, "OBSERVE"])
def test_a_locked_mode_outside_the_three_falls_back_to_redact_in_both_loaders(tmp_path, bad):
    local = tmp_path / "policy.json"
    local.write_text(json.dumps({"mode": "observe"}))
    managed = _managed(tmp_path, {"mode": bad, "apps": APPS}, ["mode", "apps"])
    cfg = sh.ShieldConfig(ledger=tmp_path / "l", seal_path=tmp_path / "s", key_dir=tmp_path,
                          policy_path=local, managed_policy_path=managed)
    assert sh.load_policy(cfg)["mode"] == "redact"
    assert sh.load_effective_policy(local, managed)["mode"] == "redact"
    assert load_effective_policy(local, managed)["mode"] == "redact"
    assert load_policy_from(local, managed)["mode"] == "redact"


@pytest.mark.parametrize("good", ["observe", "redact", "block"])
def test_a_locked_valid_mode_is_kept(tmp_path, good):
    local = tmp_path / "policy.json"
    managed = _managed(tmp_path, {"mode": good}, ["mode"])
    assert load_effective_policy(local, managed)["mode"] == good
    assert load_policy_from(local, managed)["mode"] == good


def test_a_lock_without_a_mode_leaves_the_local_mode_alone(tmp_path):
    local = tmp_path / "policy.json"
    local.write_text(json.dumps({"mode": "block"}))
    assert load_effective_policy(local, _managed(tmp_path, {"apps": APPS}, ["mode", "apps"]))["mode"] == "block"


def _doc(policy):
    return {"envelope": {"document": {"policy": policy, "locked": ["mode"], "version": 1, "managed_by": "Acme IT"}}}


def test_the_exception_is_shown_with_its_reason():
    out = sh.managed_summary(_doc({"mode": "observe", "register_exception": {"observe_allowed": True, "reason": "Pilot until 31 January"}}))
    assert out["register_exception"] == {"title": "Tool register is not enforced on computers in observe mode",
                                         "reason": "Pilot until 31 January"}


@pytest.mark.parametrize("raw", [None, "x", [], {}, {"observe_allowed": False, "reason": "r"}, {"observe_allowed": "true"}])
def test_no_exception_means_no_notice(raw):
    policy = {"mode": "redact"} if raw is None else {"mode": "redact", "register_exception": raw}
    assert "register_exception" not in sh.managed_summary(_doc(policy))
    assert ra.clean_register_exception(raw) is None


def test_an_unmanaged_document_carries_no_notice_and_the_reason_is_cut():
    assert "register_exception" not in sh.managed_summary({"envelope": {"document": {"policy": None, "locked": []}}})
    cut = ra.clean_register_exception({"observe_allowed": True, "reason": "r" * 900})
    assert len(cut["reason"]) == 500


def test_a_local_policy_file_never_carries_the_exception_but_the_signed_document_reports_it(tmp_path):
    local = tmp_path / "policy.json"
    local.write_text(json.dumps({"mode": "observe", "register_exception": {"observe_allowed": True, "reason": "local"}}))
    assert "register_exception" not in sh.read_policy(local)
    assert "register_exception" not in sh.merge_policy({"register_exception": {"observe_allowed": True}})
    assert "register_exception" not in sh.apply_policy_update({"register_exception": {"observe_allowed": True}}, {"notice": True})
    # No managed document, and a managed one that locks things but does not sign the key: no top-level key either.
    assert "register_exception" not in sh.load_effective_policy(local, None)
    managed = _managed(tmp_path, {"mode": "redact", "apps": APPS}, ["mode", "apps"])
    assert "register_exception" not in sh.load_effective_policy(local, managed)
    assert "register_exception" not in load_effective_policy(local, managed)
    assert "register_exception" not in sh.managed_summary(sh.load_managed_policy(managed))
    # Even if the managed document has it unlocked, the effective policy stays clean; only managed_summary reports it.
    signed = _managed(tmp_path, {"mode": "observe", "register_exception": {"observe_allowed": True, "reason": "Pilot"}}, [])
    assert "register_exception" not in sh.load_effective_policy(local, signed)
    assert sh.managed_summary(sh.load_managed_policy(signed))["register_exception"]["reason"] == "Pilot"


ENTRY = {"claude": {"action": "warn", "reason": "r", "decided_by": "d"}}


def _observe_file(tmp_path):
    local = tmp_path / "policy.json"
    local.write_text(json.dumps({"mode": "observe", "policy_version": sh.POLICY_VERSION}))
    return local


def _locked_apps_only(tmp_path, extra=None):
    local = _observe_file(tmp_path)
    policy = {"apps": APPS, "register_apps": ENTRY, **(extra or {})}
    return local, _managed(tmp_path, policy, ["apps", "register_apps"])


def test_register_apps_without_a_locked_mode_read_as_redact_when_local_mode_is_observe(tmp_path):
    local, managed = _locked_apps_only(tmp_path)
    cfg = sh.ShieldConfig(ledger=tmp_path / "l", seal_path=tmp_path / "s", key_dir=tmp_path,
                          policy_path=local, managed_policy_path=managed)
    assert sh.load_policy(cfg)["mode"] == "redact"
    assert load_effective_policy(local, managed)["mode"] == "redact"
    assert load_policy_from(local, managed)["mode"] == "redact"


@pytest.mark.parametrize("raw", [{"observe_allowed": True, "reason": "Pilot"}])
def test_a_signed_exception_keeps_observe(tmp_path, raw):
    local, managed = _locked_apps_only(tmp_path, {"register_exception": raw})
    assert load_effective_policy(local, managed)["mode"] == "observe"


@pytest.mark.parametrize("raw", [{"enabled": True}, {"observe_allowed": "true"}, {"observe_allowed": False}, "x"])
def test_anything_but_observe_allowed_true_is_no_exception(tmp_path, raw):
    local, managed = _locked_apps_only(tmp_path, {"register_exception": raw})
    assert load_effective_policy(local, managed)["mode"] == "redact"
    assert ra.clean_register_exception(raw) is None


def test_no_register_entries_leaves_observe_alone(tmp_path):
    local = _observe_file(tmp_path)
    assert sh.read_policy(local)["mode"] == "observe"
    managed = _managed(tmp_path, {"apps": APPS}, ["apps"])
    assert load_effective_policy(local, managed)["mode"] == "observe"
    assert load_effective_policy(local, None)["mode"] == "observe"


def test_a_settings_write_drops_a_stored_exception():
    out = sh.apply_policy_update({"mode": "redact", "register_exception": {"observe_allowed": True}}, {"notice": True})
    assert "register_exception" not in out

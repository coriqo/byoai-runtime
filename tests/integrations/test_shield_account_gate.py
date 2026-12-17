"""`RequireAccount`: an organisation can require people to connect Shield to Coriqo."""
from __future__ import annotations

import json
import os
import plistlib
import sys

import pytest

pytest.importorskip("cryptography")

from tests.integrations.test_shield import _serve, make_cfg  # noqa: E402
from tests.integrations.test_shield_desktop_connect import _get, _post, _skip  # noqa: E402

from byoai.integrations import shield_account_gate as gate  # noqa: E402
from byoai.integrations import shield_connect as sc  # noqa: E402
from byoai.integrations import shield_doctor, shield_enrol  # noqa: E402

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership check")
REAL_READ = shield_enrol.read_account_requirement


@pytest.fixture(autouse=True)
def managed(tmp_path, monkeypatch):
    """This computer's managed settings, as one temp enrol.json: call it to write them. The
    test user stands in for root as the trusted owner. The real machine's are never read."""
    path = tmp_path / "enrol.json"
    monkeypatch.setattr(shield_enrol, "managed_plist_path", lambda: tmp_path / "none.plist")
    monkeypatch.setattr(shield_enrol, "managed_file_path", lambda *a, **k: path)
    monkeypatch.setattr(shield_enrol, "_read_registry", lambda: {})
    uid = os.getuid() if hasattr(os, "getuid") else None
    monkeypatch.setattr(shield_enrol, "read_account_requirement",
                        lambda **kw: REAL_READ(**{"platform": "linux", "uid": uid, **kw}))
    monkeypatch.setattr(gate, "_cached", None)
    for name in ("BYOAI_CORIQO_URL", "BYOAI_CORIQO_LINK_HOSTS", "BYOAI_CORIQO_LINK_HOSTS_LOCKED",
                 "BYOAI_CORIQO_LINK_WORKSPACES"):
        monkeypatch.delenv(name, raising=False)

    def write(data):
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        path.chmod(0o644)
        gate._cached = None
        return path
    return write


def _enrol(cfg, text=None):
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    # A port nothing listens on: Coriqo can't be reached.
    (cfg.key_dir / "enrollment.json").write_text(text or json.dumps(
        {"device_id": "dev-1", "coriqo_base_url": "http://127.0.0.1:9", "enrolled_at": "2026-12-01",
         "tenant_slug": "acme"}))


def _status(base):
    return json.loads(_get(base + "/api/coriqo")[2])


def test_off_by_default(tmp_path, managed):
    cfg = make_cfg(tmp_path)
    assert shield_enrol.read_account_requirement() == shield_enrol.AccountRequirement()
    assert gate.account_gate(cfg, 4321) is None
    managed({"token": "cik_live_acme.1", "server_url": "https://c.example"})
    got = shield_enrol.read_account_requirement()
    assert not got.required and got.problem is None
    assert gate.account_gate(cfg, 4321) is None


@posix
@pytest.mark.parametrize("extra", [{}, {"token": "cik_live_acme.1", "server_url": "https://c.example"}])
def test_on_with_and_without_a_token(tmp_path, managed, extra):
    managed({"require_account": True, **extra})
    msg = gate.account_gate(make_cfg(tmp_path), 4321)
    assert msg and "http://127.0.0.1:4321/coriqo/connect" in msg
    assert (shield_enrol.read_managed() is not None) is bool(extra)   # the token is still found as before


@posix
def test_managed_preference_with_or_without_a_token(tmp_path):
    p = tmp_path / "com.coriqo.shield.plist"
    for extra in ({}, {"EnrolToken": "cik_live_acme.1"}):
        p.write_bytes(plistlib.dumps({"RequireAccount": True, "ServerUrl": "https://c.example", **extra}))
        p.chmod(0o644)
        got = REAL_READ(platform="darwin", plist_path=p, file_path=tmp_path / "x", uid=os.getuid())
        assert got.required and got.server_url == "https://c.example" and got.problem is None


def test_windows_uses_the_registry_and_never_the_file(tmp_path, managed):
    path = managed({"require_account": True})
    got = REAL_READ(platform="win32", registry=lambda: {}, file_path=path)
    assert not got.required and "HKLM" in got.problem
    assert REAL_READ(platform="win32", registry=lambda: {"RequireAccount": 1}, file_path=path).required


@posix
def test_a_file_an_ordinary_user_could_have_written_is_ignored(tmp_path, managed):
    path = managed({"require_account": True})
    path.chmod(0o666)
    assert "writable by group or other" in shield_enrol.read_account_requirement().problem
    assert gate.account_gate(make_cfg(tmp_path), 1) is None
    path.chmod(0o644)
    if os.getuid() != 0:  # owned by the person running Shield: fine for a token, not for this
        got = REAL_READ(platform="linux", file_path=path)
        assert not got.required and "must be owned by root" in got.problem


@posix
@pytest.mark.parametrize("value", ["true", "yes", 2, -1, 1.0, None, [], {}])
def test_a_malformed_value_is_off_and_says_why(tmp_path, managed, value):
    managed({"require_account": value})
    got = shield_enrol.read_account_requirement()
    assert not got.required and "must be true or false" in got.problem
    assert gate.account_gate(make_cfg(tmp_path), 1) is None
    assert shield_doctor.check_account_required(False).detail == got.problem


@posix
def test_unreadable_files_are_off(tmp_path, managed):
    managed("{not json")
    assert not shield_enrol.read_account_requirement().required
    assert shield_enrol.read_account_requirement().problem
    p = tmp_path / "bad.plist"
    p.write_text("<?xml version='1.0'?><plist><dict><key>RequireAccount")
    got = REAL_READ(platform="darwin", plist_path=p, file_path=tmp_path / "x", uid=os.getuid())
    assert not got.required and got.problem


@posix
def test_connected_passes_at_once_even_offline(tmp_path, managed):
    """The stored enrolment decides; nothing is asked of Coriqo, and a fresh connection is
    seen straight away although the setting itself is cached."""
    cfg = make_cfg(tmp_path)
    managed({"require_account": True})
    assert gate.account_gate(cfg, 1)
    _enrol(cfg)
    assert gate.account_gate(cfg, 1) is None


@posix
def test_the_gate_never_raises(tmp_path, managed, monkeypatch):
    managed({"require_account": True})
    assert gate.account_gate(object(), 1) is None

    def boom(**kw):
        raise RuntimeError
    monkeypatch.setattr(shield_enrol, "read_account_requirement", boom)
    gate._cached = None
    assert gate.account_gate(make_cfg(tmp_path), 1) is None


@posix
def test_required_takes_skip_away(tmp_path, managed):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    assert _skip(base, True)[0] == 200                       # skipped before IT turned it on
    assert _status(base)["account_required"] is False

    managed({"require_account": True, "server_url": "https://coriqo.acme.example"})
    st = _status(base)
    assert st["account_required"] is True and st["skipped"] is False and st["enrol_token_waiting"] is False
    page = _get(base + "/coriqo/connect")[2]
    assert "Your organisation requires" in page and "Sign in to Coriqo" in page
    assert "Skip" not in page and "/api/coriqo/skip" not in page
    assert "coriqo.acme.example" in page                     # IT's server, not the default
    code, body = _skip(base, True)
    assert code == 403 and "requires" in body["error"]

    managed({"require_account": True, "token": "cik_live_acme.1"})
    assert _status(base)["enrol_token_waiting"] is True

    managed({})                                              # turned off again: the choice is back
    assert sc.skipped_at(cfg.key_dir.parent) is not None and _status(base)["skipped"] is True


@posix
def test_required_connection_cannot_be_disconnected(tmp_path, managed):
    cfg = make_cfg(tmp_path)
    managed({"require_account": True})
    _enrol(cfg)
    base = _serve(cfg)
    assert "Disconnect from Coriqo" not in _get(base + "/coriqo/connect")[2]
    assert _post(base, "/api/coriqo/disconnect", base)[0] == 403
    assert (cfg.key_dir / "enrollment.json").exists()


@posix
def test_a_damaged_enrolment_does_not_trap_the_person(tmp_path, managed):
    """Not connected, and IT holds Disconnect: pressing Sign in sets the damaged file aside."""
    cfg = make_cfg(tmp_path)
    managed({"require_account": True})
    _enrol(cfg, "{not json")
    base = _serve(cfg)
    assert gate.account_gate(cfg, 1)
    assert _post(base, "/api/coriqo/connect", base)[0] == 200
    assert not (cfg.key_dir / "enrollment.json").exists()
    assert list(cfg.key_dir.glob("enrollment.json.disconnected-*"))

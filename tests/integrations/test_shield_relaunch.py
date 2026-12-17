"""After a silent Windows upgrade: what starts again, for whom, and when the installers ask for it."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from byoai.integrations import shield_relaunch as r

REPO = Path(__file__).resolve().parents[2]


def test_what_a_person_had_is_started_again(tmp_path):
    exe = tmp_path / "byoai-shield.exe"
    assert r.to_start(exe, capture_wanted=False, capture_running=False) == [[str(exe)]]
    assert [str(exe), "capture"] in r.to_start(exe, capture_wanted=True, capture_running=False)
    # A second capture would put the proxy settings back under the first one.
    assert r.to_start(exe, capture_wanted=True, capture_running=True) == [[str(exe)]]
    (tmp_path / "CoriqoShieldTray.exe").touch()
    assert r.to_start(exe, capture_wanted=True, capture_running=False)[-1] == [str(tmp_path / "CoriqoShieldTray.exe")]


def test_it_does_nothing_outside_the_windows_build(capsys):
    if sys.platform == "win32" and getattr(sys, "frozen", False):
        pytest.skip("the build itself")
    assert r.main([]) == 1 and r.main(["--here"]) == 1
    assert "standalone build" in capsys.readouterr().err


def test_one_session_that_fails_does_not_stop_the_others(monkeypatch, capsys):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    asked = []

    def run(session, command):
        asked.append(session)
        if session == 2:
            exc = OSError(5, "denied")
            exc.winerror = 5
            raise exc
        assert command.endswith('" relaunch --here') and command.startswith('"')
    monkeypatch.setattr(r, "signed_in_sessions", lambda: [1, 2, 3])
    monkeypatch.setattr(r, "run_in_session", run)
    assert r.main([]) == 0 and asked == [1, 2, 3]
    assert "2 session(s)" in capsys.readouterr().out
    assert r.main(["--other"]) == 1


def test_both_installers_relaunch_after_every_upgrade():
    iss = (REPO / "packaging/windows/shield.iss").read_text()
    assert 'Parameters: "relaunch"; Flags: runhidden waituntilterminated; Check: IsSystemUpgrade' in iss
    assert "procedure DeinitializeSetup" in iss and "GetUserNameString" not in iss
    assert "CloseApplications=no" in iss and "CanRelaunch and not Relaunched" in iss  # 0.1 has no such command
    wxs = (REPO / "packaging/windows/shield.wxs").read_text()
    [line] = [x for x in wxs.splitlines() if '<Custom Action="CA_Relaunch"' in x]
    assert "WIX_UPGRADE_DETECTED" in line and 'Before="InstallFinalize"' in line
    assert "NOLAUNCH" not in line and "UserSID" not in line
    assert "LogonUser" not in wxs  # the account's name is translated


def test_a_second_capture_leaves_the_first_ones_proxy_settings_alone(tmp_path, monkeypatch, capsys):
    pytest.importorskip("mitmproxy")
    from byoai.integrations import shield_capture as cap
    from byoai.integrations import shield_winproxy as wp
    monkeypatch.setattr(cap, "data_dir", lambda: tmp_path)
    touched = []
    monkeypatch.setattr(wp, "apply", lambda **_: touched.append("apply"))
    monkeypatch.setattr(wp, "restore", lambda **_: touched.append("restore"))
    first = cap.hold_lock(tmp_path / "capture.lock")
    assert first is not None
    assert cap.run_capture([]) == 0 and touched == []
    assert "already running" in capsys.readouterr().out
    first.close()
    again = cap.hold_lock(tmp_path / "capture.lock")
    assert again is not None
    again.close()

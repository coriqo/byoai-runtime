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
    # After an upgrade `relaunch` starts them, so these must not: two Shields break the record.
    launches = [x for x in wxs.splitlines() if '<Custom Action="CA_Launch' in x]
    assert len(launches) == 3 and all("NOT (WIX_UPGRADE_DETECTED OR INNO_UNINSTALLER)" in x for x in launches)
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


def test_a_status_line_never_ends_shield_for_want_of_a_character(tmp_path, monkeypatch):
    import io

    from byoai.integrations.shield_launcher import log_output_without_console
    out, err = (io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict") for _ in range(2))
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    log_output_without_console(tmp_path)
    print("Coriqo Shield \u2192 http://127.0.0.1:17831/shield", flush=True)
    assert "\u2192".encode() in out.buffer.getvalue()
    assert not (tmp_path / "shield.log").exists()


def test_what_is_started_again_keeps_its_own_log(tmp_path, monkeypatch):
    from byoai.integrations import shield, shield_capture, shield_winproxy
    monkeypatch.setattr(shield_capture, "ledger_and_policy", lambda: (tmp_path / "l", tmp_path / "p"))
    monkeypatch.setattr(shield_winproxy, "saved_path", lambda: tmp_path / "saved")
    monkeypatch.setattr(shield, "read_proxy_alive", lambda _: None)
    calls = []
    monkeypatch.setattr(r.subprocess, "Popen", lambda command, **kw: calls.append((command, kw)))
    r.start_here(tmp_path / "byoai-shield.exe")
    [(command, kw)] = calls
    assert command == [str(tmp_path / "byoai-shield.exe")] and not {"stdout", "stderr", "stdin"} & set(kw)


def test_two_shields_started_together_leave_the_record_whole(tmp_path):
    """Both used to seal the waiting rows before either had the port, and the record then looked changed."""
    import json
    import os
    import socket
    import subprocess
    import time

    from byoai.integrations import shield
    home = tmp_path / "home"
    data = home / ".byoai" / "shield"
    data.mkdir(parents=True)
    ledger = data / "captures.jsonl"
    ledger.write_text("".join(json.dumps({
        "kind": "desktop.chat.request", "wall_clock": f"2026-12-17 10:00:{i:02d}", "app": "claude", "chars": i,
        "verdict": "redact", "flags": [], "redactions": []}) + "\n" for i in range(12)))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "BYOAI_SHIELD_REKOR": "off",
           "BYOAI_SHIELD_CLAUDE_TRANSCRIPTS": "off", "PYTHONPATH": str(REPO / "src")}
    (data / "native-host-removed").touch()
    (data / "policy.json").write_text(json.dumps({"policy_version": 2, "discovery_mode": "off"}))
    both = [subprocess.Popen([sys.executable, "-m", "byoai.integrations.shield", str(ledger), "--port", str(port)],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(2)]
    try:
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline and all(p.poll() is None for p in both):
            time.sleep(0.1)
        ended = [p for p in both if p.poll() is not None]
        assert len(ended) == 1 and b"already running" in ended[0].stderr.read()
    finally:
        for p in both:
            p.kill()
            p.wait()
    cfg = shield.ShieldConfig(ledger=ledger, seal_path=data / "sealchain.json", key_dir=data / "keys")
    feed = shield.Feed(cfg)
    feed.scan_initial()
    out = feed.seals.verify_chain()
    assert out["tamper_evident"] is True and not out.get("incidents"), out

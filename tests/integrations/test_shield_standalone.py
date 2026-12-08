"""The standalone (no-Python) Shield build: how it starts itself, registers the browser
helper machine-wide, and what the installers put on the computer."""
from __future__ import annotations

import importlib.util
import json
import plistlib
import sys
from pathlib import Path

import pytest

from byoai.integrations import shield_launcher, shield_login, shield_native

REPO = Path(__file__).resolve().parents[2]


def _build_script():
    spec = importlib.util.spec_from_file_location("build_shield_standalone",
                                                  REPO / "scripts" / "build_shield_standalone.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_native_host_call_is_recognised_by_its_origin_argument():
    assert shield_launcher.is_native_host_call(["exe", "chrome-extension://abc/", "--parent-window=0"])
    assert not shield_launcher.is_native_host_call(["exe"])
    assert not shield_launcher.is_native_host_call(["exe", "enrol", "--token-file", "t"])
    # The program's own name is never read as the origin.
    assert not shield_launcher.is_native_host_call(["chrome-extension://abc/"])


def test_login_item_runs_the_frozen_program_itself(monkeypatch):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", "/opt/shield/byoai-shield")
    assert shield_login._argv(Path("/l.jsonl"), 17831) == ["/opt/shield/byoai-shield", "/l.jsonl", "--port", "17831"]
    assert shield_login.windows_command(Path("/l.jsonl"), 17831).startswith('"/opt/shield/byoai-shield" "/l.jsonl"')


def test_login_item_from_pip_still_runs_the_module(monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert shield_login._argv(Path("/l.jsonl"), 1, python="/py")[:3] == ["/py", "-m", "byoai.integrations.shield"]


def test_per_user_launcher_execs_the_frozen_program(tmp_path):
    home = tmp_path / "home"
    (home / "Library" / "Application Support" / "Google" / "Chrome").mkdir(parents=True)
    shield_native.install(home=home, platform="darwin", python="/opt/s/byoai-shield", env={}, frozen=True)
    launcher = (home / ".byoai" / "shield" / "native-host" / "shield-native-host").read_text()
    assert 'exec /opt/s/byoai-shield "$@"' in launcher
    assert "-m byoai" not in launcher
    shield_native.install(home=home, platform="darwin", python="/py", env={}, frozen=False)
    assert "-m byoai.integrations.shield_native" in \
        (home / ".byoai" / "shield" / "native-host" / "shield-native-host").read_text()


def test_system_install_writes_every_browser_manifest_and_removes_them(tmp_path):
    exe = "/Library/Application Support/Coriqo Shield/byoai-shield/byoai-shield"
    done = shield_native.install_system(exe=exe, platform="darwin", root=tmp_path)
    assert len(done) == len(shield_native.SYSTEM_DIRS["darwin"]) + len(shield_native.FIREFOX_SYSTEM_DIRS["darwin"])
    ff = json.loads((tmp_path / "Library/Application Support/Mozilla/NativeMessagingHosts/com.coriqo.shield.json").read_text())
    assert ff["path"] == exe and ff["allowed_extensions"] == list(shield_native.FIREFOX_EXTENSION_IDS)
    m = json.loads((tmp_path / "Library/Google/Chrome/NativeMessagingHosts/com.coriqo.shield.json").read_text())
    assert m["path"] == exe and m["type"] == "stdio" and m["name"] == shield_native.HOST_NAME
    # Only the official IDs, whatever the installer's environment says.
    assert m["allowed_origins"] == [f"chrome-extension://{i}/" for i in shield_native.allowed_extension_ids({})]
    assert (tmp_path / "Library/Microsoft/Edge/NativeMessagingHosts/com.coriqo.shield.json").exists()
    gone = shield_native.install_system(exe=exe, platform="darwin", root=tmp_path, remove=True)
    assert len(gone) == len(done)
    assert not (tmp_path / "Library/Google/Chrome/NativeMessagingHosts/com.coriqo.shield.json").exists()


def test_system_install_ignores_extra_ids_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("BYOAI_SHIELD_EXTENSION_IDS", "a" * 32)
    shield_native.install_system(exe="/x", platform="linux", root=tmp_path)
    m = json.loads((tmp_path / "etc/opt/chrome/native-messaging-hosts/com.coriqo.shield.json").read_text())
    assert not any("a" * 32 in o for o in m["allowed_origins"])


def test_system_install_on_windows_points_hklm_keys_at_the_manifest(tmp_path):
    reg: dict[str, str | None] = {}
    exe = tmp_path / "byoai-shield.exe"
    shield_native.install_system(exe=str(exe), platform="win32", reg_set=reg.__setitem__)
    manifest = tmp_path / "com.coriqo.shield.json"
    assert json.loads(manifest.read_text())["path"] == str(exe)
    ff_manifest = tmp_path / "com.coriqo.shield.firefox.json"
    assert json.loads(ff_manifest.read_text())["allowed_extensions"] == list(shield_native.FIREFOX_EXTENSION_IDS)
    assert set(reg) == {*shield_native.WINDOWS_KEYS, shield_native.FIREFOX_WINDOWS_KEY}
    assert {reg[k] for k in shield_native.WINDOWS_KEYS} == {str(manifest)}
    assert reg[shield_native.FIREFOX_WINDOWS_KEY] == str(ff_manifest)
    assert any(k.startswith(r"SOFTWARE\Google\Chrome\NativeMessagingHosts") for k in reg)
    assert any(k.startswith(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts") for k in reg)
    shield_native.install_system(exe=str(exe), platform="win32", reg_set=reg.__setitem__, remove=True)
    assert not manifest.exists() and not ff_manifest.exists() and set(reg.values()) == {None}


def test_system_install_cli_rejects_unknown_arguments():
    import io
    out = io.StringIO()
    assert shield_native.run_install(["--system", "--bogus"], out=out) == 2
    assert "--system" in out.getvalue()


def test_system_install_refused_from_a_pip_install(monkeypatch):
    import io
    monkeypatch.delattr(sys, "frozen", raising=False)
    out = io.StringIO()
    assert shield_native.run_install(["--system"], out=out) == 2
    assert "standalone build" in out.getvalue()


def test_macos_launch_agents_start_shield_and_enrol_for_every_user():
    agents = _build_script().launch_agents("/x/byoai-shield")
    shield, enrol = agents["com.coriqo.shield"], agents["com.coriqo.shield.enrol"]
    assert shield["ProgramArguments"] == ["/x/byoai-shield"] and shield["RunAtLoad"]
    assert shield["KeepAlive"] == {"SuccessfulExit": False}
    assert enrol["ProgramArguments"][:2] == ["/x/byoai-shield", "enrol"]
    assert "KeepAlive" not in enrol  # runs once per login; already enrolled is a no-op
    for p in agents.values():
        plistlib.dumps(p)  # valid plist


def test_windows_installer_registers_host_and_logon_entries():
    iss = (REPO / "packaging" / "windows" / "shield.iss").read_text()
    assert "install-native-host --system" in iss
    assert "install-native-host --system --uninstall" in iss
    assert r"CurrentVersion\Run" in iss and "enrol --jitter-seconds" in iss
    assert "PrivilegesRequired=admin" in iss


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell scripts")
def test_macos_scripts_are_valid_shell():
    import subprocess
    for name in ("postinstall", "uninstall.sh"):
        subprocess.run(["sh", "-n", str(REPO / "packaging" / "macos-standalone" / name)], check=True)

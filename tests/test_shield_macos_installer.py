"""The macOS beta installer's scripts: valid shell, per-user, and nothing run as root."""
from __future__ import annotations

import subprocess
from pathlib import Path

MAC = Path(__file__).resolve().parent.parent / "packaging" / "macos"


def test_installer_scripts_are_valid_shell():
    for name in ("install-for-user.sh", "uninstall.sh", "postinstall", "claude-code-hooks.sh"):
        subprocess.run(["sh", "-n", str(MAC / name)], check=True)


def test_postinstall_runs_the_install_as_the_signed_in_user_not_root():
    post = (MAC / "postinstall").read_text()
    assert 'launchctl asuser "$USER_ID" sudo -u "$USER_NAME"' in post
    assert '[ "$USER_NAME" = "root" ]' in post


def test_install_uses_a_private_environment_and_the_bundled_wheel():
    inst = (MAC / "install-for-user.sh").read_text()
    assert 'APP="$HOME/.byoai/shield/app"' in inst
    assert '[shield]' in inst and "--install-login-item" in inst and "install-native-host" in inst
    assert "sys.version_info >= (3, 10)" in inst


def test_uninstall_keeps_the_record():
    un = (MAC / "uninstall.sh").read_text()
    assert 'rm -rf "$APP"' in un and 'rm -rf "$HOME/.byoai/shield"' not in un

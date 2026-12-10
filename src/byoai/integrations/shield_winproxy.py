"""Point this Windows user at Shield's capture proxy, and put it back.

Two routes, because Windows apps find a proxy two ways:

* the **system proxy** (HKCU ``Internet Settings``), read by browsers and most
  desktop apps (Claude Desktop, ChatGPT);
* the **environment** (``HTTPS_PROXY`` and ``NODE_EXTRA_CA_CERTS``), read by
  command-line agents. Node programs such as Claude Code ignore the system
  proxy entirely, so without these they would bypass Shield.

Before changing anything, the values already there are saved to
``~/.byoai/shield/winproxy-saved.json``; :func:`restore` writes them back and
removes the file. Applying again while that file exists keeps the first saved
values, so a crash followed by a restart never saves Shield's own settings as
"what was there before". Each value is saved with its registry type, so a
``REG_EXPAND_SZ`` such as ``%USERPROFILE%\\corp-ca.pem`` comes back expandable.

All Windows access goes through :class:`Backend`, so the logic is tested on
any platform with a fake.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Protocol

INTERNET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
PROXY_VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride")
ENV_VALUES = ("HTTPS_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS")
BYPASS = "<local>;localhost;127.*;10.*;172.16.*;192.168.*"
NO_PROXY = "localhost,127.0.0.1,::1"


class Backend(Protocol):
    def get_proxy(self, name: str) -> object | None: ...
    def set_proxy(self, name: str, value: object | None) -> None: ...
    def get_env(self, name: str) -> str | None: ...
    def set_env(self, name: str, value: str | None) -> None: ...
    def notify(self) -> None: ...
    # A value as saved (JSON-safe): enough for put_back to write it back exactly.
    def snapshot(self, where: str, name: str) -> object: ...
    def put_back(self, where: str, name: str, snap: object) -> None: ...


def saved_path() -> Path:
    from byoai.integrations.shield import DATA_DIR
    return DATA_DIR / "winproxy-saved.json"


def apply(*, port: int, ca_pem: Path, backend: Backend | None = None,
          saved: Path | None = None) -> None:
    b = backend or WindowsBackend()
    saved = saved or saved_path()
    if not saved.exists():
        before = {"proxy": {n: b.snapshot("proxy", n) for n in PROXY_VALUES},
                  "env": {n: b.snapshot("env", n) for n in ENV_VALUES}}
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_text(json.dumps(before))
    addr = f"127.0.0.1:{port}"
    b.set_proxy("ProxyEnable", 1)
    b.set_proxy("ProxyServer", addr)
    b.set_proxy("ProxyOverride", BYPASS)
    b.set_env("HTTPS_PROXY", f"http://{addr}")
    b.set_env("NO_PROXY", NO_PROXY)
    b.set_env("NODE_EXTRA_CA_CERTS", str(ca_pem))
    b.notify()


def restore(*, backend: Backend | None = None, saved: Path | None = None) -> bool:
    """Write back what :func:`apply` saved. False when nothing was saved."""
    saved = saved or saved_path()
    try:
        before = json.loads(saved.read_text())
    except (OSError, ValueError):
        return False
    b = backend or WindowsBackend()
    for where, names in (("proxy", PROXY_VALUES), ("env", ENV_VALUES)):
        for name in names:
            b.put_back(where, name, before.get(where, {}).get(name))
    b.notify()
    saved.unlink(missing_ok=True)
    return True


def read_system_proxy(backend: Backend | None = None) -> tuple[bool, int | None] | None:
    """(enabled, port) of this user's system proxy, the Windows twin of
    ``shield.macos_https_proxy``. None when it can't be read."""
    try:
        b = backend or WindowsBackend()
        enabled = b.get_proxy("ProxyEnable")
        server = str(b.get_proxy("ProxyServer") or "")
    except OSError:
        return None
    port = None
    # "host:port", or per-scheme "http=h:p;https=h:p": take the https one.
    for part in server.split(";"):
        scheme, _, addr = part.rpartition("=")
        if scheme in ("", "https") and addr.rpartition(":")[2].isdigit():
            port = int(addr.rpartition(":")[2])
            if scheme == "https":
                break
    return (enabled == 1, port)


def trust_ca(cer: Path) -> bool:
    """Trust this user's Shield CA in *their own* Root store only. Windows asks
    the user to confirm the first time. True when it is (now) trusted."""
    try:
        got = subprocess.run(["certutil", "-user", "-addstore", "Root", str(cer)],
                             capture_output=True, check=False, timeout=300,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return got.returncode == 0


class WindowsBackend:
    """The real registry and environment of the signed-in user."""

    def _key(self, path: str, write: bool):
        if sys.platform != "win32":
            raise OSError("the registry exists only on Windows")
        import winreg
        access = winreg.KEY_READ | (winreg.KEY_SET_VALUE if write else 0)
        return winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, access)

    PATHS = {"proxy": INTERNET_SETTINGS, "env": "Environment"}

    def _query(self, path: str, name: str) -> list | None:
        """[value, registry type], or None when the value is absent."""
        if sys.platform != "win32":
            raise OSError("the registry exists only on Windows")
        import winreg
        with self._key(path, False) as k:
            try:
                value, kind = winreg.QueryValueEx(k, name)
            except FileNotFoundError:
                return None
            return [value, kind]

    def _get(self, path: str, name: str):
        got = self._query(path, name)
        return None if got is None else got[0]

    def _set(self, path: str, name: str, value, kind: int | None = None) -> None:
        if sys.platform != "win32":
            raise OSError("the registry exists only on Windows")
        import winreg
        with self._key(path, True) as k:
            if value is None:
                try:
                    winreg.DeleteValue(k, name)
                except FileNotFoundError:
                    pass
            elif kind is not None:
                winreg.SetValueEx(k, name, 0, kind, value)
            elif isinstance(value, int):
                winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, value)
            else:
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))

    def snapshot(self, where, name):
        return self._query(self.PATHS[where], name)

    def put_back(self, where, name, snap):
        if isinstance(snap, list) and len(snap) == 2 and isinstance(snap[1], int):
            self._set(self.PATHS[where], name, snap[0], snap[1])
        else:                           # absent, or saved before types were kept
            self._set(self.PATHS[where], name, snap)

    def get_proxy(self, name):
        return self._get(INTERNET_SETTINGS, name)

    def set_proxy(self, name, value):
        self._set(INTERNET_SETTINGS, name, value)

    def get_env(self, name):
        return self._get("Environment", name)

    def set_env(self, name, value):
        self._set("Environment", name, value)

    def notify(self) -> None:
        """Tell WinINet the proxy changed, and running programs the environment did."""
        import ctypes
        from ctypes import wintypes
        wininet = ctypes.windll.wininet  # pyright: ignore[reportAttributeAccessIssue]  # Windows only
        wininet.InternetSetOptionW(None, 39, None, 0)   # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(None, 37, None, 0)   # INTERNET_OPTION_REFRESH
        result = wintypes.DWORD()
        ctypes.windll.user32.SendMessageTimeoutW(  # pyright: ignore[reportAttributeAccessIssue]
            0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))

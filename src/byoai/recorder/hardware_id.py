"""Privacy-preserving hardware identity sent at enrolment.

Coriqo uses it to spot a reimaged computer (same hardware, new key). Shield
sends only a one-way hash of the platform UUID salted with the workspace slug,
so two workspaces cannot correlate a computer and the raw UUID never leaves
this process. It is computed fresh at each enrolment and never logged,
printed or stored. Must match Coriqo's ``hardware_id_for`` byte for byte.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

__all__ = ["hardware_id", "hardware_id_for_token", "platform_uuid", "tenant_slug_from_token"]

_TOKEN_PREFIXES = ("cik_live_", "cik_key_")
_TIMEOUT = 5.0
_BAD_WINDOWS_UUIDS = {
    "00000000-0000-0000-0000-000000000000",
    "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
    "03000200-0400-0500-0006-000700080009",
}
_IOREG_UUID = re.compile(r'"IOPlatformUUID"\s*=\s*"([^"]+)"')
_GUID = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")

Runner = Callable[[list[str]], str | None]


def hardware_id(tenant_slug: str, platform_uuid: str) -> str:
    material = f"coriqo-hwid-v1\0{tenant_slug.strip().lower()}\0{platform_uuid.strip().upper()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def tenant_slug_from_token(token: str | None) -> str | None:
    """The slug between ``cik_live_``/``cik_key_`` and the first ``.``; None if absent."""
    if not isinstance(token, str):
        return None
    token = token.strip()
    for prefix in _TOKEN_PREFIXES:
        if token.startswith(prefix):
            slug, dot, _ = token[len(prefix):].partition(".")
            return slug if dot and slug and not any(c.isspace() for c in slug) else None
    return None


def _run(cmd: list[str]) -> str | None:
    try:
        kwargs: dict = {"capture_output": True, "text": True, "timeout": _TIMEOUT, "check": False}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        out = subprocess.run(cmd, **kwargs)  # noqa: S603
        return out.stdout if out.returncode == 0 else None
    except Exception:
        return None


def _read_file(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None


def _macos(run: Runner) -> str | None:
    m = _IOREG_UUID.search(run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]) or "")
    return m.group(1) if m else None


def _windows_machine_guid() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg  # type: ignore[import-not-found]

        flags = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, flags) as k:
            value, _ = winreg.QueryValueEx(k, "MachineGuid")
        return str(value) if value else None
    except Exception:
        return None


def _windows(run: Runner, machine_guid: Callable[[], str | None]) -> str | None:
    root = r"C:\Windows\System32"
    for cmd in (
        [rf"{root}\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "(Get-CimInstance Win32_ComputerSystemProduct).UUID"],
        [rf"{root}\wbem\WMIC.exe", "csproduct", "get", "UUID"],
    ):
        m = _GUID.search(run(cmd) or "")
        if m:
            value = m.group(0).upper()
            if value in _BAD_WINDOWS_UUIDS:
                break  # firmware placeholder: the other source reads the same table
            return value
    guid = machine_guid()
    return guid.strip() if guid and guid.strip() else None


def _linux(read: Callable[[str], str | None]) -> str | None:
    for path in ("/sys/class/dmi/id/product_uuid", "/etc/machine-id"):
        value = (read(path) or "").strip()
        if value:
            return value
    return None


def platform_uuid(
    *,
    platform: str | None = None,
    run: Runner | None = None,
    read: Callable[[str], str | None] | None = None,
    machine_guid: Callable[[], str | None] | None = None,
) -> str | None:
    """This computer's platform UUID, or None. Never raises."""
    try:
        run = run or _run
        read = read or _read_file
        machine_guid = machine_guid or _windows_machine_guid
        plat = platform or sys.platform
        if plat == "darwin":
            value = _macos(run)
        elif plat == "win32":
            value = _windows(run, machine_guid)
        elif plat.startswith("linux"):
            value = _linux(read)
        else:
            value = None
        return value.strip() if value and value.strip() else None
    except Exception:
        return None


def hardware_id_for_token(token: str | None, *, uuid_source: Callable[[], str | None] | None = None) -> str | None:
    """The ``hardware_id`` to send when redeeming ``token``, or None to omit it."""
    try:
        slug = tenant_slug_from_token(token)
        if not slug:
            return None
        uuid = (uuid_source or platform_uuid)()
        return hardware_id(slug, uuid) if uuid else None
    except Exception:
        return None

"""Shield's native messaging host: proof that the caller is the official extension.

Shield's HTTP routes see an ``Origin`` header, and any installed extension can set
that header on its own requests (a ``declarativeNetRequest`` rule is enough). So an
Origin is never proof of which extension is calling.

Chrome's native messaging is: a host's manifest lists ``allowed_origins``, and
Chrome lets only those extensions start it. This host does one thing for them: it
hands out a one-time **pairing ticket**. Shield lets an official extension pair on
its own only when it presents a fresh ticket (``X-Shield-Native-Ticket``), so
another extension that copies the official Origin still waits for the user.

The ticket is 32 random bytes as hex, kept only as a SHA-256 hash with an expiry in
``<key_dir>/browser_native_tickets.json`` (owner-only), used once, and valid for
:data:`TICKET_TTL_S`. A process running as this user could mint one too; it can
already read Shield's keys, so that is outside what this defends.

Run by Chrome as ``python -m byoai.integrations.shield_native <origin> ...``.
``byoai-shield install-native-host`` registers it with the installed Chromium
browsers (``--uninstall`` removes it).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shlex
import struct
import sys
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

#: The name the extension passes to ``chrome.runtime.sendNativeMessage``.
HOST_NAME = "com.coriqo.shield"
#: Header carrying the ticket on ``POST /api/browser/pair``.
TICKET_HEADER = "X-Shield-Native-Ticket"
#: A ticket is good for this long after it is issued.
TICKET_TTL_S = 120
#: At most this many unused tickets are kept; the oldest goes first.
MAX_TICKETS = 5
#: Largest message the host reads (it only ever expects a tiny request).
MAX_MESSAGE = 4096

_TICKET_RE_LEN = 64

#: The Firefox build's add-on ID (``browser_specific_settings.gecko.id``). Firefox starts a host
#: as ``<host> <path to its manifest> <add-on id>`` and lets only the IDs in the manifest's
#: ``allowed_extensions`` reach it; its ``moz-extension://`` address is random per install.
FIREFOX_EXTENSION_IDS = ("shield@coriqo.io",)


def tickets_path(key_dir: Path) -> Path:
    return Path(key_dir) / "browser_native_tickets.json"


def _load(key_dir: Path, now: float) -> list[dict]:
    try:
        got = json.loads(tickets_path(key_dir).read_text())
    except (OSError, ValueError):
        return []
    out = []
    for e in got if isinstance(got, list) else []:
        if (isinstance(e, dict) and isinstance(e.get("sha256"), str) and len(e["sha256"]) == 64
                and isinstance(e.get("exp"), (int, float)) and not isinstance(e.get("exp"), bool)
                and e["exp"] > now):
            out.append({"sha256": e["sha256"], "exp": e["exp"]})
    return out


def _save(key_dir: Path, entries: list[dict]) -> None:
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    path = tickets_path(key_dir)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(entries, f)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class file_lock:
    """An exclusive lock on ``path``, held across one read-change-write of a file that
    another process also changes (the host Chrome starts, Shield, the CLI). Without it
    one could write back a list the other just changed: a spent ticket could come back."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        if sys.platform == "win32":  # no fcntl; lock the first byte (LK_LOCK retries for ~10 s)
            import msvcrt
            msvcrt.locking(self.fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if sys.platform == "win32":
            import msvcrt
            os.lseek(self.fd, 0, os.SEEK_SET)
            msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def _Locked(key_dir: Path) -> file_lock:
    return file_lock(Path(key_dir) / "browser_native_tickets.lock")


def issue_ticket(key_dir: Path, now: float | None = None) -> str:
    """A new one-time ticket. Only its hash is stored."""
    now = time.time() if now is None else now
    ticket = secrets.token_hex(32)
    with _Locked(key_dir):
        entries = _load(key_dir, now)
        entries.append({"sha256": hashlib.sha256(ticket.encode()).hexdigest(), "exp": now + TICKET_TTL_S})
        _save(key_dir, entries[-MAX_TICKETS:])
    return ticket


def consume_ticket(key_dir: Path, presented: object, now: float | None = None) -> bool:
    """True once for a ticket that was issued, has not expired and was not used. A wrong
    or missing ticket changes nothing."""
    if not isinstance(presented, str) or len(presented) != _TICKET_RE_LEN:
        return False
    now = time.time() if now is None else now
    want = hashlib.sha256(presented.encode()).hexdigest()
    with _Locked(key_dir):
        entries = _load(key_dir, now)
        hit = next((e for e in entries if hmac.compare_digest(e["sha256"], want)), None)
        if hit is None:
            return False
        _save(key_dir, [e for e in entries if e is not hit])
    return True


def allowed_extension_ids(env: Mapping[str, str] | None = None) -> list[str]:
    """The official IDs plus any the admin listed in BYOAI_SHIELD_EXTENSION_IDS."""
    from byoai.integrations.shield import OFFICIAL_EXTENSION_IDS
    env = os.environ if env is None else env
    extra = [x.strip() for x in env.get("BYOAI_SHIELD_EXTENSION_IDS", "").split(",") if x.strip()]
    return list(dict.fromkeys([*OFFICIAL_EXTENSION_IDS, *extra]))


# --- the host process ------------------------------------------------------------------------

def _read_message(stream: BinaryIO) -> dict | None:
    head = stream.read(4)
    if len(head) != 4:
        return None
    (n,) = struct.unpack("<I", head)
    if n > MAX_MESSAGE:
        return None
    body = stream.read(n)
    if len(body) != n:
        return None
    try:
        msg = json.loads(body)
    except ValueError:
        return None
    return msg if isinstance(msg, dict) else None


def _write_message(stream: BinaryIO, msg: dict) -> None:
    data = json.dumps(msg).encode()
    stream.write(struct.pack("<I", len(data)) + data)
    stream.flush()


def firefox_caller(argv: list[str]) -> str:
    """The add-on ID when Firefox started the host (``<manifest path> <add-on id>``), else ""."""
    if len(argv) >= 2 and argv[0].endswith(f"{HOST_NAME}.json") and argv[1] in FIREFOX_EXTENSION_IDS:
        return argv[1]
    return ""


def handle(msg: dict | None, caller: str, key_dir: Path, env: Mapping[str, str] | None = None) -> dict:
    """One request from the extension. ``caller`` is the origin Chrome passed on the
    command line, or the add-on ID Firefox passed; the browser has already checked it
    against the manifest, and it is checked again here so a host manifest edited by hand
    cannot widen who gets tickets."""
    if caller.startswith("chrome-extension://"):
        ok = caller.split("://", 1)[1].strip("/") in allowed_extension_ids(env)
    else:
        ok = caller in FIREFOX_EXTENSION_IDS
    if not caller or not ok:
        return {"error": "not_allowed"}
    if not msg or msg.get("type") != "pair_ticket":
        return {"error": "bad_request"}
    return {"ticket": issue_ticket(key_dir)}


def run_host(argv: list[str], stdin: BinaryIO, stdout: BinaryIO, key_dir: Path) -> int:
    caller = next((a for a in argv if a.startswith("chrome-extension://")), "") or firefox_caller(argv)
    _write_message(stdout, handle(_read_message(stdin), caller, key_dir))
    return 0


# --- registration ------------------------------------------------------------------------------

#: Left by ``--uninstall``: Shield then stops registering the host when it starts.
OPT_OUT_FILE = "native-host-removed"


def opted_out(data_dir: Path | None = None) -> bool:
    data_dir = (Path.home() / ".byoai" / "shield") if data_dir is None else data_dir
    return (data_dir / OPT_OUT_FILE).exists()


def _write_if_changed(path: Path, text: str) -> None:
    try:
        if path.read_text() == text:
            return
    except OSError:
        pass
    path.write_text(text)


def _browser_dirs(home: Path, platform: str) -> list[Path]:
    """Where each Chromium browser looks for native messaging host manifests (per user)."""
    if platform == "darwin":
        base = home / "Library" / "Application Support"
        names = ["Google/Chrome", "Google/Chrome Beta", "Google/Chrome Canary", "Chromium",
                 "Microsoft Edge", "BraveSoftware/Brave-Browser", "Vivaldi", "Arc/User Data"]
        return [base / n / "NativeMessagingHosts" for n in names]
    if platform.startswith("linux"):
        base = home / ".config"
        names = ["google-chrome", "google-chrome-beta", "chromium", "microsoft-edge",
                 "BraveSoftware/Brave-Browser", "vivaldi"]
        return [base / n / "NativeMessagingHosts" for n in names]
    return []


def _firefox_dirs(home: Path, platform: str) -> list[tuple[Path, Path]]:
    """Where Firefox looks for native messaging host manifests (per user), each with the
    folder that exists only once Firefox has run for this user."""
    if platform == "darwin":
        support = home / "Library" / "Application Support"
        return [(support / "Mozilla" / "NativeMessagingHosts", support / "Firefox")]
    if platform.startswith("linux"):
        return [(home / ".mozilla" / "native-messaging-hosts", home / ".mozilla" / "firefox")]
    return []


def firefox_host_manifest(exe: str) -> dict:
    return {
        "name": HOST_NAME,
        "description": "Coriqo Shield: proves the official extension to the local Shield",
        "path": exe,
        "type": "stdio",
        "allowed_extensions": list(FIREFOX_EXTENSION_IDS),
    }


def install(home: Path | None = None, platform: str | None = None, python: str | None = None,
            data_dir: Path | None = None, env: Mapping[str, str] | None = None,
            frozen: bool | None = None) -> list[Path]:
    """Write the launcher and a host manifest for every Chromium browser whose profile
    folder exists. Returns the manifests written."""
    home = Path.home() if home is None else home
    platform = sys.platform if platform is None else platform
    python = sys.executable if python is None else python
    frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    data_dir = (home / ".byoai" / "shield") if data_dir is None else data_dir
    if platform not in ("darwin",) and not platform.startswith("linux"):
        raise SystemExit("install-native-host supports macOS and Linux for now.")
    launcher = data_dir / "native-host" / "shield-native-host"
    launcher.parent.mkdir(parents=True, exist_ok=True)
    (data_dir / OPT_OUT_FILE).unlink(missing_ok=True)
    # Chrome starts the host with its own environment, not Shield's: the IDs it may serve are
    # written into the launcher, the same list the manifest's allowed_origins carries.
    ids = ",".join(allowed_extension_ids(env))
    # The standalone build is one program that acts as the host when Chrome passes an origin.
    target = (shlex.quote(python) if frozen else
              f"{shlex.quote(python)} -m byoai.integrations.shield_native")
    _write_if_changed(launcher, f"#!/bin/sh\nBYOAI_SHIELD_EXTENSION_IDS={shlex.quote(ids)} "
                                f'exec {target} "$@"\n')
    launcher.chmod(0o755)
    manifest = {
        "name": HOST_NAME,
        "description": "Coriqo Shield: proves the official extension to the local Shield",
        "path": str(launcher),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{i}/" for i in allowed_extension_ids(env)],
    }
    written = []
    for d in _browser_dirs(home, platform):
        if not d.parent.exists():  # that browser is not installed for this user
            continue
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{HOST_NAME}.json"
        _write_if_changed(p, json.dumps(manifest, indent=2) + "\n")
        written.append(p)
    ff_text = json.dumps(firefox_host_manifest(str(launcher)), indent=2) + "\n"
    for d, profiles in _firefox_dirs(home, platform):
        if not profiles.exists():  # Firefox is not installed for this user
            continue
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{HOST_NAME}.json"
        _write_if_changed(p, ff_text)
        written.append(p)
    return written


def uninstall(home: Path | None = None, platform: str | None = None,
              data_dir: Path | None = None) -> list[Path]:
    """Remove the registrations, and remember that, so Shield does not register again
    when it next starts (until ``install-native-host`` is run)."""
    home = Path.home() if home is None else home
    platform = sys.platform if platform is None else platform
    data_dir = (home / ".byoai" / "shield") if data_dir is None else data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / OPT_OUT_FILE).write_text("removed by byoai-shield install-native-host --uninstall\n")
    removed = []
    for d in [*_browser_dirs(home, platform), *(d for d, _ in _firefox_dirs(home, platform))]:
        p = d / f"{HOST_NAME}.json"
        if p.exists():
            p.unlink()
            removed.append(p)
    return removed


# --- machine-wide registration (the standalone installers, run as root / admin) ---------------

#: Where each browser reads machine-wide host manifests (macOS, Linux). Only the official
#: extension IDs go in a machine-wide manifest: Chrome starts the host with its own
#: environment, so an admin's BYOAI_SHIELD_EXTENSION_IDS would not reach it.
SYSTEM_DIRS = {
    "darwin": ["/Library/Google/Chrome/NativeMessagingHosts",
               "/Library/Microsoft/Edge/NativeMessagingHosts",
               "/Library/Application Support/Chromium/NativeMessagingHosts"],
    "linux": ["/etc/opt/chrome/native-messaging-hosts",
              "/etc/opt/edge/native-messaging-hosts",
              "/etc/chromium/native-messaging-hosts"],
}
#: Machine-wide Firefox host manifests.
FIREFOX_SYSTEM_DIRS = {
    "darwin": ["/Library/Application Support/Mozilla/NativeMessagingHosts"],
    "linux": ["/usr/lib/mozilla/native-messaging-hosts"],
}
FIREFOX_WINDOWS_KEY = rf"SOFTWARE\Mozilla\NativeMessagingHosts\{HOST_NAME}"
#: Windows: HKLM keys whose default value is the manifest's path.
WINDOWS_KEYS = [rf"SOFTWARE\Google\Chrome\NativeMessagingHosts\{HOST_NAME}",
                rf"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}",
                rf"SOFTWARE\Chromium\NativeMessagingHosts\{HOST_NAME}"]


def host_manifest(exe: str) -> dict:
    return {
        "name": HOST_NAME,
        "description": "Coriqo Shield: proves the official extension to the local Shield",
        "path": exe,
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{i}/" for i in allowed_extension_ids({})],
    }


def _winreg_set(key: str, value: str | None) -> None:
    if sys.platform != "win32":
        raise OSError("the registry exists only on Windows")
    import winreg
    if value is None:
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key)
        except FileNotFoundError:
            pass
        return
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, value)


def install_system(exe: str | None = None, platform: str | None = None, root: Path = Path("/"),
                   remove: bool = False, reg_set=None) -> list[str]:
    """Register (or remove) the host for every user of this computer, pointing straight at
    the standalone program ``exe``. Returns what was written or removed."""
    exe = sys.executable if exe is None else exe
    platform = sys.platform if platform is None else platform
    text = json.dumps(host_manifest(exe), indent=2) + "\n"
    ff_text = json.dumps(firefox_host_manifest(exe), indent=2) + "\n"
    done: list[str] = []
    if platform == "win32":
        reg_set = reg_set or _winreg_set
        manifest = Path(exe).with_name(f"{HOST_NAME}.json")
        ff_manifest = Path(exe).with_name(f"{HOST_NAME}.firefox.json")
        for path, body in ((manifest, text), (ff_manifest, ff_text)):
            if remove:
                path.unlink(missing_ok=True)
            else:
                _write_if_changed(path, body)
        for key, path in [*((k, manifest) for k in WINDOWS_KEYS), (FIREFOX_WINDOWS_KEY, ff_manifest)]:
            reg_set(key, None if remove else str(path))
            done.append("HKLM\\" + key)
        return done
    plat = "linux" if platform.startswith("linux") else platform
    dirs = SYSTEM_DIRS.get(plat)
    if dirs is None:
        raise SystemExit(f"install-native-host --system does not support {platform}.")
    for d, body in [*((d, text) for d in dirs), *((d, ff_text) for d in FIREFOX_SYSTEM_DIRS.get(plat, []))]:
        p = root / d.lstrip("/") / f"{HOST_NAME}.json"
        if remove:
            if p.exists():
                p.unlink()
                done.append(str(p))
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        _write_if_changed(p, body)
        p.chmod(0o644)
        done.append(str(p))
    return done


def run_install(argv: Iterable[str], out=None) -> int:
    """CLI: ``byoai-shield install-native-host [--uninstall]``."""
    out = out or sys.stdout
    argv = list(argv)
    if "--system" in argv:
        rest = [a for a in argv if a != "--system"]
        if rest not in ([], ["--uninstall"]):
            print("usage: byoai-shield install-native-host --system [--uninstall]", file=out)
            return 2
        if not rest and not getattr(sys, "frozen", False):
            # A machine-wide manifest points straight at the program Chrome starts; from a
            # pip install that would be the Python interpreter, which is not a host.
            print("--system is for the standalone build (the installers run it). "
                  "From a pip install, run `byoai-shield install-native-host` as each user.", file=out)
            return 2
        for p in install_system(remove=bool(rest)):
            print(("Removed: " if rest else "Registered: ") + p, file=out)
        return 0
    if argv and argv[0] not in ("--uninstall",):
        print("usage: byoai-shield install-native-host [--system] [--uninstall]", file=out)
        return 2
    if argv:
        gone = uninstall()
        print(f"Removed {len(gone)} browser registration(s)." if gone else "Nothing was registered.", file=out)
        return 0
    done = install()
    if not done:
        print("No Chromium or Firefox profile found for this user. Install Chrome (or Edge, Brave, Firefox) and run this again.",
              file=out)
        return 1
    for p in done:
        print(f"Registered: {p}", file=out)
    # The host serves the IDs listed here; Shield must run with the same BYOAI_SHIELD_EXTENSION_IDS.
    print("Extensions allowed: " + ", ".join(allowed_extension_ids()), file=out)
    return 0


def main() -> None:  # Chrome runs this as the host
    from byoai.integrations.shield import DATA_DIR
    raise SystemExit(run_host(sys.argv[1:], sys.stdin.buffer, sys.stdout.buffer, DATA_DIR / "keys"))


if __name__ == "__main__":
    main()

"""Build Coriqo Shield as a standalone program and an installer an MDM can push silently.

    pip install -e ".[shield-capture]" "pyinstaller>=6.10"
    python scripts/build_shield_standalone.py            # program + installer for this OS
    python scripts/build_shield_standalone.py --smoke    # also run the program's self-test

The target computer needs no Python: PyInstaller bundles the interpreter, Shield
and its dependencies into one folder (``dist/standalone/byoai-shield/``).

macOS (on a Mac with pkgbuild): ``dist/CoriqoShield-<version>-macos-<arch>.pkg``. It puts
the program in /Library/Application Support/Coriqo Shield, two LaunchAgents in
/Library/LaunchAgents (Shield, and ``enrol`` from the managed preference), and its
postinstall registers the browser helper for every user (packaging/macos-standalone).

Windows (needs Inno Setup 6, ``iscc`` on PATH): ``dist/CoriqoShield-<version>-windows-x64-setup.exe``,
silent with ``/VERYSILENT`` (packaging/windows/shield.iss), and
``dist/CoriqoShield-<version>-windows-x64.msi`` (needs WiX v5, ``wix`` on PATH; packaging/windows/shield.wxs). With the .NET 8 SDK on PATH it also
publishes the tray app (desktop/windows) and puts it in the installer.

With mitmproxy installed (the ``shield-capture`` extra) the program also carries the capture
proxy, ``byoai-shield capture``, and ``--smoke`` checks that it starts.

Signing is off unless the environment names the identities (see "Signing" below and
docs/signing.md); a build without them is unsigned, as on a pull request.

The console's assets (src/byoai/console_static) must be built first
(``npm ci --prefix web && npm run build --prefix web``), or Shield's page reports them missing.
"""
from __future__ import annotations

import json
import os
import platform
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "packaging"
INSTALL_DIR = "Library/Application Support/Coriqo Shield"
EXE_PATH = f"/{INSTALL_DIR}/byoai-shield/byoai-shield"
PKG_ID = "com.coriqo.shield.standalone"
NAME = "byoai-shield"


def version() -> str:
    ns: dict = {}
    exec((REPO / "src" / "byoai" / "_version.py").read_text(), ns)
    return ns["__version__"]


def launch_agents(exe: str = EXE_PATH) -> dict[str, dict]:
    """The two machine-wide LaunchAgents: launchd runs each for every user at login."""
    return {
        "com.coriqo.shield": {
            "Label": "com.coriqo.shield",
            "ProgramArguments": [exe],
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
            "ThrottleInterval": 30,
            "ProcessType": "Background",
            "Nice": 5,
            "LowPriorityIO": True,
            "LimitLoadToSessionType": "Aqua",
        },
        # Reads the token from /Library/Managed Preferences/com.coriqo.shield.plist; does
        # nothing once this user is enrolled, and only reports when no token is set.
        "com.coriqo.shield.enrol": {
            "Label": "com.coriqo.shield.enrol",
            "ProgramArguments": [exe, "enrol", "--jitter-seconds", "120"],
            "RunAtLoad": True,
            "ProcessType": "Background",
            "LimitLoadToSessionType": "Aqua",
        },
    }


def freeze(out: Path) -> Path:
    """PyInstaller one-folder build (faster to start than one-file, which unpacks each run,
    and the native host is started on every pairing). Returns the program's path."""
    if not (REPO / "src" / "byoai" / "console_static" / "index.html").exists():
        raise SystemExit("Build the console first: npm ci --prefix web && npm run build --prefix web")
    work = out.parent / "pyinstaller-work"
    args = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
            "--name", NAME, "--distpath", str(out), "--workpath", str(work),
            "--specpath", str(work),
            # Shield imports its modules lazily (subcommands, the server); take them all.
            "--collect-submodules", "byoai.integrations",
            "--collect-submodules", "byoai.recorder",
            "--collect-data", "byoai",
            *(["--collect-all", "mitmproxy", "--collect-all", "mitmproxy_rs"] if has_mitmproxy() else []),
            str(PKG / "standalone" / "entry.py")]
    if sys.platform == "win32":
        args.insert(-1, "--noconsole")  # no window at logon; output goes to shield.log
    subprocess.run(args, check=True)
    return out / NAME / (NAME + (".exe" if sys.platform == "win32" else ""))


def has_mitmproxy() -> bool:
    import importlib.util
    return importlib.util.find_spec("mitmproxy") is not None


def smoke_capture(exe: Path) -> None:
    """Start the frozen capture proxy (no system proxy change) in a throwaway home and
    check it writes its alive marker and listens."""
    import socket
    import time
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home, "USERPROFILE": home}
        proc = subprocess.Popen([str(exe), "capture", "--no-system-proxy", "--port", "18089"], env=env)
        try:
            marker = Path(home) / ".byoai" / "shield" / "shield_proxy.alive"
            for _ in range(120):
                if marker.exists():
                    with socket.create_connection(("127.0.0.1", 18089), timeout=2):
                        print("capture proxy smoke test: ok (listening, marker written)")
                        return
                if proc.poll() is not None:
                    break
                time.sleep(0.5)
            raise SystemExit(f"capture proxy smoke test failed (exit {proc.poll()})")
        finally:
            proc.kill()
            proc.wait()


def build_tray(out: Path) -> Path | None:
    """dotnet publish the Windows tray app, if its project and the SDK are here."""
    proj = REPO / "desktop" / "windows"
    if not (proj.exists() and shutil.which("dotnet")):
        print("Tray app not built (no desktop/windows project or no dotnet).")
        return None
    subprocess.run(["dotnet", "publish", str(proj), "-c", "Release", "-r", "win-x64",
                    "--self-contained", "true", "-p:PublishSingleFile=true", "-o", str(out)],
                   check=True)
    return out


def smoke(exe: Path) -> None:
    """Run the frozen program as Chrome would start the native host, with no Python on
    PATH and an empty environment, and check it answers with a ticket."""
    ext = "chrome-extension://jbbongpiablbbmfflcaafjbeejeododc/"
    msg = json.dumps({"type": "pair_ticket"}).encode()
    with tempfile.TemporaryDirectory() as home:
        env = {"HOME": home, "USERPROFILE": home}
        if sys.platform == "win32":
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
        else:
            env["PATH"] = "/usr/bin:/bin"
        got = subprocess.run([str(exe), ext], input=struct.pack("<I", len(msg)) + msg,
                             capture_output=True, env=env, timeout=120)
    if got.returncode != 0 or len(got.stdout) < 4:
        raise SystemExit(f"native host smoke test failed: rc={got.returncode} {got.stderr[-2000:]!r}")
    (n,) = struct.unpack("<I", got.stdout[:4])
    reply = json.loads(got.stdout[4:4 + n])
    if len(reply.get("ticket", "")) != 64:
        raise SystemExit(f"native host smoke test failed: {reply}")
    print("native host smoke test: ok (ticket issued, no Python on PATH)")


# --- Signing --------------------------------------------------------------------------
# Off unless the environment names the identities, so a pull request build (no secrets)
# still builds unsigned. SHIELD_REQUIRE_SIGNING=1 turns a missing setting into an error.
#
# macOS: SHIELD_MAC_SIGN_APP        "Developer ID Application: <name> (<team>)", or "-" (ad hoc, a test)
#        SHIELD_MAC_SIGN_INSTALLER  "Developer ID Installer: <name> (<team>)"
#        SHIELD_NOTARY_KEY, SHIELD_NOTARY_KEY_ID, SHIELD_NOTARY_ISSUER
#                                   App Store Connect API key (.p8 path, key id, issuer id)
# Windows (Azure Trusted Signing, through the .NET `sign` tool; Azure sign-in comes from
# the environment, e.g. `az login` or azure/login in CI):
#        SHIELD_TS_ENDPOINT, SHIELD_TS_ACCOUNT, SHIELD_TS_PROFILE

MACHO_MAGIC = {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
               b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"}


def _require(what: str) -> None:
    if os.environ.get("SHIELD_REQUIRE_SIGNING") == "1":
        raise SystemExit(f"SHIELD_REQUIRE_SIGNING=1 but {what} is not set.")
    print(f"Not signed: {what} is not set.")


def _is_macho(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) in MACHO_MAGIC
    except OSError:
        return False


def codesign_macos(app_dir: Path, exe: Path) -> bool:
    """Sign every Mach-O file inside out, then any framework, then the program itself,
    with the hardened runtime (notarization needs it). Returns whether it signed."""
    identity = os.environ.get("SHIELD_MAC_SIGN_APP")
    if not identity:
        _require("SHIELD_MAC_SIGN_APP")
        return False
    base = ["codesign", "--force", "--options", "runtime", "--sign", identity]
    if identity != "-":
        base.append("--timestamp")
    ent = PKG / "macos-standalone" / "entitlements.plist"
    if identity == "-":
        # An ad hoc signature has no Team ID, so library validation would refuse the
        # bundled Python. Relax only that for an ad hoc test build; a Developer ID build
        # (one Team ID throughout) keeps it.
        ents = plistlib.loads(ent.read_bytes())
        ents["com.apple.security.cs.disable-library-validation"] = True
        ent = app_dir.parent / "entitlements-adhoc.plist"
        ent.write_bytes(plistlib.dumps(ents))
    files = [p for p in app_dir.rglob("*")
             if p.is_file() and not p.is_symlink() and p != exe and _is_macho(p)]
    # Deepest first, so a library is signed before anything that holds it.
    for f in sorted(files, key=lambda p: len(p.parts), reverse=True):
        subprocess.run([*base, str(f)], check=True, capture_output=True)
    for fw in sorted(app_dir.rglob("*.framework"), key=lambda p: len(p.parts), reverse=True):
        for version in (fw / "Versions").glob("*"):
            if version.is_dir() and not version.is_symlink():
                subprocess.run([*base, str(version)], check=True, capture_output=True)
    subprocess.run([*base, "--entitlements", str(ent), str(exe)], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--verbose=2", str(exe)], check=True)
    print(f"Signed {len(files) + 1} files with {identity!r}")
    return True


def notarize(pkg: Path) -> None:
    key, key_id, issuer = (os.environ.get(n) for n in
                           ("SHIELD_NOTARY_KEY", "SHIELD_NOTARY_KEY_ID", "SHIELD_NOTARY_ISSUER"))
    if not (key and key_id and issuer):
        _require("SHIELD_NOTARY_KEY / _KEY_ID / _ISSUER")
        return
    subprocess.run(["xcrun", "notarytool", "submit", str(pkg), "--key", key,
                    "--key-id", key_id, "--issuer", issuer, "--wait", "--timeout", "30m"],
                   check=True)
    subprocess.run(["xcrun", "stapler", "staple", str(pkg)], check=True)
    subprocess.run(["xcrun", "stapler", "validate", str(pkg)], check=True)


def windows_sign_command() -> list[str] | None:
    """The .NET `sign` command for Azure Trusted Signing, without the files; None if off."""
    names = ("SHIELD_TS_ENDPOINT", "SHIELD_TS_ACCOUNT", "SHIELD_TS_PROFILE")
    endpoint, account, profile = (os.environ.get(n) for n in names)
    if not (endpoint and account and profile):
        _require(" / ".join(names))
        return None
    tool = shutil.which("sign")
    if not tool:
        raise SystemExit("The .NET sign tool is not on PATH (dotnet tool install -g sign --prerelease).")
    return [tool, "code", "trusted-signing", "--trusted-signing-endpoint", endpoint,
            "--trusted-signing-account", account,
            "--trusted-signing-certificate-profile", profile,
            "--description", "Coriqo Shield", "--description-url", "https://coriqo.io"]


def sign_windows(files: list[Path], cmd: list[str] | None) -> None:
    if cmd and files:
        subprocess.run([*cmd, *map(str, files)], check=True)
        print("Signed " + ", ".join(f.name for f in files))


def build_pkg(app_dir: Path, out_dir: Path, ver: str) -> Path:
    if not shutil.which("pkgbuild"):
        raise SystemExit("pkgbuild not found (build the .pkg on a Mac).")
    arch = "arm64" if platform.machine() == "arm64" else "x64"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        dest = root / INSTALL_DIR
        dest.mkdir(parents=True)
        shutil.copytree(app_dir, dest / NAME, symlinks=True)
        shutil.copyfile(PKG / "macos-standalone" / "uninstall.sh", dest / "uninstall.sh")
        (dest / "uninstall.sh").chmod(0o755)
        agents = root / "Library" / "LaunchAgents"
        agents.mkdir(parents=True)
        for label, plist in launch_agents().items():
            (agents / f"{label}.plist").write_bytes(plistlib.dumps(plist))
        scripts = Path(tmp) / "scripts"
        scripts.mkdir()
        shutil.copyfile(PKG / "macos-standalone" / "postinstall", scripts / "postinstall")
        (scripts / "postinstall").chmod(0o755)
        subprocess.run(["xattr", "-cr", str(root), str(scripts)], check=False, capture_output=True)
        # pkgbuild treats the bundled Python.framework as a relocatable bundle: an installer
        # that finds one with the same ID elsewhere would put it there instead. Pin it.
        comp = Path(tmp) / "components.plist"
        subprocess.run(["pkgbuild", "--analyze", "--root", str(root), str(comp)], check=True)
        bundles = plistlib.loads(comp.read_bytes())
        for b in bundles:
            b["BundleIsRelocatable"] = False
        comp.write_bytes(plistlib.dumps(bundles))
        pkg = out_dir / f"CoriqoShield-{ver}-macos-{arch}.pkg"
        installer_id = os.environ.get("SHIELD_MAC_SIGN_INSTALLER")
        sign = ["--sign", installer_id, "--timestamp"] if installer_id else []
        subprocess.run(["pkgbuild", "--root", str(root), "--scripts", str(scripts),
                        "--component-plist", str(comp),
                        "--identifier", PKG_ID, "--version", ver, *sign,
                        "--install-location", "/", str(pkg)], check=True,
                       env={**os.environ, "COPYFILE_DISABLE": "1"})
    if installer_id:
        subprocess.run(["pkgutil", "--check-signature", str(pkg)], check=True)
        notarize(pkg)
    else:
        _require("SHIELD_MAC_SIGN_INSTALLER")
    return pkg


def build_windows(app_dir: Path, out_dir: Path, ver: str, tray: Path | None = None,
                  sign_cmd: list[str] | None = None) -> Path:
    iscc = shutil.which("iscc") or r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    if not Path(iscc).exists() and not shutil.which("iscc"):
        raise SystemExit("Inno Setup 6 (iscc) not found.")
    defs = [f"/DAppVersion={ver}", f"/DSourceDir={app_dir}", f"/DOutputDir={out_dir}"]
    if tray:
        defs.append(f"/DTrayDir={tray}")
    if sign_cmd:
        # Inno signs setup.exe and its uninstaller itself through this named sign tool.
        quoted = " ".join(f'$q{a}$q' if " " in a else a for a in sign_cmd)
        defs += ["/DSignTool", f"/Scoriqo={quoted} $f"]
    subprocess.run([iscc, *defs, str(PKG / "windows" / "shield.iss")], check=True)
    return out_dir / f"CoriqoShield-{ver}-windows-x64-setup.exe"


def msi_version(ver: str) -> str:
    """An MSI version is numbers only, and Windows Installer compares just the first three
    fields (each at most 255.255.65535). Fold the pre-release into the third, so every
    release sorts after its pre-releases: build = patch*1000 + stage, where devN = N,
    aN = 100+N, bN = 300+N, rcN = 500+N and the final release = 999.
    0.1.0a7 -> 0.1.107, 0.1.0rc1 -> 0.1.501, 0.1.0 -> 0.1.999, 0.1.1 -> 0.1.1999."""
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:(a|b|rc|\.dev)(\d+))?", ver)
    if not m:
        raise SystemExit(f"cannot make an MSI version from {ver!r}")
    major, minor, patch, stage, n = m.groups()
    base = {None: 999, ".dev": 0, "a": 100, "b": 300, "rc": 500}[stage]
    if stage and int(n) > 99:
        raise SystemExit(f"pre-release number too large for an MSI version: {ver!r}")
    build = int(patch) * 1000 + base + (int(n) if stage else 0)
    if int(major) > 255 or int(minor) > 255 or build > 65535:
        raise SystemExit(f"{ver!r} does not fit an MSI version")
    return f"{major}.{minor}.{build}"


def build_msi(app_dir: Path, out_dir: Path, ver: str, tray: Path | None = None) -> Path:
    """The same install as the setup.exe, as an MSI (packaging/windows/shield.wxs), for
    Intune line-of-business apps, GPO, SCCM and RMM tools. Needs the WiX v5 dotnet tool
    and its Util extension (`dotnet tool install -g wix`, `wix extension add -g
    WixToolset.Util.wixext`)."""
    wix = shutil.which("wix")
    if not wix:
        raise SystemExit("WiX (wix) not found.")
    msi = out_dir / f"CoriqoShield-{ver}-windows-x64.msi"
    cmd = [wix, "build", "-arch", "x64", "-ext", "WixToolset.Util.wixext",
           "-d", f"Version={msi_version(ver)}", "-bindpath", f"app={app_dir}"]
    if tray:
        cmd += ["-d", f"TrayDir={tray}", "-bindpath", f"tray={tray}"]
    cmd += ["-o", str(msi), str(PKG / "windows" / "shield.wxs")]
    subprocess.run(cmd, check=True)
    return msi


def main(argv: list[str]) -> int:
    out_dir = REPO / "dist"
    out_dir.mkdir(exist_ok=True)
    exe = freeze(out_dir / "standalone")
    ver = version()
    # Sign before the smoke test, so it runs the program as shipped (hardened runtime).
    tray = cmd = None
    if sys.platform == "darwin":
        codesign_macos(exe.parent, exe)
    elif sys.platform == "win32":
        tray = build_tray(out_dir / "tray")
        cmd = windows_sign_command()
        sign_windows([exe, *((tray.glob("*.exe")) if tray else [])], cmd)
    if "--smoke" in argv:
        smoke(exe)
        if has_mitmproxy():
            smoke_capture(exe)
    if sys.platform == "darwin":
        print(f"Built {build_pkg(exe.parent, out_dir, ver)}")
    elif sys.platform == "win32":
        print(f"Built {build_windows(exe.parent, out_dir, ver, tray, cmd)}")
        msi = build_msi(exe.parent, out_dir, ver, tray)
        sign_windows([msi], cmd)
        print(f"Built {msi}")
    else:
        print(f"Built {exe.parent} (no installer for {sys.platform})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

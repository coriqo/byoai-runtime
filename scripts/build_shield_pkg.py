"""Build the Coriqo Shield (beta) macOS installer: dist/CoriqoShield-<version>-beta.pkg.

    python scripts/build_shield_pkg.py

Builds the byoai-runtime wheel and the menu bar app (desktop/macos/build-app.sh,
needs Xcode 15+), and wraps them, with packaging/macos/, in an installer package
(pkgbuild). The package puts "Coriqo Shield.app" in /Applications and the wheel in
"/Library/Application Support/Coriqo Shield"; its postinstall sets Shield up for the
person signed in at the screen (a private Python environment, start at login, the
browser helper) and opens the app. ``--no-app`` leaves the app out.

The package is NOT signed or notarized (beta). macOS blocks it on a double-click:
right-click it and choose Open, or allow it in System Settings, Privacy & Security.
It needs Python 3.10+ on the Mac and a network connection while installing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MAC = REPO / "packaging" / "macos"
IDENTIFIER = "com.coriqo.shield.installer"
INSTALL_DIR = "Library/Application Support/Coriqo Shield"


def build(out_dir: Path = REPO / "dist", with_app: bool = True) -> Path:
    if sys.platform != "darwin" or not shutil.which("pkgbuild"):
        raise SystemExit("Build the macOS installer on a Mac (needs pkgbuild).")
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        wheels = tmp_path / "wheels"
        subprocess.run([sys.executable, "-m", "build", "--wheel", "--outdir", str(wheels), str(REPO)],
                       check=True)
        wheel = next(wheels.glob("byoai_runtime-*.whl"))
        version = wheel.name.split("-")[1]  # the wheel's own version (src/byoai/_version.py)

        root = tmp_path / "root"
        dest = root / INSTALL_DIR
        dest.mkdir(parents=True)
        # copyfile, not copy2: no extended attributes, so no "._" files in the package.
        shutil.copyfile(wheel, dest / wheel.name)
        for name in ("install-for-user.sh", "uninstall.sh", "claude-code-hooks.sh"):
            shutil.copyfile(MAC / name, dest / name)
            (dest / name).chmod(0o755)
        if with_app:
            subprocess.run(["sh", str(REPO / "desktop" / "macos" / "build-app.sh")], check=True)
            app = REPO / "desktop" / "macos" / "build" / "Coriqo Shield.app"
            (root / "Applications").mkdir()
            shutil.copytree(app, root / "Applications" / app.name, symlinks=True)

        scripts = tmp_path / "scripts"
        scripts.mkdir()
        shutil.copyfile(MAC / "postinstall", scripts / "postinstall")
        (scripts / "postinstall").chmod(0o755)

        # Clear extended attributes, which pkgbuild would carry as "._" files. Best effort:
        # some (com.apple.provenance) can't be removed in a sandbox, and are harmless.
        subprocess.run(["xattr", "-cr", str(root), str(scripts)], check=False, capture_output=True)
        pkg = out_dir / f"CoriqoShield-{version}-beta.pkg"
        subprocess.run(["pkgbuild", "--root", str(root), "--scripts", str(scripts),
                        "--identifier", IDENTIFIER, "--version", version,
                        "--install-location", "/", str(pkg)], check=True,
                       env={**os.environ, "COPYFILE_DISABLE": "1"})
    print(f"Built {pkg} (unsigned beta)")
    return pkg


if __name__ == "__main__":
    build(with_app="--no-app" not in sys.argv[1:])

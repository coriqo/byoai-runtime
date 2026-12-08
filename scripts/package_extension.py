"""Build the Chrome Web Store upload: dist/coriqo-shield-<version>.zip.

    python scripts/package_extension.py --minify   # store upload (no "key", minified JS)
    python scripts/package_extension.py            # same, readable JS
    python scripts/package_extension.py --keep-key # dev build with the fixed ID (keeps the localhost join match)
    python scripts/package_extension.py --firefox  # Firefox (AMO) build: dist/coriqo-shield-firefox-<version>.zip

--minify runs each .js through esbuild (web/node_modules, installed by
`npm ci` in web/) with no sourcemap and no wrapper, so top-level names keep
their meaning across the scripts the manifest loads together. HTML, JSON,
icons and PRIVACY.md ship unchanged. The readable source stays in the repo.

The manifest's "key" pins a development ID (see README). The store assigns its
own ID, so the upload leaves "key" out; after the first upload, copy the public
key from the dashboard (Package -> View public key) into the manifest so the
published and unpacked copies share one ID.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import zipfile
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "byoai" / "browser_extension"
# Only what an extension ships; stray files (.DS_Store, drafts, caches) stay out.
SHIP = {".js", ".html", ".json", ".md", ".png", ".css"}
ESBUILD = Path(__file__).resolve().parent.parent / "web" / "node_modules" / ".bin" / "esbuild"


def _minify(path: Path) -> bytes:
    if not ESBUILD.exists():
        raise SystemExit("esbuild not found: run `npm ci` in web/ first")
    out = subprocess.run(
        [str(ESBUILD), str(path), "--minify", "--target=chrome120", "--legal-comments=none"],
        check=True, capture_output=True,
    )
    return out.stdout


def store_safe_match(m: str) -> bool:
    """A store build lets only https pages, never this computer, message the extension."""
    return m.startswith("https://") and "localhost" not in m and "127.0.0.1" not in m


def check_store_manifest(manifest: dict) -> None:
    """A store build never lets a page on this computer (or plain http) message the extension."""
    for m in manifest.get("externally_connectable", {}).get("matches", []):
        if not store_safe_match(m):
            raise SystemExit(f"store manifest must not list {m!r} under externally_connectable")


FIREFOX_ONLY = {"join-relay.js"}
GECKO_ID ="shield@coriqo.io"
# Firefox 128 is the first to run MV3 content scripts in the page's "MAIN" world.
GECKO_MIN = "128.0"
# What the add-on sends off this computer, as Mozilla asks every new add-on to declare
# (https://mzl.la/firefox-builtin-data-consent). Nothing is required: checks run in the page, and
# the Shield app it talks to runs on this computer. Only a person who links the browser to Coriqo
# shares anything: daily counts per app (technical and interaction data) and, in broad mode, the
# hosts of AI sites it spotted (website activity). Never message text, URLs or replies.
GECKO_DATA_COLLECTION = {"required": ["none"], "optional": ["technicalAndInteraction", "websiteActivity"]}
_IMPORT = re.compile(r"^importScripts\((.*?)\)\s*$", re.M)


def firefox_background(background_js: str) -> tuple[list[str], str]:
    """Firefox MV3 runs the background as an event page, which has no importScripts.

    Returns the scripts in load order (every imported file, then background.js) and
    background.js without its importScripts lines. Firefox loads the list in order
    into one global scope, so the imported names exist before background.js runs.
    """
    scripts: list[str] = []
    for args in _IMPORT.findall(background_js):
        scripts += re.findall(r"'([^']+)'", args)
    body = _IMPORT.sub("", background_js)
    # The worker fakes `window` around shield-rules.js; an event page already has a real one.
    body = body.replace("globalThis.window = globalThis\n", "").replace("delete globalThis.window\n", "")
    return scripts + ["background.js"], body


def firefox_manifest(manifest: dict, scripts: list[str]) -> dict:
    drop = ("key", "minimum_chrome_version", "externally_connectable", "storage")
    m = {k: v for k, v in manifest.items() if k not in drop}
    m["background"] = {"scripts": scripts}
    # No externally_connectable in Firefox: the join page posts to its own window and
    # join-relay.js forwards it. Same pages as Chrome's list, https only.
    join_pages = [p for p in manifest.get("externally_connectable", {}).get("matches", []) if store_safe_match(p)]
    if join_pages:
        m["content_scripts"] = [*m.get("content_scripts", []),
                                {"matches": join_pages, "js": ["join-relay.js"], "run_at": "document_start"}]
    m["browser_specific_settings"] = {"gecko": {"id": GECKO_ID, "strict_min_version": GECKO_MIN,
                                                "data_collection_permissions": GECKO_DATA_COLLECTION}}
    return m


def build(out_dir: Path, keep_key: bool = False, minify: bool = False, firefox: bool = False) -> Path:
    manifest = json.loads((SRC / "manifest.json").read_text())
    overrides: dict[str, str] = {}
    if firefox:
        scripts, body = firefox_background((SRC / "background.js").read_text())
        manifest = firefox_manifest(manifest, scripts)
        overrides["background.js"] = body
    elif not keep_key:
        manifest.pop("key", None)
        ec = manifest.get("externally_connectable")
        if ec:  # the localhost match is for the unpacked dev build only
            ec["matches"] = [m for m in ec.get("matches", []) if store_safe_match(m)]
        check_store_manifest(manifest)
    out_dir.mkdir(parents=True, exist_ok=True)
    flavor = "firefox-" if firefox else ""
    target = out_dir / f"coriqo-shield-{flavor}{manifest['version']}.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(SRC.rglob("*")):
            if path.is_dir() or path.suffix not in SHIP or path.name.startswith(".") or "__pycache__" in path.parts:
                continue
            rel = path.relative_to(SRC).as_posix()
            if rel in FIREFOX_ONLY and not firefox:
                continue
            if rel == "manifest.json":
                zf.writestr(rel, json.dumps(manifest, indent=2) + "\n")
            elif rel in overrides:
                text = overrides[rel]
                if minify:
                    tmp = out_dir / f".{rel}"
                    tmp.write_text(text)
                    zf.writestr(rel, _minify(tmp))
                    tmp.unlink()
                else:
                    zf.writestr(rel, text)
            elif minify and path.suffix == ".js":
                zf.writestr(rel, _minify(path))
            else:
                zf.write(path, rel)
    return target


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="dist", help="output directory (default: dist)")
    ap.add_argument("--keep-key", action="store_true", help='keep the manifest "key" (development ID)')
    ap.add_argument("--minify", action="store_true", help="minify every .js with esbuild (store upload)")
    ap.add_argument("--firefox", action="store_true", help="build the Firefox (AMO) package instead")
    args = ap.parse_args()
    print(build(Path(args.out), args.keep_key, args.minify, args.firefox))


if __name__ == "__main__":
    main()

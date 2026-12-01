"""Serving for the built console SPA (``web/`` → ``byoai/console_static/``).

The front end is a Vite build, not Python source: it is produced by
``npm --prefix web run build`` and written straight into the package so it
ships inside the wheel. A user who ``pip install``s the package therefore gets
a working UI with no Node toolchain; a user working from a source checkout has
to build it once, and this module is what tells them so.
"""

import html
import os
from pathlib import Path

# Assets live inside the package (not at repo root) so hatchling picks them up
# as package data. The directory is git-ignored — it only exists after a build.
STATIC_DIR = Path(__file__).resolve().parent.parent / "console_static"
INDEX_FILE = STATIC_DIR / "index.html"

BUILD_COMMAND = "npm --prefix web install && npm --prefix web run build"

MISSING_BUILD_MESSAGE = (
    "The ByoAI console has not been built.\n"
    "\n"
    "This copy of byoai-runtime is running from a source checkout, where the\n"
    "front end is not committed. Build it once:\n"
    "\n"
    f"    {BUILD_COMMAND}\n"
    "\n"
    f"That writes the compiled assets to {STATIC_DIR}, and /console/ starts\n"
    "serving them immediately — no restart needed.\n"
    "\n"
    "Installing the published wheel (pip install byoai-runtime) ships the\n"
    "console prebuilt and skips this step entirely.\n"
)


DOWNLOAD_URL = "https://coriqo.io/download"


def _wants_html(accept: str | None) -> bool:
    """True when any text/html entry in Accept has a non-zero q (case-insensitive)."""
    for part in (accept or "").lower().split(","):
        media, *params = (x.strip() for x in part.split(";"))
        if media != "text/html":
            continue
        q = 1.0
        for p in params:
            if p.startswith("q="):
                try:
                    q = float(p[2:])
                except ValueError:
                    q = 0.0
        if q > 0:
            return True
    return False


#: The missing-build body depends on Accept, so caches must key on it.
VARY_HEADERS = {"Vary": "Accept"}


def missing_build_page(accept: str | None, *, shield: bool) -> tuple[str, str]:
    """Body and content type for a request that reached /console/ with no build.

    Browsers (Accept names text/html) get a page; curl and scripts keep the
    plain-text MISSING_BUILD_MESSAGE. Shield's page leads with the download
    link, because a Shield user wants the app, not a front-end build; the
    cache proxy's page leads with the build steps.
    """
    if not _wants_html(accept):
        return MISSING_BUILD_MESSAGE, "text/plain; charset=utf-8"
    e = html.escape
    dev = (
        f"<p>Build the window once, then reload this page (no restart needed):</p>"
        f"<code>{e(BUILD_COMMAND)}</code>"
        "<p>The published wheel (<code>pip install byoai-runtime</code>) ships it prebuilt.</p>"
    )
    if shield:
        heading = "Shield isn't set up on this computer yet"
        body = (
            "<p>Download the Shield app to see your activity, policies and receipts here.</p>"
            f'<a class="btn" href="{e(DOWNLOAD_URL)}" rel="noopener">Download Shield</a>'
            f"<details><summary>Running from source?</summary>{dev}</details>"
        )
        title = "Shield"
    else:
        heading = "The console hasn't been built yet"
        body = dev + f"<p>It writes to <code>{e(str(STATIC_DIR))}</code></p>"
        title = "ByoAI console"
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--fg:#14171c;--muted:#5b6470;--line:#e3e6ea;--accent:#2f5bea}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1114;--card:#171a1f;--fg:#eceff3;--muted:#9aa3ad;--line:#2a2f36;--accent:#6d8cff}}}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--fg);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:480px;width:100%;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:32px}}
h1{{font-size:22px;margin:0 0 8px}}
p{{color:var(--muted);margin:0 0 14px}}
a.btn{{display:inline-block;background:var(--accent);color:#fff;text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600}}
details{{margin-top:28px;border-top:1px solid var(--line);padding-top:16px;color:var(--muted);font-size:14px}}
summary{{cursor:pointer;margin-bottom:10px}}
code{{padding:2px 4px;background:var(--bg);border-radius:4px;font-size:13px;overflow-wrap:anywhere}}
p+code{{display:block;margin:0 0 14px;padding:10px;white-space:pre;overflow-x:auto;overflow-wrap:normal}}
</style></head>
<body><main><h1>{heading}</h1>{body}</main></body></html>
"""
    return page, "text/html; charset=utf-8"


def assets_available() -> bool:
    """Whether a usable build is present. Checked per request, not at import,
    so building the front end while the proxy is running just works."""
    return INDEX_FILE.is_file()


WEB_SRC = STATIC_DIR.parent.parent.parent / "web" / "src"


def stale_reason() -> str | None:
    """Why the built console is older than its source, or None.

    Only a source checkout has ``web/src`` beside the package; an installed
    wheel never does, so it is never reported stale. The build is git-ignored,
    so after a pull that changes the UI the old build keeps being served until
    someone rebuilds. Cheap: stats the source tree, no reads.
    """
    if not INDEX_FILE.is_file() or not WEB_SRC.is_dir():
        return None
    built = INDEX_FILE.stat().st_mtime
    newest = max((p.stat().st_mtime for p in WEB_SRC.rglob("*") if p.is_file()),
                 default=0.0)
    if newest <= built:
        return None
    return (
        "The console in this checkout was built before its source last "
        "changed, so the window still shows the older design. Rebuild it: "
        f"{BUILD_COMMAND}  (no restart needed; reload the page)."
    )


def resolve_asset(rel_path: str) -> Path | None:
    """Map a URL path under ``/console/`` onto a file inside ``STATIC_DIR``.

    Returns ``None`` when the path is not an existing file — including when it
    escapes the static root via ``..`` or a symlink, which is why the resolved
    path is re-checked against the resolved root rather than trusting the
    joined string.
    """
    rel_path = rel_path.lstrip("/")
    if not rel_path:
        return None
    candidate = (STATIC_DIR / rel_path).resolve()
    try:
        candidate.relative_to(STATIC_DIR.resolve())
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def console_url(base_url: str) -> str:
    """The clickable console address for a given proxy base URL."""
    return f"{base_url.rstrip('/')}/console/"


def _is_hashed_asset(rel_path: str) -> bool:
    # Vite fingerprints everything under assets/ with a content hash, so those
    # are safe to cache forever; index.html must never be, or a redeploy keeps
    # serving the old bundle references.
    return rel_path.lstrip("/").startswith("assets/")


def cache_headers(rel_path: str) -> dict[str, str]:
    if _is_hashed_asset(rel_path):
        return {"Cache-Control": "public, max-age=31536000, immutable"}
    return {"Cache-Control": "no-cache"}


def env_flag_disabled() -> bool:
    """``BYOAI_CONSOLE=0`` turns the UI off on a headless deployment."""
    return os.getenv("BYOAI_CONSOLE", "1").strip().lower() in ("0", "false", "no", "off")

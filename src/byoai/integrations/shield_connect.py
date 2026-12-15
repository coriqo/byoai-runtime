"""Connect this computer to Coriqo by signing in: Shield's own OAuth flow.

The browser extension links a computer by signing in to Coriqo and handing Shield a
one-time token. This does the same from Shield itself, so the menu bar app (or anyone
who opens ``http://127.0.0.1:<port>/coriqo/connect``) can connect with a normal
Coriqo sign-in and no token to paste:

1. ``/coriqo/connect`` shows a page; its button POSTs ``/api/coriqo/connect`` (JSON, from
   Shield's own page only), which makes a fresh PKCE verifier and ``state`` and answers
   the address of Coriqo's ``/oauth/authorize`` as the Shield client (scope ``devices:link``) with
   the loopback redirect ``http://127.0.0.1:<port>/coriqo/callback`` (RFC 8252).
2. ``/coriqo/callback``: the ``state`` must be one this Shield issued in the last
   10 minutes (used once); the code is exchanged, ``/oauth/userinfo`` names the
   workspaces. With more than one, a page lists them; each is a link carrying a
   one-time id, so only that page can finish.
3. Finish: Coriqo's one-time nonce (``/v1/enroll/self/nonce``), signed here with the
   device key (the same bytes as ``/api/coriqo/proof``), the enrolment grant
   (``/v1/enroll/self``), and Shield enrols with it (``/v1/enroll``), keeping any
   existing enrolment (a connected computer is never moved by this flow).

The access token lives only in memory, for one finish, and is never written or
shown. The Coriqo address is Shield's own setting (``BYOAI_CORIQO_URL``, default
``https://app.coriqo.io``), never one taken from a request.
"""
from __future__ import annotations

import base64
import hashlib
import html
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

CLIENT_ID = "https://app.coriqo.io/oauth/clients/shield.json"
SCOPE = "devices:link"
DEFAULT_BASE = "https://app.coriqo.io"
#: How long a started sign-in, or a workspace choice, stays usable.
FLOW_TTL_S = 10 * 60
#: Most sign-ins waiting at once (a new one drops the oldest).
MAX_FLOWS = 8
_TENANT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


class ConnectError(Exception):
    """A step failed; the message is shown to the person as it is."""


def settings_path(data_dir) -> Path:
    """Where the person's Coriqo address is kept (next to Shield's keys, survives reinstalls)."""
    return Path(data_dir) / "coriqo.json"


def _settings(data_dir) -> dict:
    """What the file holds, or {} when it is missing or unreadable. The address and the
    skip live together, so saving one never drops the other."""
    import json
    try:
        d = json.loads(settings_path(data_dir).read_text())
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _write_settings(data_dir, d: dict) -> None:
    import json
    path = settings_path(data_dir)
    if not d:  # nothing left to remember: leave no file behind
        path.unlink(missing_ok=True)
        return
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(d))
    os.replace(tmp, path)


def saved_address(data_dir) -> str | None:
    v = _settings(data_dir).get("coriqo_url")
    return v if isinstance(v, str) and v.strip() else None


def save_address(data_dir, url: str | None) -> str:
    """Keep the person's Coriqo address (checked first), or forget it (None/empty: the default).
    Returns the address now in use."""
    d = _settings(data_dir)
    if not url or not url.strip():
        d.pop("coriqo_url", None)
        _write_settings(data_dir, d)
        return DEFAULT_BASE
    clean = check_address(url)
    _write_settings(data_dir, {**d, "coriqo_url": clean})
    return clean


def skipped_at(data_dir) -> float | None:
    """When the person last chose to carry on without Coriqo, or None if they never did."""
    v = _settings(data_dir).get("skipped_at")
    return float(v) if isinstance(v, (int, float)) and v > 0 and not isinstance(v, bool) else None


def set_skipped(data_dir, on: bool, now: float | None = None) -> None:
    """Remember that the person chose to carry on without Coriqo, or forget it. Nothing is
    sent anywhere and no enrolment is touched: this is only what the UI says next time."""
    import time
    d = _settings(data_dir)
    if on:
        d["skipped_at"] = float(time.time() if now is None else now)
    else:
        d.pop("skipped_at", None)
    _write_settings(data_dir, d)


def address_source(env: dict | None = None, data_dir=None) -> str:
    """Where the address in use comes from: "environment" (set by IT; not changeable from
    the page), "setting" (the person's), or "default"."""
    if ((os.environ if env is None else env).get("BYOAI_CORIQO_URL") or "").strip():
        return "environment"
    return "setting" if data_dir is not None and saved_address(data_dir) else "default"


def coriqo_base(env: dict | None = None, data_dir=None) -> str:
    """Shield's Coriqo address: BYOAI_CORIQO_URL (IT's setting) wins, then the person's
    saved address, then https://app.coriqo.io."""
    raw = ((os.environ if env is None else env).get("BYOAI_CORIQO_URL") or "").strip()
    if not raw and data_dir is not None:
        raw = saved_address(data_dir) or ""
    return check_address(raw or DEFAULT_BASE)


def check_address(raw: str) -> str:
    """An https address, or http on this computer (development); just the origin."""
    raw = raw.strip().rstrip("/")
    u = urlsplit(raw)
    local = u.hostname in ("localhost", "127.0.0.1", "::1")
    if u.scheme not in ("https", "http") or (u.scheme == "http" and not local) or not u.hostname \
            or u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ConnectError("The Coriqo address must start with https:// (or http://localhost for testing), "
                           "with nothing after the host name.")
    return f"{u.scheme}://{u.netloc}"


def is_tenant_slug(v: object) -> bool:
    return isinstance(v, str) and 1 <= len(v) <= 64 and set(v) <= _TENANT_CHARS


@dataclass
class _Flow:
    verifier: str
    redirect_uri: str
    base: str
    at: float


@dataclass
class _Choice:
    token: str
    tenants: list[str]
    base: str
    at: float


@dataclass
class Connector:
    """The in-memory state of sign-ins on this Shield. ``http`` is
    ``(method, url, headers, body) -> (status, json_or_none)``; ``prove(nonce, tenant)``
    returns ``(public_key_b64, signature or None)`` (no nonce: no signature); ``enrol(base, token)``
    enrols Shield and returns its status dict."""

    http: Callable[[str, str, dict, Any], tuple[int, Any]]
    prove: Callable[[str | None, str], tuple[str, str | None]]
    enrol: Callable[[str, str], dict]
    device: dict = field(default_factory=dict)
    #: The workspaces this computer may join (BYOAI_CORIQO_LINK_WORKSPACES); empty: any.
    allowed: Callable[[], list[str]] = list
    clock: Callable[[], float] = time.time
    _flows: dict = field(default_factory=dict)
    _choices: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- 1. start --------------------------------------------------------------------------
    def start(self, port: int, base: str) -> str:
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(24)
        redirect_uri = f"http://127.0.0.1:{int(port)}/coriqo/callback"
        with self._lock:
            self._expire()
            self._flows[state] = _Flow(verifier, redirect_uri, base, self.clock())
            while len(self._flows) > MAX_FLOWS:
                self._flows.pop(next(iter(self._flows)))
        q = {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": redirect_uri,
             "code_challenge": challenge, "code_challenge_method": "S256", "state": state, "scope": SCOPE}
        return f"{base}/oauth/authorize?{urlencode(q)}"

    # -- 2. callback -----------------------------------------------------------------------
    def callback(self, params: dict) -> dict:
        """Returns {"done": status} or {"choose": [tenants], "choice": id}."""
        state = params.get("state")
        with self._lock:
            self._expire()
            flow = self._flows.pop(state, None) if isinstance(state, str) else None
        if flow is None:
            raise ConnectError("This sign-in has expired or was already used. Start again from Shield.")
        if params.get("error"):
            raise ConnectError("Sign-in was cancelled." if params["error"] == "access_denied"
                               else "Coriqo did not complete the sign-in. Try again.")
        code = params.get("code")
        if not isinstance(code, str) or not code:
            raise ConnectError("Coriqo did not send a sign-in code. Try again.")
        status, body = self.http("POST", f"{flow.base}/oauth/token",
                                 {"content-type": "application/x-www-form-urlencoded"},
                                 urlencode({"grant_type": "authorization_code", "client_id": CLIENT_ID,
                                            "redirect_uri": flow.redirect_uri, "code": code,
                                            "code_verifier": flow.verifier}))
        token = body.get("access_token") if status == 200 and isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ConnectError("Coriqo did not accept the sign-in. Try again.")
        status, who = self.http("GET", f"{flow.base}/oauth/userinfo", {"authorization": f"Bearer {token}"}, None)
        if status != 200 or not isinstance(who, dict):
            raise ConnectError("Coriqo did not say which workspace you belong to. Try again.")
        tenants = [t for t in (who.get("tenants") or []) if is_tenant_slug(t)]
        if not tenants and is_tenant_slug(who.get("tenant_slug")):
            tenants = [who["tenant_slug"]]
        if not tenants:
            raise ConnectError("Your Coriqo account has no workspace yet. Ask your Coriqo admin to add you.")
        pin = [p.lower() for p in self.allowed()]
        if pin:
            tenants = [t for t in tenants if t.lower() in pin]
            if not tenants:
                raise ConnectError("None of your Coriqo workspaces is one this computer may join "
                                   "(BYOAI_CORIQO_LINK_WORKSPACES). Ask your IT team.")
        if len(tenants) == 1:
            return {"done": self._finish(flow.base, token, tenants[0])}
        choice = secrets.token_urlsafe(24)
        preferred = who.get("tenant_slug")
        ordered = sorted(tenants, key=lambda t: t != preferred)
        with self._lock:
            self._expire()
            self._choices[choice] = _Choice(token, ordered, flow.base, self.clock())
            while len(self._choices) > MAX_FLOWS:
                self._choices.pop(next(iter(self._choices)))
        return {"choose": ordered, "choice": choice}

    # -- 3. finish -------------------------------------------------------------------------
    def choose(self, choice: object, tenant: object) -> dict:
        with self._lock:
            self._expire()
            c = self._choices.pop(choice, None) if isinstance(choice, str) else None
        if c is None:
            raise ConnectError("This choice has expired or was already used. Start again from Shield.")
        if tenant not in c.tenants:
            raise ConnectError("That workspace is not one your account belongs to.")
        return self._finish(c.base, c.token, str(tenant))

    def _finish(self, base: str, token: str, tenant: str) -> dict:
        auth = {"authorization": f"Bearer {token}", "x-tenant-slug": tenant, "content-type": "application/json"}
        status, body = self.http("POST", f"{base}/v1/enroll/self/nonce", auth, {})
        nonce = body.get("nonce") if status == 200 and isinstance(body, dict) else None
        grant_body: dict = {"device_label": str(self.device.get("label", "computer"))[:80],
                            "platform": str(self.device.get("platform", ""))[:40],
                            "extension_version": str(self.device.get("version", ""))[:20]}
        # The device key's proof over Coriqo's nonce; an older Coriqo that sends no nonce
        # gets the public key alone.
        pub_b64, sig = self.prove(nonce if isinstance(nonce, str) and nonce else None, tenant)
        grant_body["device_public_key"] = pub_b64
        if sig:
            grant_body.update(device_nonce=nonce, device_proof=sig)
        status, body = self.http("POST", f"{base}/v1/enroll/self", auth, grant_body)
        detail = body.get("detail") if isinstance(body, dict) and isinstance(body.get("detail"), dict) else body
        if status == 402:
            limit = detail.get("limit") if isinstance(detail, dict) else None
            raise ConnectError("Your plan's device limit is reached" + (f" ({limit})" if isinstance(limit, int) else "")
                               + ". Nothing was connected.")
        if status == 409:
            # A conflict, not a limit: usually this computer is already linked in that workspace.
            # Coriqo's own sentence says which and what to do; show it as written.
            said = detail if isinstance(detail, str) else (detail.get("detail") if isinstance(detail, dict) else None)
            raise ConnectError((said.strip()[:300] if isinstance(said, str) and said.strip()
                                else "This computer is already linked in that workspace.")
                               + " Nothing was changed.")
        if status in (401, 403):
            raise ConnectError("Your sign-in expired. Start again from Shield.")
        grant = body.get("token") if status in (200, 201) and isinstance(body, dict) else None
        if not isinstance(grant, str) or not grant:
            raise ConnectError("Coriqo could not connect this computer. Try again shortly.")
        return self.enrol(base, grant)

    def _expire(self) -> None:
        cutoff = self.clock() - FLOW_TTL_S
        for store in (self._flows, self._choices):
            for k in [k for k, v in store.items() if v.at < cutoff]:
                store.pop(k, None)


# --- pages -------------------------------------------------------------------------------------

_TOKENS_CSS: str | None = None


def _tokens_css() -> str:
    """Shield's design tokens (the extension's generated copy of web/src/styles/tokens.css),
    inlined so these pages match the extension and the Shield window."""
    global _TOKENS_CSS
    if _TOKENS_CSS is None:
        from pathlib import Path
        try:
            _TOKENS_CSS = (Path(__file__).resolve().parent.parent / "browser_extension"
                           / "shield-tokens.css").read_text(encoding="utf-8")
        except OSError:
            _TOKENS_CSS = ""
    return _TOKENS_CSS


# Layout only: every colour, size and radius names a token from shield-tokens.css.
_PAGE_CSS = """
*{box-sizing:border-box}
body{margin:0;padding:var(--space-xxl) var(--space-xl);background:var(--paper);color:var(--ink);
 font:var(--text-base)/1.6 var(--font-ui);-webkit-font-smoothing:antialiased}
main{max-width:520px;margin:0 auto}
.brand{display:flex;align-items:center;gap:var(--space-sm);margin:0 0 var(--space-xl);
 font-weight:var(--weight-semibold);font-size:var(--text-md);letter-spacing:-.02em}
.brand svg{flex:none;width:var(--icon-nav);height:var(--icon-nav);color:var(--seal)}
.card{background:var(--field);border:1px solid var(--line);border-radius:var(--radius);
 box-shadow:var(--shadow-sm);padding:var(--space-xl)}
.card.ok{border-color:var(--validated)}
.card.err{border-color:var(--off-scope)}
.status{display:flex;align-items:center;gap:var(--space-sm);margin:0 0 var(--space-sm)}
.status svg{flex:none;width:var(--icon-nav);height:var(--icon-nav)}
.ok .status svg{color:var(--validated)}
.err .status svg{color:var(--off-scope)}
h1{font-family:var(--font-display);font-weight:500;font-size:var(--text-title);letter-spacing:-.015em;
 line-height:1.25;margin:0}
p{margin:0;color:var(--ink-soft)}
p+p,.card>p:first-of-type{margin-top:var(--space-sm)}
p b{color:var(--ink);font-weight:var(--weight-semibold)}
.actions{display:flex;flex-wrap:wrap;gap:var(--space-sm);margin-top:var(--space-xl)}
.btn,a.btn{display:inline-flex;align-items:center;justify-content:center;font:inherit;
 font-weight:var(--weight-semibold);min-height:var(--target-min);padding:var(--space-sm) var(--space-xl);
 border-radius:var(--radius-sm);cursor:pointer;text-decoration:none;
 background:var(--action);color:var(--on-action);border:1px solid var(--action)}
.btn:hover{background:var(--action-hover);border-color:var(--action-hover)}
.btn.secondary{background:var(--field);color:var(--ink);border-color:var(--control)}
.btn.secondary:hover{background:var(--field);border-color:var(--azure)}
:focus-visible{outline:3px solid var(--azure);outline-offset:2px}
a.ws{display:block;padding:var(--space-md) var(--space-lg);margin:var(--space-sm) 0 0;border:1px solid var(--line);
 border-radius:var(--radius-sm);color:var(--ink);text-decoration:none;font-weight:var(--weight-semibold)}
a.ws:hover{border-color:var(--azure);background:var(--paper-2)}
.addr{display:flex;justify-content:space-between;gap:var(--space-md);margin-top:var(--space-lg);
 padding:var(--space-sm) var(--space-md);background:var(--paper-2);border:1px solid var(--line);
 border-radius:var(--radius-sm);font-size:var(--text-sm)}
.addr span{color:var(--ink-soft)}
.addr code{font:var(--text-sm) var(--font-mono);color:var(--ink)}
details{margin-top:var(--space-md);font-size:var(--text-sm)}
summary{cursor:pointer;color:var(--azure-soft)}
input{width:100%;min-height:var(--target-min);margin-top:var(--space-sm);padding:var(--space-sm) var(--space-md);
 font:inherit;color:var(--ink);background:var(--field);border:1px solid var(--control);border-radius:var(--radius-sm)}
#msg{margin-top:var(--space-md);font-size:var(--text-sm)}
#msg:empty{display:none}
.fine{margin-top:var(--space-lg);font-size:var(--text-sm);color:var(--ink-soft);text-align:center}
.quiet{margin-top:var(--space-xl);padding-top:var(--space-lg);border-top:1px solid var(--line)}
.quiet .fine{margin-top:var(--space-sm);text-align:left}
"""

_SEAL = ('<svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="11" fill="none" '
         'stroke="currentColor" stroke-width="3.6"/><circle cx="16" cy="16" r="4.6" fill="currentColor"/></svg>')
_TONE_ICON = {
    "ok": ('<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="none" '
           'stroke="currentColor" stroke-width="2"/><path d="M7.5 12.5l3 3 6-6.5" fill="none" '
           'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'),
    "err": ('<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="none" '
            'stroke="currentColor" stroke-width="2"/><path d="M12 7v6M12 16.5v.5" fill="none" '
            'stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>'),
}


def page(title: str, body_html: str, tone: str | None = None, footer: str | None = None) -> bytes:
    """One Shield page: brand, a card with the title and body, an optional footer line.
    ``tone`` is "ok" (done) or "err" (not done); it colours the card and adds an icon."""
    icon = _TONE_ICON.get(tone or "", "")
    cls = f"card {tone}" if tone in _TONE_ICON else "card"
    foot = f'<p class="fine">{footer}</p>' if footer else ""
    return (f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} · Coriqo Shield</title>
<style>{_tokens_css()}{_PAGE_CSS}</style></head><body><main>
<div class="brand">{_SEAL}Coriqo Shield</div>
<div class="{cls}"><div class="status">{icon}<h1>{html.escape(title)}</h1></div>{body_html}</div>{foot}
</main></body></html>""").encode()


def workspace_label(slug: str) -> str:
    regions = {"usa": "United States", "uk": "United Kingdom", "eu": "European Union", "ca": "Canada", "au": "Australia"}
    who, _, region = slug.rpartition("_")
    if who and region in regions:
        return f"{who.replace('_', ' ').title()}, {regions[region]}"
    return slug

"""Shield's own Coriqo sign-in (/coriqo/connect): what the menu bar app's Connect button opens."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit

import pytest
from tests.integrations.test_shield import _serve, make_cfg
from tests.integrations.test_shield_link import StubCoriqo

from byoai.integrations import shield_connect as sc
from byoai.recorder.enroll import load_enrollment_state


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
        return None


def _get(url):
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        r = opener.open(url, timeout=10)
        return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


@pytest.fixture(autouse=True)
def _no_machine_mdm(tmp_path, monkeypatch):
    """Ignore this computer's real MDM settings (a managed preference, enrol.json, the
    Windows registry): a developer or lab machine may have them, and they make Shield managed."""
    from byoai.integrations import shield_enrol
    monkeypatch.setattr(shield_enrol, "managed_plist_path", lambda: tmp_path / "no-managed.plist")
    monkeypatch.setattr(shield_enrol, "managed_file_path", lambda *a, **k: tmp_path / "no-enrol.json")
    monkeypatch.setattr(shield_enrol, "_read_registry", lambda: {})


@pytest.fixture
def coriqo(monkeypatch):
    s = StubCoriqo(limit=2)
    monkeypatch.setenv("BYOAI_CORIQO_URL", s.base)
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS", raising=False)
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS_LOCKED", raising=False)
    yield s
    s.close()


def _post(base, path, origin):
    req = urllib.request.Request(base + path, method="POST", data=b"{}",
                                 headers={"Content-Type": "application/json", **({"Origin": origin} if origin else {})})
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _start(base):
    """The person presses Sign in on Shield's own page: a JSON POST with Shield's Origin."""
    code, body = _post(base, "/api/coriqo/connect", base)
    assert code == 200, body
    loc = urlsplit(body["url"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    return loc, q


def test_sign_in_connects_this_computer_after_a_workspace_choice(tmp_path, coriqo):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    loc, q = _start(base)
    # Coriqo's authorize, as the Shield client, PKCE, devices:link, a loopback redirect to this Shield
    assert f"{loc.scheme}://{loc.netloc}" == coriqo.base and loc.path == "/oauth/authorize"
    assert q["client_id"] == sc.CLIENT_ID and q["scope"] == "devices:link"
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43
    port = urlsplit(base).port
    assert q["redirect_uri"] == f"http://127.0.0.1:{port}/coriqo/callback"

    # the person approves; Coriqo sends them back. Two workspaces: a choice page.
    code, _, page = _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")
    assert code == 200 and "Choose a workspace" in page and "at_1" not in page   # the token is never shown
    links = re.findall(r'href="(/coriqo/connect/choose\?[^"]+)"', page)
    assert len(links) == 2 and "Coriqo Msp, United States" in page
    usa = next(link for link in links if "coriqo_msp_usa" in link).replace("&amp;", "&")
    code, _, page = _get(base + usa)
    assert code == 200 and "Connected" in page
    state = load_enrollment_state(cfg.key_dir)
    assert state is not None and state.tenant_slug == "coriqo_msp_usa"
    # the same choice works once
    assert _get(base + usa)[0] == 400
    # connected: the page says so, and starting again is refused
    code, headers, page = _get(base + "/coriqo/connect")
    assert code == 200 and "connected to <b>Coriqo Msp, United States</b>" in page and "Location" not in headers
    assert _post(base, "/api/coriqo/connect", base)[0] == 409


def test_a_state_this_shield_did_not_issue_or_a_used_one_is_refused(tmp_path, coriqo):
    base = _serve(make_cfg(tmp_path))
    assert _get(f"{base}/coriqo/callback?code=goodcode&state=forged")[0] == 400
    _, q = _start(base)
    assert _get(f"{base}/coriqo/callback?code=badcode&state={q['state']}")[0] == 400
    # spent by the failed attempt: a replay with a good code is refused too
    assert _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")[0] == 400
    assert "/v1/enroll" not in coriqo.calls


def test_cancelled_sign_in_says_so(tmp_path, coriqo):
    base = _serve(make_cfg(tmp_path))
    _, q = _start(base)
    code, _, page = _get(f"{base}/coriqo/callback?error=access_denied&state={q['state']}")
    assert code == 400 and "cancelled" in page


def test_only_shields_own_page_can_start_a_sign_in(tmp_path, coriqo):
    """Opening /coriqo/connect (a link, an image, a frame) starts nothing; the button's JSON
    POST does, and only from Shield's own Origin. So no site can start a sign-in, or crowd
    out one under way by starting many."""
    base = _serve(make_cfg(tmp_path))
    code, headers, page = _get(base + "/coriqo/connect")
    assert code == 200 and "Sign in to Coriqo" in page and "Location" not in headers
    for origin in (None, "https://evil.test", "http://localhost:1", "chrome-extension://x"):
        assert _post(base, "/api/coriqo/connect", origin)[0] == 403, origin
    req = urllib.request.Request(base + "/api/coriqo/connect", method="POST", data=b"x=1",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base})
    with pytest.raises(urllib.error.HTTPError) as e:   # a plain form post from any page
        urllib.request.urlopen(req, timeout=10)
    assert e.value.code in (403, 415)
    # a sign-in under way survives anything a page can send
    _, q = _start(base)
    for _ in range(20):
        _get(base + "/coriqo/connect")
        _post(base, "/api/coriqo/connect", "https://evil.test")
    assert "Choose a workspace" in _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")[2]


def test_the_coriqo_address_is_shields_setting_and_honours_the_host_list(tmp_path, coriqo, monkeypatch):
    base = _serve(make_cfg(tmp_path))
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS", "app.coriqo.io")       # set, and the stub is not on it
    code, body = _post(base, "/api/coriqo/connect", base)
    assert code == 400 and "BYOAI_CORIQO_LINK_HOSTS" in body["error"]
    monkeypatch.setenv("BYOAI_CORIQO_URL", "http://evil.test")           # http only on this computer
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS")
    assert _post(base, "/api/coriqo/connect", base)[0] == 400


def test_a_locked_list_refuses_the_desktop_sign_in_too(tmp_path, coriqo, monkeypatch):
    # The lock refuses every extension link; the desktop path must not be a way round it,
    # and an address a person allowed on this computer does not count on a managed one.
    from byoai.integrations import shield_link_hosts as LH
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    LH.allow(cfg.key_dir, LH.host_key(coriqo.base), by="test", env={})
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS_LOCKED", "1")
    code, body = _post(base, "/api/coriqo/connect", base)
    assert code == 400 and "BYOAI_CORIQO_LINK_HOSTS" in body["error"]


def test_coriqo_base_rules():
    assert sc.coriqo_base({}) == "https://app.coriqo.io"
    assert sc.coriqo_base({"BYOAI_CORIQO_URL": "http://localhost:5173/"}) == "http://localhost:5173"
    for bad in ("http://evil.test", "https://x@evil.test", "https://a.test/path", "ftp://a.test", "https://a.test?x=1"):
        with pytest.raises(sc.ConnectError):
            sc.coriqo_base({"BYOAI_CORIQO_URL": bad})


def test_flows_expire_and_are_capped():
    now = [1000.0]
    c = sc.Connector(http=lambda *a: (500, None), prove=lambda n, t: ("k", None),
                     enrol=lambda b, t: {}, clock=lambda: now[0])
    first = parse_qs(urlsplit(c.start(1, "https://a.test")).query)["state"][0]
    now[0] += sc.FLOW_TTL_S + 1
    with pytest.raises(sc.ConnectError, match="expired"):
        c.callback({"state": first, "code": "x"})
    states = [parse_qs(urlsplit(c.start(1, "https://a.test")).query)["state"][0] for _ in range(sc.MAX_FLOWS + 3)]
    with pytest.raises(sc.ConnectError, match="expired"):
        c.callback({"state": states[0], "code": "x"})   # dropped by the cap


def test_the_pages_refuse_to_be_framed(tmp_path, coriqo):
    """Another site must not load them in a frame and steer a click onto the button."""
    base = _serve(make_cfg(tmp_path))
    for path in ("/coriqo/connect", "/coriqo/callback?state=x", "/coriqo/connect/choose?choice=x"):
        _, headers, _ = _get(base + path)
        h = {k.lower(): v for k, v in headers.items()}
        assert h["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in h["content-security-policy"], path


def test_only_workspaces_this_computer_may_join_are_offered(tmp_path, coriqo, monkeypatch):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    monkeypatch.setenv("BYOAI_CORIQO_LINK_WORKSPACES", "coriqo_msp_usa")
    _, q = _start(base)
    code, _, page = _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")
    # the account has two; only the allowed one is left, so it connects without a choice
    assert code == 200 and "Connected" in page and "Choose a workspace" not in page
    assert load_enrollment_state(cfg.key_dir).tenant_slug == "coriqo_msp_usa"


def test_no_allowed_workspace_says_so_before_anything_is_signed(tmp_path, coriqo, monkeypatch):
    base = _serve(make_cfg(tmp_path))
    monkeypatch.setenv("BYOAI_CORIQO_LINK_WORKSPACES", "someone_else_eu")
    _, q = _start(base)
    code, _, page = _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")
    assert code == 400 and "BYOAI_CORIQO_LINK_WORKSPACES" in page
    assert not any(c.startswith("/v1/enroll") for c in coriqo.calls)


# --- the address setting and Disconnect, on the same page -------------------------------------

def test_the_person_can_set_the_coriqo_address_and_it_is_used(tmp_path, coriqo, monkeypatch):
    monkeypatch.delenv("BYOAI_CORIQO_URL")              # nothing from IT
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    page = _get(base + "/coriqo/connect")[2]
    assert "app.coriqo.io" in page and "Change" in page   # the default, changeable
    req = urllib.request.Request(base + "/api/coriqo/address", method="POST",
                                 data=json.dumps({"url": coriqo.base + "/"}).encode(),
                                 headers={"Content-Type": "application/json", "Origin": base})
    assert json.loads(urllib.request.urlopen(req, timeout=10).read())["url"] == coriqo.base
    assert sc.saved_address(cfg.key_dir.parent) == coriqo.base
    loc, _ = _start(base)                               # the sign-in now goes there
    assert f"{loc.scheme}://{loc.netloc}" == coriqo.base
    for bad in ("http://evil.test", "javascript:alert(1)", "https://a.test/x"):
        req = urllib.request.Request(base + "/api/coriqo/address", method="POST",
                                     data=json.dumps({"url": bad}).encode(),
                                     headers={"Content-Type": "application/json", "Origin": base})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        assert e.value.code == 400, bad
    # another site can't change it
    assert _post(base, "/api/coriqo/address", "https://evil.test")[0] == 403
    # empty: back to the default
    req = urllib.request.Request(base + "/api/coriqo/address", method="POST", data=b'{"url": ""}',
                                 headers={"Content-Type": "application/json", "Origin": base})
    assert json.loads(urllib.request.urlopen(req, timeout=10).read())["url"] == sc.DEFAULT_BASE


def test_its_settings_win_and_lock_the_address(tmp_path, coriqo):
    base = _serve(make_cfg(tmp_path))                   # the fixture set BYOAI_CORIQO_URL (IT's setting)
    page = _get(base + "/coriqo/connect")[2]
    assert "Change" not in page
    assert _post(base, "/api/coriqo/address", base)[0] == 403


def _connect(base):
    _, q = _start(base)
    page = _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")[2]
    usa = next(link for link in re.findall(r'href="(/coriqo/connect/choose\\?[^"]+)"', page) if "usa" in link)
    assert "Connected" in _get(base + usa.replace("&amp;", "&"))[2]


def test_disconnect_then_connect_again(tmp_path, coriqo, monkeypatch):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    _connect(base)
    page = _get(base + "/coriqo/connect")[2]
    assert "Coriqo Msp, United States" in page and "Disconnect from Coriqo" in page
    assert _post(base, "/api/coriqo/disconnect", "https://evil.test")[0] == 403   # not from another site
    code, body = _post(base, "/api/coriqo/disconnect", base)
    assert code == 200 and body["disconnected"] == "coriqo_msp_usa"
    assert load_enrollment_state(cfg.key_dir) is None
    assert list(cfg.key_dir.glob("enrollment.json.disconnected-*"))        # kept, renamed
    assert _post(base, "/api/coriqo/disconnect", base)[0] == 409          # nothing left to disconnect
    assert "Sign in to Coriqo" in _get(base + "/coriqo/connect")[2]


def test_no_disconnect_when_it_manages_the_connection(tmp_path, coriqo, monkeypatch):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    monkeypatch.setenv("BYOAI_CORIQO_LINK_WORKSPACES", "coriqo_msp_usa")
    _, q = _start(base)
    assert "Connected" in _get(f"{base}/coriqo/callback?code=goodcode&state={q['state']}")[2]
    page = _get(base + "/coriqo/connect")[2]
    assert "managed by" in page and "Disconnect from Coriqo" not in page
    code, body = _post(base, "/api/coriqo/disconnect", base)
    assert code == 403 and "managed" in body["error"]
    assert load_enrollment_state(cfg.key_dir) is not None


def test_a_damaged_enrolment_can_still_be_disconnected(tmp_path, coriqo):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    (cfg.key_dir / "enrollment.json").write_text("{not json")
    code, body = _post(base, "/api/coriqo/disconnect", base)
    assert code == 200 and body["disconnected"] == ""
    assert not (cfg.key_dir / "enrollment.json").exists()


def test_a_saved_address_must_be_on_the_allowed_hosts(tmp_path, coriqo, monkeypatch):
    monkeypatch.delenv("BYOAI_CORIQO_URL")
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS", "app.coriqo.io")
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    req = urllib.request.Request(base + "/api/coriqo/address", method="POST",
                                 data=json.dumps({"url": "https://other.test"}).encode(),
                                 headers={"Content-Type": "application/json", "Origin": base})
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=10)
    assert e.value.code == 400 and sc.saved_address(cfg.key_dir.parent) is None


def test_windows_registry_enrolment_counts_as_managed(tmp_path, monkeypatch):
    import byoai.integrations.shield as sh
    from byoai.integrations import shield_enrol
    monkeypatch.setattr(shield_enrol, "_read_registry", lambda: {"EnrolToken": "x"})
    assert sh.coriqo_managed_reason(make_cfg(tmp_path)) == "your organisation's device management"


def _skip(base, on, origin=None):
    req = urllib.request.Request(base + "/api/coriqo/skip", method="POST",
                                 data=json.dumps({"on": on}).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Origin": base if origin is None else origin})
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_skip_for_now_leaves_shield_working_and_stops_the_asking(tmp_path, coriqo):
    """The person carries on without Coriqo: nothing is sent, nothing is enrolled, and the
    page and the menu bar app go quiet instead of pressing them to connect."""
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    page = _get(base + "/coriqo/connect")[2]
    assert "Skip for now" in page and "Sign in to Coriqo" in page

    assert _skip(base, True) == (200, {"skipped": True})
    assert sc.skipped_at(cfg.key_dir.parent) is not None
    assert load_enrollment_state(cfg.key_dir) is None          # nothing was enrolled
    assert json.loads(_get(base + "/api/coriqo")[2])["skipped"] is True

    page = _get(base + "/coriqo/connect")[2]
    assert "Not signed in. Shield works fully without it." in page
    assert "You can close this tab." in page
    assert "Skip for now" not in page                           # nothing left to skip
    assert "Sign in to Coriqo" in page                          # the way back stays

    # Pressing Sign in is the newer choice, so the skip is forgotten even if it goes no further.
    _start(base)
    assert sc.skipped_at(cfg.key_dir.parent) is None
    assert json.loads(_get(base + "/api/coriqo")[2])["skipped"] is False
    assert "Skip for now" in _get(base + "/coriqo/connect")[2]


def test_a_skip_keeps_the_saved_address_and_only_shields_own_page_can_set_it(tmp_path, coriqo, monkeypatch):
    """The address and the skip share one file: saving or clearing either leaves the other."""
    monkeypatch.delenv("BYOAI_CORIQO_URL")
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    data = cfg.key_dir.parent
    assert _skip(base, True, origin="https://evil.test")[0] == 403   # not from another site
    assert sc.skipped_at(data) is None

    sc.save_address(data, coriqo.base)
    assert _skip(base, True) == (200, {"skipped": True})
    assert sc.saved_address(data) == coriqo.base                     # the skip kept the address
    sc.save_address(data, "")                                        # back to the default
    assert sc.saved_address(data) is None and sc.skipped_at(data) is not None

    assert _skip(base, False) == (200, {"skipped": False})            # and the skip can be undone
    assert sc.skipped_at(data) is None
    assert not sc.settings_path(data).exists()                        # nothing left to remember
    for bad in ("yes", 1, None):
        req = urllib.request.Request(base + "/api/coriqo/skip", method="POST",
                                     data=json.dumps({"on": bad}).encode(),
                                     headers={"Content-Type": "application/json", "Origin": base})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        assert e.value.code == 400, bad


def test_a_connected_computer_never_shows_the_skip(tmp_path, coriqo):
    """Connected wins over a skip left from before: the page still offers Disconnect."""
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    assert _skip(base, True)[0] == 200
    _connect(base)
    page = _get(base + "/coriqo/connect")[2]
    assert "Skip for now" not in page and "You can close this tab." not in page
    assert "Disconnect from Coriqo" in page
    assert json.loads(_get(base + "/api/coriqo")[2])["connected"] is True


@pytest.mark.parametrize("status, answer, says", [
    (409, {"detail": "This computer is already linked."}, "This computer is already linked."),
    (409, {}, "already linked in that workspace"),
    (402, {"detail": {"limit": 3}}, "device limit is reached (3)"),
])
def test_a_refused_link_says_what_coriqo_said(status, answer, says):
    """A 409 is a conflict (usually already linked), not a plan limit: Shield shows Coriqo's reason."""
    def http(method, url, headers, body):
        return (200, {"nonce": "n"}) if url.endswith("/nonce") else (status, answer)
    c = sc.Connector(http=http, prove=lambda n, t: ("pk", "sig"), enrol=lambda b, t: {})
    with pytest.raises(sc.ConnectError) as e:
        c._finish("https://coriqo.test", "tok", "acme")
    assert says in str(e.value)
    assert ("device limit" in str(e.value)) == (status == 402)

"""A Coriqo address the extension may not link to yet waits for a person at this computer (shield_link_hosts)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest
from tests.integrations.test_shield import _paired_secret, _serve, make_cfg

from byoai.integrations import shield_link_hosts as LH
from byoai.integrations.shield import link_host_problem

EXT = "chrome-extension://jbbongpiablbbmfflcaafjbeejeododc"
JSON = {"Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS", raising=False)
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS_LOCKED", raising=False)


def _call(base, path, body=None, headers=None, method=None):
    req = urllib.request.Request(base + path, method=method or ("POST" if body is not None else "GET"),
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={**JSON, **(headers or {})})
    try:
        r = urllib.request.urlopen(req, timeout=5)
        return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# ---- the store ----------------------------------------------------------------------------------
def test_request_is_one_per_host_and_allow_adds_it(tmp_path):
    st, new = LH.request(tmp_path, "https://coriqo.example", "acme_usa")
    assert st == {"state": "pending", "host": "coriqo.example"} and new
    assert LH.request(tmp_path, "https://coriqo.example/x", "other")[1] is False  # one per host
    assert [e["host"] for e in LH.pending(tmp_path)] == ["coriqo.example"]
    assert LH.pending(tmp_path)[0]["workspace"] == "acme_usa"
    assert link_host_problem("https://coriqo.example", {}, key_dir=tmp_path) is not None
    assert LH.allow(tmp_path, "coriqo.example", by="test")
    assert LH.pending(tmp_path) == []
    assert LH.state(tmp_path, "https://coriqo.example", {})["state"] == "allowed"
    assert link_host_problem("https://coriqo.example", {}, key_dir=tmp_path) is None
    assert link_host_problem("https://coriqo.example:8443", {}, key_dir=tmp_path) is not None  # other port
    log = [json.loads(x) for x in LH.log_path(tmp_path).read_text().splitlines()]
    assert [x["event"] for x in log] == ["requested", "allowed"]


def test_deny_clears_the_request_and_says_denied(tmp_path):
    LH.request(tmp_path, "https://bad.example")
    assert LH.deny(tmp_path, "bad.example", by="test")
    assert LH.pending(tmp_path) == []
    assert LH.state(tmp_path, "https://bad.example", {})["state"] == "denied"
    assert LH.request(tmp_path, "https://bad.example")[1] is False  # stays denied, no new prompt
    assert not LH.allow(tmp_path, "bad.example", by="test")  # only a waiting host can be allowed
    assert "denied" in LH.log_path(tmp_path).read_text()


def test_requests_expire_after_a_day_and_are_bounded(tmp_path):
    LH.request(tmp_path, "https://old.example", now=1_000)
    assert LH.pending(tmp_path, now=1_000 + LH.PENDING_TTL_S - 1)
    assert LH.pending(tmp_path, now=1_000 + LH.PENDING_TTL_S + 1) == []


def test_a_full_list_refuses_new_requests_and_keeps_the_waiting_ones(tmp_path):
    for i in range(LH.MAX_PENDING):
        assert LH.request(tmp_path, f"https://h{i}.example")[1]
    st, new = LH.request(tmp_path, "https://late.example")
    assert not new and st == {"state": "refused", "host": "late.example", "error": "too many pending requests"}
    hosts = [e["host"] for e in LH.pending(tmp_path)]
    assert len(hosts) == LH.MAX_PENDING and hosts[0] == "h0.example" and "late.example" not in hosts


def test_new_hosts_are_rate_limited_per_hour(tmp_path):
    for i in range(LH.MAX_NEW_PER_HOUR):
        LH.request(tmp_path, f"https://r{i}.example", now=10_000)
        if i % LH.MAX_PENDING == LH.MAX_PENDING - 1:  # clear the list so only the hourly cap applies
            LH.atomic_write_private(LH.pending_path(tmp_path), "[]")
    assert LH.request(tmp_path, "https://more.example", now=10_000)[0]["state"] == "refused"
    assert LH.request(tmp_path, "https://more.example", now=10_000 + LH.RATE_WINDOW_S)[1]  # window passed
    assert len(json.loads(LH.rate_path(tmp_path).read_text())) == 1


def test_audit_log_is_private_and_rotates(tmp_path, monkeypatch):
    import stat
    monkeypatch.setattr(LH, "LOG_MAX_BYTES", 200)
    for i in range(6):
        LH._audit(tmp_path, "requested", f"h{i}.example")
    path = LH.log_path(tmp_path)
    old = path.with_name(path.name + ".1")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert old.exists() and path.stat().st_size < 200 + 100
    assert not path.with_name(path.name + ".2").exists()


def test_only_https_or_local_http_can_wait(tmp_path):
    for bad in ("http://coriqo.example", "ftp://x", "https://u:p@x.example", ""):
        assert LH.request(tmp_path, bad)[0]["state"] == "invalid"
    assert LH.pending(tmp_path) == []


def test_a_managed_computer_has_no_local_allow(tmp_path):
    env = {"BYOAI_CORIQO_LINK_HOSTS": "corp.example"}
    LH.request(tmp_path, "https://other.example")  # waited before IT took over
    assert LH.allow(tmp_path, "other.example", by="test", env=env) is False
    # a file entry from before is not honoured while IT owns the list
    LH.atomic_write_private(LH.allowed_path(tmp_path), json.dumps(["other.example"]))
    assert not LH.is_allowed(tmp_path, "other.example", env)
    assert LH.state(tmp_path, "https://other.example", env) == {"state": "managed", "host": "other.example",
                                                               "setting": "BYOAI_CORIQO_LINK_HOSTS"}
    assert LH.managed({"BYOAI_CORIQO_LINK_HOSTS_LOCKED": "1"})
    assert LH.is_allowed(tmp_path, "corp.example", env)


def test_cli_allows_and_is_off_when_managed(tmp_path, monkeypatch, capsys):
    LH.request(tmp_path, "https://coriqo.example")
    assert LH.run_cli([], tmp_path) == 0 and "coriqo.example" in capsys.readouterr().out
    assert LH.run_cli(["allow", "coriqo.example"], tmp_path) == 0
    assert LH.is_allowed(tmp_path, "coriqo.example", {})
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS_LOCKED", "1")
    assert LH.run_cli(["allow", "x.example"], tmp_path) == 1


def test_prompt_answer_allows_once(tmp_path):
    import threading
    done = threading.Event()

    def prompt(host, ws):
        done.set()
        return "allow"
    LH.request(tmp_path, "https://coriqo.example")
    LH.notify(tmp_path, prompt=prompt)
    assert done.wait(5)
    for _ in range(50):
        if LH.is_allowed(tmp_path, "coriqo.example", {}):
            break
        import time
        time.sleep(0.05)
    assert LH.is_allowed(tmp_path, "coriqo.example", {})


def test_requests_queue_behind_an_open_dialog_oldest_first(tmp_path):
    import threading
    shown, release = [], threading.Event()

    def prompt(host, ws):
        shown.append(host)
        if host == "a.example":
            release.wait(5)
        return None  # closed without a choice: shown, nothing decided
    LH.request(tmp_path, "https://a.example")
    t = threading.Thread(target=LH.notify, args=(tmp_path, prompt, True))
    t.start()
    for _ in range(100):
        if shown:
            break
        import time
        time.sleep(0.02)
    LH.request(tmp_path, "https://b.example")
    LH.request(tmp_path, "https://c.example")
    LH.notify(tmp_path, prompt=prompt, wait=True)  # a dialog is open: queued, nothing shown now
    assert shown == ["a.example"]
    release.set()
    t.join(5)
    assert shown == ["a.example", "b.example", "c.example"]


def test_marked_prompted_only_once_shown_and_a_repeat_request_prompts(tmp_path):
    LH.request(tmp_path, "https://a.example")
    LH.notify(tmp_path, prompt=lambda h, w: LH.UNSHOWN, wait=True)
    assert LH._next_unprompted(tmp_path)["host"] == "a.example"  # never on screen: still unprompted
    shown = []
    LH.notify(tmp_path, prompt=lambda h, w: shown.append(h), wait=True)  # e.g. on a repeat request
    assert shown == ["a.example"] and LH._next_unprompted(tmp_path) is None
    LH.notify(tmp_path, prompt=lambda h, w: shown.append(h), wait=True)
    assert shown == ["a.example"]  # shown once


def test_a_repeat_request_reaches_the_dialog(tmp_path, monkeypatch):
    import threading
    shown, done = [], threading.Event()
    monkeypatch.setattr(LH, "prompt_available", lambda: True)
    monkeypatch.setattr(LH, "show_prompt", lambda h, w: shown.append(h) or done.set())
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    LH.request(cfg.key_dir, "https://coriqo.example")  # recorded while no dialog could run
    code, _ = _call(base, "/api/coriqo/link", {"base_url": "https://coriqo.example", "token": "t"}, _ext(base))
    assert code == 202 and done.wait(5) and shown == ["coriqo.example"]


# ---- the server ---------------------------------------------------------------------------------
def _ext(base):
    return {"Origin": EXT, "X-Shield-Pair": _paired_secret(base, EXT)}


def test_link_to_an_unlisted_host_waits_instead_of_failing(tmp_path):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    code, body = _call(base, "/api/coriqo/proof", {"base_url": "https://coriqo.example", "nonce": "okokokokok",
                                                   "tenant_slug": "acme_usa"}, _ext(base))
    assert code == 202 and body == {"state": "pending", "host": "coriqo.example"}
    code, body = _call(base, "/api/coriqo/link", {"base_url": "https://coriqo.example", "token": "t"}, _ext(base))
    assert code == 202 and body["state"] == "pending"
    assert [e["host"] for e in LH.pending(cfg.key_dir)] == ["coriqo.example"]
    code, body = _call(base, "/api/coriqo/link-host", {"base_url": "https://coriqo.example"}, _ext(base))
    assert code == 200 and body["state"] == "pending"
    # the state is only for the paired extension
    assert _call(base, "/api/coriqo/link-host", {"base_url": "https://coriqo.example"}, {"Origin": EXT})[0] == 403


def test_managed_refusal_names_the_setting(tmp_path, monkeypatch):
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS", "corp.example")
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    code, body = _call(base, "/api/coriqo/link", {"base_url": "https://coriqo.example", "token": "t"}, _ext(base))
    assert code == 403 and body["state"] == "managed" and body["setting"] == "BYOAI_CORIQO_LINK_HOSTS"
    assert LH.pending(cfg.key_dir) == []


def test_allow_needs_the_console_secret_and_never_an_extension(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(LH, "prompt_available", lambda: True)
    monkeypatch.setattr(LH, "show_prompt", lambda h, w: asked.append(h) or "allow")
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    LH.request(cfg.key_dir, "https://coriqo.example")
    secret = LH.console_secret()
    body = {"host": "coriqo.example", "decision": "allow"}
    page = {"Origin": base}
    full = {"X-Shield-Console": secret, "Cookie": f"shield_console={secret}"}
    tries = [
        {**page},                                                         # no secret
        {**page, "X-Shield-Console": secret},                             # header without the cookie
        {**page, "Cookie": f"shield_console={secret}"},                   # cookie without the header
        {**page, "X-Shield-Console": "x" * 43, "Cookie": "shield_console=" + "x" * 43},
        {"Origin": EXT, **full, "X-Shield-Pair": _paired_secret(base, EXT)},  # the extension, even with the secret
        {"Origin": "https://evil.example", **full},                       # another site
        {**full},                                                         # no Origin
        {"Origin": base.replace("127.0.0.1", "localhost"), **full},       # Origin not equal to Host
        {"Origin": base, "Host": "evil.example:80", **full},              # Host not this computer
    ]
    for h in tries:
        code, _ = _call(base, "/api/coriqo/link-hosts/decide", body, h)
        assert code == 403, h
    assert asked == [] and not LH.is_allowed(cfg.key_dir, "coriqo.example", {})
    code, out = _call(base, "/api/coriqo/link-hosts/decide", body, {**page, **full})
    assert code == 200 and out["allowed"] == ["coriqo.example"] and out["pending"] == []
    assert asked == ["coriqo.example"] and LH.is_allowed(cfg.key_dir, "coriqo.example", {})


@pytest.mark.parametrize("answer", ["deny", None])
def test_console_allow_needs_the_dialog_confirmed(tmp_path, monkeypatch, answer):
    monkeypatch.setattr(LH, "prompt_available", lambda: True)
    monkeypatch.setattr(LH, "show_prompt", lambda h, w: answer)
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    LH.request(cfg.key_dir, "https://coriqo.example")
    secret = LH.console_secret()
    code, out = _call(base, "/api/coriqo/link-hosts/decide", {"host": "coriqo.example", "decision": "allow"},
                      {"Origin": base, "X-Shield-Console": secret, "Cookie": f"shield_console={secret}"})
    assert code == 403 and "not confirmed" in out["error"]
    assert not LH.is_allowed(cfg.key_dir, "coriqo.example", {})


def test_console_allow_without_a_dialog_points_to_the_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("BYOAI_SHIELD_NO_LINK_PROMPT", "1")
    monkeypatch.setattr(LH, "show_prompt", lambda h, w: "allow")  # never reached
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    LH.request(cfg.key_dir, "https://coriqo.example")
    secret = LH.console_secret()
    code, out = _call(base, "/api/coriqo/link-hosts/decide", {"host": "coriqo.example", "decision": "allow"},
                      {"Origin": base, "X-Shield-Console": secret, "Cookie": f"shield_console={secret}"})
    assert code == 409 and "byoai-shield link-host allow coriqo.example" in out["error"]
    assert not LH.is_allowed(cfg.key_dir, "coriqo.example", {})


def test_console_page_carries_the_secret_only_on_a_navigation(tmp_path, monkeypatch):
    from byoai.agent_context_cache import console
    index = tmp_path / "index.html"
    index.write_text("<html><head><title>x</title></head></html>")
    monkeypatch.setattr(console, "INDEX_FILE", index)
    monkeypatch.setattr(console, "assets_available", lambda: True)
    monkeypatch.setattr(console, "resolve_asset", lambda rel: None)
    base = _serve(make_cfg(tmp_path))

    def get(headers):
        r = urllib.request.urlopen(urllib.request.Request(base + "/shield", headers=headers), timeout=5)
        return r.read().decode(), r.headers.get("Set-Cookie")
    html, cookie = get({})
    assert "shield-console" not in html and cookie is None                       # a fetch
    html, cookie = get({"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "none"})
    assert "shield-console" not in html
    html, cookie = get({"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site"})
    assert "shield-console" not in html                                          # a link from another site
    html, cookie = get({"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none"})
    assert LH.console_secret() in html and "HttpOnly" in cookie and "SameSite=Strict" in cookie


def _enrol_on_disk(cfg, workspace="acme_usa"):
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    (cfg.key_dir / "enrollment.json").write_text(json.dumps({
        "device_id": "dev-123", "coriqo_base_url": "https://coriqo.example", "enrolled_at": "2026-12-01T00:00:00Z",
        "tenant_slug": workspace, "policy_key": {"key_id": "k1", "public_key": "ab" * 32}}))


def test_link_host_says_whether_this_computer_is_enrolled_and_nothing_secret(tmp_path):
    cfg = make_cfg(tmp_path)
    base = _serve(cfg)
    code, body = _call(base, "/api/coriqo/link-host", {"base_url": ""}, _ext(base))
    assert code == 200 and body["enrolled"] is None
    _enrol_on_disk(cfg)
    code, body = _call(base, "/api/coriqo/link-host", {"base_url": ""}, _ext(base))
    assert code == 200 and body["enrolled"] == {"workspace": "acme_usa", "device_id": "dev-123"}
    assert "coriqo.example" not in json.dumps(body["enrolled"]) and "policy_key" not in json.dumps(body)
    # an unreadable enrolment still counts as enrolled, with no names
    (cfg.key_dir / "enrollment.json").write_text("{")
    assert _call(base, "/api/coriqo/link-host", {"base_url": ""}, _ext(base))[1]["enrolled"] == {"workspace": None, "device_id": None}
    # only for the paired extension
    assert _call(base, "/api/coriqo/link-host", {"base_url": ""}, {"Origin": EXT})[0] == 403


def test_link_on_an_enrolled_computer_answers_with_the_enrolment(tmp_path, monkeypatch):
    monkeypatch.setenv("BYOAI_CORIQO_LINK_HOSTS", "coriqo.example")
    cfg = make_cfg(tmp_path)
    _enrol_on_disk(cfg)
    base = _serve(cfg)
    code, body = _call(base, "/api/coriqo/link", {"base_url": "https://coriqo.example", "token": "t"}, _ext(base))
    assert code == 409 and body["state"] == "enrolled"
    assert body["enrolled"] == {"workspace": "acme_usa", "device_id": "dev-123"}

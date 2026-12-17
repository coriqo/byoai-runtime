"""Who can move a connected computer, and who can frame Shield's pages."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest
from tests.integrations.test_shield import _serve, make_cfg

from byoai.integrations import shield, shield_enrol


@pytest.fixture(autouse=True)
def _no_setting(monkeypatch):
    monkeypatch.setattr(shield_enrol, "read_account_requirement", lambda **_: shield_enrol.AccountRequirement())
    monkeypatch.delenv("BYOAI_CORIQO_LINK_HOSTS", raising=False)


def _enrolled(cfg, url):
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    (cfg.key_dir / "enrollment.json").write_text(json.dumps({
        "device_id": "d1", "coriqo_base_url": url, "enrolled_at": "2026-12-16T00:00:00Z", "tenant_slug": "acme"}))


def test_a_connected_computer_is_not_moved_to_another_server(tmp_path):
    cfg = make_cfg(tmp_path)
    _enrolled(cfg, "https://app.coriqo.io")
    before = (cfg.key_dir / "enrollment.json").read_text()
    base = _serve(cfg)
    req = urllib.request.Request(base + "/api/coriqo/enrol", method="POST", headers={
        "Content-Type": "application/json", "Origin": base},
        data=json.dumps({"base_url": "https://other.example", "token": "x"}).encode())
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=5)
    assert e.value.code == 403 and b"another address" in e.value.read()
    assert (cfg.key_dir / "enrollment.json").read_text() == before


def test_where_a_computer_may_be_enrolled(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    ask = shield.enrol_move_problem
    assert ask(cfg, "https://any.example") is None  # not connected yet
    _enrolled(cfg, "https://app.coriqo.io")
    assert ask(cfg, "https://APP.coriqo.io:443/") is None  # a new token for the same server
    for url in ("http://app.coriqo.io", "https://app.coriqo.io:8443", "https://app.coriqo.io.evil.example", "", "x"):
        assert ask(cfg, url), url
    (cfg.key_dir / "enrollment.json").unlink()
    monkeypatch.setattr(shield_enrol, "read_account_requirement",
                        lambda **_: shield_enrol.AccountRequirement(True, "https://shield.acme.example"))
    assert "requires" in ask(cfg, "https://app.coriqo.io") and ask(cfg, "https://shield.acme.example") is None


@pytest.mark.parametrize("path", ["/shield", "/coriqo/connect", "/api/policy"])
def test_no_page_can_frame_shield(tmp_path, path):
    base = _serve(make_cfg(tmp_path))
    try:
        res = urllib.request.urlopen(urllib.request.Request(base + path, headers={"Accept": "text/html"}), timeout=5)
    except urllib.error.HTTPError as e:
        res = e
    assert res.headers.get_all("X-Frame-Options") == ["DENY"]
    assert res.headers.get_all("X-Content-Type-Options") == ["nosniff"]
    assert "frame-ancestors 'none'" in " ".join(res.headers.get_all("Content-Security-Policy"))


@pytest.mark.parametrize("length", ["-1", "99999999999", "x"])
def test_a_bad_length_is_answered_not_waited_for(tmp_path, length):
    import socket
    from urllib.parse import urlsplit
    base = _serve(make_cfg(tmp_path))
    with socket.create_connection(("127.0.0.1", urlsplit(base).port), timeout=3) as s:
        s.sendall((f"POST /api/policy HTTP/1.1\r\nHost: {urlsplit(base).netloc}\r\nOrigin: {base}\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n").encode())
        assert b" 400 " in s.recv(300).splitlines()[0]


def test_a_new_token_renews_the_connection_but_cannot_change_workspace(tmp_path, monkeypatch):
    from byoai.integrations.shield_publish import Publisher
    cfg = make_cfg(tmp_path)
    _enrolled(cfg, "https://app.coriqo.io")
    asked = []
    monkeypatch.setattr(Publisher, "enrol", lambda self, url, token, **kw: asked.append(kw["allowed_tenants"]) or {})
    base = _serve(cfg)
    req = urllib.request.Request(base + "/api/coriqo/enrol", method="POST", headers={
        "Content-Type": "application/json", "Origin": base},
        data=json.dumps({"base_url": "https://app.coriqo.io", "token": "x"}).encode())
    assert urllib.request.urlopen(req, timeout=5).status == 200
    assert asked == [["acme"]]


@pytest.mark.parametrize(("token", "ok"), [
    ("cik_live_acme.s", True), ("cik_key_acme.s", True), ("cik_key_other.s", False), ("junk", False)])
def test_both_kinds_of_token_can_renew_the_same_workspace(tmp_path, monkeypatch, token, ok):
    from byoai.integrations import shield_publish as pub
    monkeypatch.delenv("BYOAI_CORIQO_LINK_WORKSPACES", raising=False)
    cfg = make_cfg(tmp_path)
    _enrolled(cfg, "https://app.coriqo.io")
    monkeypatch.setattr(pub, "enroll", lambda **_: None)
    p = pub.Publisher(shield.Feed(cfg).seals, cfg.key_dir, cfg.key_dir.parent)
    if ok:
        p.enrol("https://app.coriqo.io", token, allowed_tenants=["acme"])
    else:
        with pytest.raises(pub.WorkspacePinError, match="disconnect it first"):
            p.enrol("https://app.coriqo.io", token, allowed_tenants=["acme"])


def test_a_managed_connection_that_names_no_workspace_is_not_renewed_from_the_page(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    _enrolled(cfg, "https://app.coriqo.io")
    f = cfg.key_dir / "enrollment.json"
    f.write_text(json.dumps({k: v for k, v in json.loads(f.read_text()).items() if k != "tenant_slug"}))
    assert shield.enrol_move_problem(cfg, "https://app.coriqo.io") is None
    monkeypatch.setattr(shield, "coriqo_managed_reason", lambda _: "a policy")
    assert "IT team" in shield.enrol_move_problem(cfg, "https://app.coriqo.io")


def test_the_local_secret_is_whole_for_everyone_who_asks_at_once(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    for i in range(40):
        path = tmp_path / str(i) / "hook.key"
        with ThreadPoolExecutor(8) as pool:
            keys = set(pool.map(lambda _, p=path: shield._local_secret(p), range(8)))
        assert len(keys) == 1 and len(keys.pop()) == 32
        assert [x.name for x in path.parent.iterdir()] == ["hook.key"]
    path.write_bytes(b"")  # left by a crash
    assert len(shield._local_secret(path)) == 32

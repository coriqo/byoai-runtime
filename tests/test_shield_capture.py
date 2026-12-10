"""The Windows capture pieces: which hosts the proxy decrypts, and the
apply/restore of this user's proxy settings (with a fake registry)."""
from __future__ import annotations

import json
import re

import pytest

from byoai.integrations import shield, shield_capture, shield_winproxy
from byoai.integrations.shield_proxy import HOSTS, NOT_COVERED


def _matches(host: str) -> bool:
    return any(re.search(rx, host) for rx in shield_capture.allow_hosts())


@pytest.mark.parametrize("host", ["api.anthropic.com", "api.anthropic.com:443", "claude.ai",
                                  "chatgpt.com", "api.openai.com", "x.openai.azure.com"])
def test_ai_hosts_are_decrypted(host):
    assert _matches(host)


@pytest.mark.parametrize("host", ["example.com", "evil-anthropic.com", "anthropic.com.attacker.net",
                                  "a.b.openai.azure.com", "api2.cursor.sh", "mail.google.com"])
def test_other_hosts_are_tunnelled(host):
    assert not _matches(host)


def test_one_regex_per_host_entry_and_none_for_not_covered():
    rx = shield_capture.allow_hosts()
    assert len(rx) == len(HOSTS)
    for h in NOT_COVERED:
        assert not _matches(h["host"].lstrip("*."))


class FakeBackend:
    def __init__(self, proxy=None, env=None):
        self.proxy = dict(proxy or {})
        self.env = dict(env or {})
        self.notified = 0
        self.kinds = {}                 # (where, name) -> registry type; "sz" by default

    def get_proxy(self, n): return self.proxy.get(n)
    def set_proxy(self, n, v): self._set("proxy", n, v)
    def get_env(self, n): return self.env.get(n)
    def set_env(self, n, v): self._set("env", n, v)
    def notify(self): self.notified += 1

    def _set(self, where, n, v, kind="sz"):
        self._put(getattr(self, where), n, v)
        self.kinds[(where, n)] = kind

    def snapshot(self, where, n):
        d = getattr(self, where)
        return [d[n], self.kinds.get((where, n), "sz")] if n in d else None

    def put_back(self, where, n, snap):
        self._set(where, n, *(snap or [None]))

    @staticmethod
    def _put(d, n, v):
        if v is None:
            d.pop(n, None)
        else:
            d[n] = v


def test_apply_then_restore_puts_everything_back(tmp_path):
    before_proxy = {"ProxyEnable": 0, "ProxyServer": "corp:3128"}
    before_env = {"NO_PROXY": "corp.local"}
    b = FakeBackend(before_proxy, before_env)
    saved = tmp_path / "saved.json"
    shield_winproxy.apply(port=8080, ca_pem=tmp_path / "ca.pem", backend=b, saved=saved)
    assert b.proxy["ProxyEnable"] == 1 and b.proxy["ProxyServer"] == "127.0.0.1:8080"
    assert b.env["HTTPS_PROXY"] == "http://127.0.0.1:8080"
    assert b.env["NODE_EXTRA_CA_CERTS"] == str(tmp_path / "ca.pem")
    assert shield_winproxy.restore(backend=b, saved=saved) is True
    assert b.proxy == before_proxy and b.env == before_env
    assert not saved.exists() and b.notified == 2


def test_restore_keeps_each_values_registry_type(tmp_path):
    # A corporate CA path stored as REG_EXPAND_SZ must come back expandable.
    b = FakeBackend(env={"NODE_EXTRA_CA_CERTS": r"%USERPROFILE%\corp-ca.pem"})
    b.kinds[("env", "NODE_EXTRA_CA_CERTS")] = "expand"
    saved = tmp_path / "saved.json"
    shield_winproxy.apply(port=8080, ca_pem=tmp_path / "ca.pem", backend=b, saved=saved)
    assert b.kinds[("env", "NODE_EXTRA_CA_CERTS")] == "sz"
    shield_winproxy.restore(backend=b, saved=saved)
    assert b.env["NODE_EXTRA_CA_CERTS"] == r"%USERPROFILE%\corp-ca.pem"
    assert b.kinds[("env", "NODE_EXTRA_CA_CERTS")] == "expand"


def test_second_apply_keeps_the_first_saved_values(tmp_path):
    b = FakeBackend({"ProxyEnable": 0})
    saved = tmp_path / "saved.json"
    shield_winproxy.apply(port=8080, ca_pem=tmp_path / "ca.pem", backend=b, saved=saved)
    shield_winproxy.apply(port=8080, ca_pem=tmp_path / "ca.pem", backend=b, saved=saved)  # after a crash
    assert json.loads(saved.read_text())["proxy"]["ProxyEnable"] == [0, "sz"]
    shield_winproxy.restore(backend=b, saved=saved)
    assert b.proxy == {"ProxyEnable": 0} and b.env == {}


def test_restore_without_saved_file_changes_nothing(tmp_path):
    b = FakeBackend({"ProxyEnable": 1})
    assert shield_winproxy.restore(backend=b, saved=tmp_path / "none.json") is False
    assert b.proxy == {"ProxyEnable": 1} and b.notified == 0


@pytest.mark.parametrize("server,want", [("127.0.0.1:8080", 8080),
                                         ("http=a:1;https=127.0.0.1:9090", 9090),
                                         ("", None)])
def test_read_system_proxy(server, want):
    b = FakeBackend({"ProxyEnable": 1, "ProxyServer": server})
    assert shield_winproxy.read_system_proxy(b) == (True, want)


def test_protection_state_uses_the_given_system_proxy(tmp_path, monkeypatch):
    cfg = shield.default_paths(tmp_path / "captures.jsonl")
    monkeypatch.setattr(shield, "read_proxy_alive", lambda _l: {"pid": 1, "port": 8080})
    off = shield.protection_state(cfg, system_proxy=lambda: (False, None))
    on = shield.protection_state(cfg, system_proxy=lambda: (True, 8080))
    assert "proxy_off" in off["reasons"] and "proxy_off" not in on["reasons"]


def test_retire_user_ca_destroys_only_the_key(tmp_path, monkeypatch):
    monkeypatch.setattr(shield_capture, "data_dir", lambda: tmp_path)
    d = tmp_path / "mitm"
    d.mkdir()
    for n in ("mitmproxy-ca.pem", "mitmproxy-ca.p12", "mitmproxy-ca-cert.pem"):
        (d / n).write_text("x")
    assert shield_capture.retire_user_ca()
    assert sorted(p.name for p in d.iterdir()) == ["mitmproxy-ca-cert.pem"]
    assert not shield_capture.retire_user_ca()

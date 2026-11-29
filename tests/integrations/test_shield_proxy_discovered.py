"""P2: an unknown host whose request looks like a model API call is reported once, with no body and no path."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("mitmproxy")

from byoai.integrations.shield_proxy import ShieldProxy  # noqa: E402

SECRET = "my card is 4242424242424242 and my key is AKIAABCDEFGHIJKLMNOP"


class _Req:
    def __init__(self, host, path, body, method="POST", ctype="application/json"):
        self.pretty_host = host
        self.path = path
        self.path_components = tuple(p for p in path.split("/") if p)
        self.pretty_url = f"https://{host}{path}"
        self.method = method
        self.headers = {"content-type": ctype}
        self.content = body.encode() if isinstance(body, str) else body
        self.raw_content = self.content

    def get_text(self, strict=False):
        return (self.content or b"").decode("utf-8", "replace")


class _Flow:
    def __init__(self, host, path, body, **kw):
        self.request = _Req(host, path, body, **kw)
        self.response = None
        self.metadata: dict = {}


@pytest.fixture
def proxy(tmp_path):
    return ShieldProxy(ledger=tmp_path / "captures.jsonl", policy_path=tmp_path / "policy.json")


def _rows(proxy):
    if not proxy.ledger.exists():
        return []
    return [json.loads(x) for x in proxy.ledger.read_text().splitlines()]


def _chat_body():
    return json.dumps({"model": "example-1", "messages": [{"role": "user", "content": SECRET}]})


def test_unknown_host_with_a_chat_shaped_request_is_reported_once(proxy):
    for _ in range(3):
        proxy.request(_Flow("api.example-ai.test", "/v1/secret-path/abc", _chat_body()))
    (row,) = _rows(proxy)
    assert row["kind"] == "desktop.ai.discovered"
    assert row["host"] == "api.example-ai.test" and row["shape"] == "chat_messages"
    assert row["model"] == "example-1" and row["v"] == 1 and isinstance(row["first_seen"], int)


def test_row_has_no_body_text_and_no_path(proxy):
    proxy.request(_Flow("api.example-ai.test", "/v1/secret-path/abc", _chat_body()))
    blob = json.dumps(_rows(proxy))
    assert "4242" not in blob and "AKIA" not in blob and "secret-path" not in blob and '"messages"' not in blob and "content" not in blob


def test_a_non_ai_request_is_not_reported(proxy):
    proxy.request(_Flow("support.example.test", "/api/messages", json.dumps({"messages": [{"text": "hi"}]})))
    proxy.request(_Flow("api.example-ai.test", "/v1/x", _chat_body(), method="GET"))
    assert _rows(proxy) == []


def test_the_remembered_set_is_bounded_and_a_flood_cannot_silence_new_hosts(proxy, monkeypatch):
    import byoai.integrations.shield_proxy as sp
    monkeypatch.setattr(sp, "_DISCOVERED_MAX", 2)
    for i in range(5):
        proxy.request(_Flow(f"h{i}.example-ai.test", "/v1/x", _chat_body()))
    rows = _rows(proxy)
    assert len(proxy._discovered) == 2
    assert [r["host"] for r in rows if r["kind"] == "desktop.ai.discovered"] == [f"h{i}.example-ai.test" for i in range(5)]
    assert sum(r["kind"] == "desktop.ai.discovered.capped" for r in rows) == 1


def test_an_encoded_or_oversized_body_is_never_decoded(proxy):
    f = _Flow("api.example-ai.test", "/v1/x", _chat_body())
    f.request.headers["content-encoding"] = "gzip"
    proxy.request(f)
    proxy.request(f)
    assert [r["kind"] for r in _rows(proxy)] == ["desktop.ai.discovered.skipped"]  # once per run, no body
    assert _rows(proxy)[0]["reason"] == "encoded_body"
    big = _Flow("api.example-ai.test", "/v1/x", b"{" + b" " * (2 << 20) + b"}")
    proxy.request(big)
    assert [r["kind"] for r in _rows(proxy)] == ["desktop.ai.discovered.skipped"]


def test_a_lowercase_method_is_still_detected(proxy):
    proxy.request(_Flow("api.example-ai.test", "/v1/x", _chat_body(), method="post"))
    assert [r["kind"] for r in _rows(proxy)] == ["desktop.ai.discovered"]


def test_bad_flows_never_raise(proxy):
    f = _Flow("api.example-ai.test", "/v1/x", b"\xff\xfe not json")
    proxy.request(f)
    f2 = _Flow("api.example-ai.test", "/v1/x", None)
    proxy.request(f2)
    assert _rows(proxy) == []


def test_a_ledger_write_failure_never_raises_into_request(proxy, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(proxy, "_log", boom)
    proxy.request(_Flow("api.example-ai.test", "/v1/x", _chat_body()))


def test_discovery_mode_off_in_the_local_policy_silences_it(proxy):
    proxy.policy_path.write_text(json.dumps({"discovery_mode": "off"}))
    proxy.request(_Flow("api.example-ai.test", "/v1/x", _chat_body()))
    assert _rows(proxy) == []

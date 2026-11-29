"""Ordinary non-AI apps with AI-looking traffic must not be classified as AI.

Covers the model catalog (``Catalog.match``), the app catalog (``shield_apps_view.classify``),
the host table, the body-shape detector and the proxy's ``desktop.ai.discovered`` hook.
Positive controls keep every negative from passing vacuously.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("mitmproxy")

from byoai.integrations.shield_ai_shapes import detect_shape  # noqa: E402
from byoai.integrations.shield_apps_view import classify  # noqa: E402
from byoai.integrations.shield_proxy import (  # noqa: E402
    ShieldProxy,
    app_for_host,
    signature_fields,
)
from byoai.shield_signatures import load_app_catalog, load_catalog  # noqa: E402

BIG = "lorem ipsum dolor sit amet " * 8000  # ~200 KB of document text

# (id, host, path, body)
NON_AI = [
    ("slack-post", "slack.com", "/api/chat.postMessage",
     {"channel": "C024BE91L", "text": "standup in 5",
      "messages": [{"type": "message", "user": "U123", "text": "hi", "ts": "1700000000.000100"}]}),
    ("teams-post", "teams.microsoft.com", "/api/chatsvc/emea/v1/users/ME/conversations/19:x/messages",
     {"messages": [{"type": "Message", "content": "<p>hello</p>", "messagetype": "RichText/Html",
                    "from": "8:orgid:abc"}]}),
    ("intercom-widget", "api-iam.intercom.io", "/messenger/web/conversations/1/reply",
     {"messages": [{"role": "customer", "content": "where is my order"}], "app_id": "abc123"}),
    ("zendesk-widget", "example.zendesk.com", "/api/v2/requests",
     {"messages": [{"role": "end-user", "body": "refund please", "content": {"type": "text"}}],
      "prompt": 3}),
    ("graphql", "api.github.com", "/graphql",
     {"query": "query($n:Int){viewer{repositories(first:$n){nodes{name}}}}", "variables": {"n": 5},
      "operationName": None}),
    ("algolia-search", "ABCDEF-dsn.algolia.net", "/1/indexes/products/query",
     {"query": "running shoes", "model": "Air Zoom", "hitsPerPage": 20}),
    ("elastic-search", "search.example.test", "/products/_search",
     {"query": {"match": {"model": "WX-200"}}, "size": 10}),
    ("stripe-analytics", "r.stripe.com", "/b",
     {"events": [{"event": "prompt_shown", "prompt": "Add card?", "model": "checkout-v2"}]}),
    ("segment-track", "api.segment.io", "/v1/track",
     {"userId": "u1", "event": "Prompt Viewed", "properties": {"prompt": "upgrade", "model": "pro"}}),
    ("notion-autosave", "www.notion.so", "/api/v3/saveTransactionsFanout",
     {"transactions": [{"ops": [{"command": "set", "args": {"title": [[BIG]]}}]}]}),
    ("gdocs-autosave", "docs.google.com", "/document/d/abc/save",
     {"bundles": [{"commands": [{"ty": "is", "s": BIG}]}]}),
]

LOOKALIKES = [
    "openai.com.example.net", "api-openai.example.com", "claude.ai.example.org",
    "api.openai.com.evil.test", "evil-anthropic.com", "chatgpt.com.example.net",
]

OPENAI_CHAT = {"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}


class _Req:
    def __init__(self, host, path, body, method="POST"):
        self.pretty_host = host
        self.path = path
        self.path_components = tuple(p for p in path.split("/") if p)
        self.pretty_url = f"https://{host}{path}"
        self.method = method
        self.headers = {"content-type": "application/json"}
        self.content = json.dumps(body).encode()
        self.raw_content = self.content

    def get_text(self, strict=False):
        return self.content.decode("utf-8", "replace")


class _Flow:
    def __init__(self, host, path, body):
        self.request = _Req(host, path, body)
        self.response = None
        self.metadata: dict = {}


@pytest.fixture
def proxy(tmp_path):
    return ShieldProxy(ledger=tmp_path / "captures.jsonl", policy_path=tmp_path / "policy.json")


def _rows(p):
    return [json.loads(x) for x in p.ledger.read_text().splitlines()] if p.ledger.exists() else []


@pytest.mark.parametrize("name,host,path,body", NON_AI, ids=[c[0] for c in NON_AI])
def test_non_ai_traffic_is_not_classified_or_discovered(proxy, name, host, path, body):
    assert load_catalog().match(host, path, body).provider == "unknown"
    assert signature_fields(host, path, body) == {"provider": "unknown", "deployment": "unknown"}
    assert app_for_host(host) is None
    assert classify(load_app_catalog(), None, host) is None
    raw = json.dumps(body).encode()
    assert detect_shape("POST", "application/json", raw) is None
    proxy.request(_Flow(host, path, body))
    assert _rows(proxy) == []


@pytest.mark.parametrize("host", LOOKALIKES)
def test_lookalike_hosts_are_not_the_real_app(host):
    cat = load_catalog()
    assert cat.match(host, "/v1/chat/completions", OPENAI_CHAT).provider == "unknown"
    assert cat.match(host, "/v1/messages", OPENAI_CHAT).provider == "unknown"
    assert app_for_host(host) is None
    assert classify(load_app_catalog(), None, host) is None


@pytest.mark.parametrize("host", LOOKALIKES)
def test_lookalike_with_non_ai_body_is_silent(proxy, host):
    proxy.request(_Flow(host, "/v1/chat/completions", {"query": "x", "variables": {}}))
    assert _rows(proxy) == []


@pytest.mark.parametrize("host", LOOKALIKES)
def test_lookalike_with_ai_body_is_discovered_as_itself_never_as_the_real_app(proxy, host):
    proxy.request(_Flow(host, "/v1/chat/completions", OPENAI_CHAT))
    rows = _rows(proxy)
    assert [r["kind"] for r in rows] == ["desktop.ai.discovered"]
    assert rows[0]["host"] == host and "app" not in rows[0]


def test_candidate_ai_enabled_apps_never_rank_as_ai_native():
    cat = load_app_catalog()
    assert cat.error is None
    for host in ("intercom.com", "algolia.com", "elastic.co"):
        e = classify(cat, None, host)
        assert e is not None
        assert e.tier == "candidate" and e.nature == "ai-enabled" and e.confidence == "possible"
        assert not e.verified


@pytest.mark.parametrize("role", ["customer", "agent", "end-user", "bot", "visitor"])
def test_support_widget_roles_outside_the_chat_vocabulary_do_not_match(role):
    body = json.dumps({"messages": [{"role": role, "content": "hello"}]}).encode()
    assert detect_shape("POST", "application/json", body) is None


def test_positive_controls_real_openai_host():
    cat = load_catalog()
    m = cat.match("api.openai.com", "/v1/chat/completions", OPENAI_CHAT)
    assert m.provider == "openai" and m.model == "gpt-4o"
    assert signature_fields("api.openai.com", "/v1/chat/completions", OPENAI_CHAT)["provider"] == "openai"
    assert app_for_host("api.openai.com") == "chatgpt"
    assert classify(load_app_catalog(), None, "chatgpt.com") is not None
    assert cat.match("api.anthropic.com", "/v1/messages", {"model": "claude-x"}).provider == "anthropic"


def test_positive_controls_shape_detector_and_discovery_hook(proxy):
    found = detect_shape("POST", "application/json", json.dumps(OPENAI_CHAT).encode())
    assert found == {"shape": "chat_messages", "model": "gpt-4o"}
    proxy.request(_Flow("llm.internal-gateway.test", "/v1/chat/completions", OPENAI_CHAT))
    (row,) = [r for r in _rows(proxy) if r["kind"] == "desktop.ai.discovered"]
    assert row["host"] == "llm.internal-gateway.test" and row["shape"] == "chat_messages"

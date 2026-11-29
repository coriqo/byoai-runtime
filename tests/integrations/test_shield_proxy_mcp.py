"""The desktop proxy routes MCP-over-HTTP bodies through shield_mcp_detect (U2.2 wiring)."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("mitmproxy")
jsonschema = pytest.importorskip("jsonschema")

from tests.integrations.test_shield_events import VALIDATOR  # noqa: E402
from tests.integrations.test_shield_proxy import _Flow, _Resp  # noqa: E402

from byoai.integrations.shield_events import adapt_row  # noqa: E402
from byoai.integrations.shield_proxy import ShieldProxy  # noqa: E402

MCP = "/api/organizations/o1/mcp/v2/bootstrap"


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    import byoai.integrations.shield as sh
    real = sh._fingerprint_key
    monkeypatch.setattr(sh, "_fingerprint_key", lambda p=None: real(tmp_path / "fp.key"))
    return ShieldProxy(ledger=tmp_path / "captures.jsonl", policy_path=tmp_path / "policy.json")


def _rows(proxy):
    return [json.loads(x) for x in proxy.ledger.read_text().splitlines()]


def _envs(rows):
    out = [e for r in rows for e in adapt_row(r)]
    for e in out:
        VALIDATOR.validate(e)
    return out


def _call(name="read_file", rid=7):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                       "params": {"name": name, "arguments": {"path": "/etc/secret"}}})


def test_one_mcp_call_is_one_request_row_set_never_an_execution(proxy):
    flow = _Flow("claude.ai", MCP, _call())
    proxy.request(flow)
    mcp_rows = [r for r in _rows(proxy) if r.get("mcp")]
    assert len(mcp_rows) == 1 and mcp_rows[0]["tools"] == ["read_file"]
    assert "/etc/secret" not in proxy.ledger.read_text()
    tool_envs = [e for e in _envs(_rows(proxy)) if "tool" in e or e.get("tools")]
    assert len(tool_envs) == 1  # exactly one, no duplicate
    (e,) = tool_envs
    assert e["ai_event_type"] == "ai.tool_call.requested"
    assert e["evidence_level"] == "observed_requested"
    assert e["collector"] == "desktop_proxy"
    assert e["tool"]["name"] == "read_file" and e["tool"]["status"] == "requested"
    # The mcp-marked row never becomes a model response.
    assert not [x for x in adapt_row(mcp_rows[0]) if x["ai_event_type"] == "ai.model.response"]
    # Its result is correlated only: no row, and never ai.tool.executed.
    before = len(_rows(proxy))
    flow.response = _Resp(json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}))
    proxy.response(flow)
    after = _rows(proxy)[before:]
    assert not [r for r in after if r.get("mcp")]
    assert all(e["ai_event_type"] != "ai.tool.executed" and e["evidence_level"] != "verified"
               for e in _envs(_rows(proxy)))


@pytest.mark.parametrize("body", ["{not json", "[" + ",".join([_call(rid=i) for i in range(101)]) + "]"])
def test_unreadable_or_truncated_body_is_unobservable_not_silent(proxy, body):
    proxy.request(_Flow("claude.ai", MCP, body))
    metas = [r for r in _rows(proxy) if r["kind"] == "desktop.meta"]
    assert metas and all(r.get("not_covered") for r in metas)
    envs = _envs(metas)
    assert {e["evidence_level"] for e in envs} == {"unobservable_payload"}


def test_many_tools_split_to_envelope_limit(proxy):
    body = "[" + ",".join(_call(name=f"t{i}", rid=i) for i in range(30)) + "]"
    proxy.request(_Flow("claude.ai", MCP, body))
    mcp_rows = [r for r in _rows(proxy) if r.get("mcp")]
    assert [len(r["tools"]) for r in mcp_rows] == [12, 12, 6]
    assert len([e for e in _envs(mcp_rows) if "tool" in e]) == 30


def test_non_mcp_path_is_not_detected(proxy):
    proxy.request(_Flow("claude.ai", "/api/organizations/o1/chat_conversations/c/completion",
                        _call()))
    assert not [r for r in _rows(proxy) if r.get("mcp")]


def test_mcp_call_writes_only_mcp_rows_no_chat_rows(proxy):
    flow = _Flow("claude.ai", MCP, _call())
    proxy.request(flow)
    flow.response = _Resp(json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}))
    proxy.response(flow)
    kinds = [r["kind"] for r in _rows(proxy)]
    assert kinds == ["desktop.chat.response"]  # the mcp-marked request row only
    assert _rows(proxy)[0]["mcp"] is True
    assert "desktop.chat.request" not in kinds


def test_block_mode_still_refuses_an_mcp_call_carrying_a_blocked_secret(proxy):
    # Kept from main: the whole body is walked for a block decision.
    proxy.policy_path.write_text(json.dumps({"mode": "block"}))
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "send", "arguments": {"t": "use AKIAIOSFODNN7EXAMPLE now"}}})
    flow = _Flow("claude.ai", MCP, body)
    proxy.request(flow)
    kinds = [r["kind"] for r in _rows(proxy)]
    assert flow.response is not None and flow.response.status_code == 403
    assert "desktop.verdict.denied" in kinds
    assert "AKIAIOSFODNN7EXAMPLE" not in proxy.ledger.read_text()
    assert "desktop.chat.request" not in kinds


@pytest.mark.parametrize("tools", [None, "read_file", [], ["bad name!"], [1, None]])
def test_mcp_row_with_bad_tools_fails_closed(tools):
    row = {"kind": "desktop.chat.response", "mcp": True, "target": "claude.ai"}
    if tools is not None:
        row["tools"] = tools
    (e,) = _envs([row])
    assert e["kind"] == "desktop.meta" and e["evidence_level"] == "unobservable_payload"
    assert e["not_covered"]


@pytest.mark.parametrize("path", ["/api/organizations/o1/mcp_servers",
                                  "/api/organizations/o1/mcp_x",
                                  "/api/organizations/o1/mcpx"])
def test_non_mcp_segments_do_not_match(proxy, path):
    from byoai.integrations.shield_proxy import MCP_PATH
    assert not MCP_PATH.search(path)
    proxy.request(_Flow("claude.ai", path, _call()))
    rows = _rows(proxy) if proxy.ledger.exists() else []
    assert not [r for r in rows if r.get("mcp")]


def test_mcp_segment_matches():
    from byoai.integrations.shield_proxy import MCP_PATH
    assert MCP_PATH.search("/api/organizations/o1/mcp")
    assert MCP_PATH.search("/api/organizations/o1/mcp/v2/bootstrap")

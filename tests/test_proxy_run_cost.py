"""The proxy prices each response and counts it against the run's cost limit."""

from __future__ import annotations

import asyncio
import json
import math

import httpx
import pytest
from tests.test_proxy_mandate_enforcement import (  # noqa: F401 - fixtures
    client,
    post,
    seeded_gate,
    sse,
    stream_frames,
    tool_use_response,
    use_mock_upstream,
)

from byoai.agent_context_cache import main as acc_main
from byoai.recorder import pricing
from byoai.recorder.mandate import ProposedAction
from byoai.recorder.proxy_gate import clear_proxy_gates, register_proxy_gate

#: 200,000 output tokens at the test model's price is $10.
_DEAR = {"input_tokens": 0, "output_tokens": 200_000}


@pytest.fixture
def cost_limited(monkeypatch, tmp_path):
    monkeypatch.setenv("BYOAI_PROXY_ENFORCEMENT", "1")
    prices = tmp_path / "test-prices.json"
    prices.write_text(json.dumps({"claude-x": {"input": 10, "output": 50}}))
    monkeypatch.setenv(pricing.PRICE_TABLE_ENV, str(prices))
    clear_proxy_gates()
    gate = seeded_gate()
    gate.apply_snapshot({
        "mandate_version_id": "mv_2", "allowed_tools": ["search"], "status": "approved",
        "mandate_enforcement": "enforce", "max_staleness_s": 600, "max_run_cost_usd": 1.0,
    })
    register_proxy_gate(gate)
    yield gate
    clear_proxy_gates()


def test_cost_of_a_usage_block():
    usage = {
        "input_tokens": 1_000_000,
        "output_tokens": 1_000_000,
        "cache_read_input_tokens": 1_000_000,
        "cache_creation_input_tokens": 2_000_000,
        "cache_creation": {"ephemeral_1h_input_tokens": 1_000_000},
    }
    # 2 + 10 + 0.10 + 2.50 (5 minute write) + 4 (1 hour write)
    assert pricing.cost_usd("claude-sonnet-5-6", usage) == 18.6
    assert pricing.cost_usd("claude-sonnet-5-6-20260101", usage) == 18.6
    assert pricing.cost_usd("claude-sonnet-5-6", None) == 0.0
    fast = {"output_tokens": 1_000_000, "speed": "fast"}
    assert pricing.cost_usd("claude-opus-5-5", fast) == 40.0


def test_an_unlisted_model_has_no_price():
    assert math.isinf(pricing.cost_usd("who-knows", {"input_tokens": 1}))


def test_the_price_file_replaces_and_adds(tmp_path, monkeypatch):
    path = tmp_path / "prices.json"
    path.write_text(json.dumps({"local-model": {"input": 0, "output": 2, "cache_read": 0}}))
    monkeypatch.setenv(pricing.PRICE_TABLE_ENV, str(path))
    assert pricing.cost_usd("local-model", {"input_tokens": 9, "output_tokens": 1_000_000}) == 2.0


def test_collect_usage_keeps_the_unfinished_event():
    seen: dict = {}
    rest = acc_main._collect_usage(
        'data: {"message": {"usage": {"input_tokens": 3}}}\n\ndata: {"usa', seen)
    assert (seen, rest) == ({"input_tokens": 3}, 'data: {"usa')


def test_a_run_over_its_cost_limit_is_refused_without_integrator_code(client, cost_limited):  # noqa: F811
    reply = {**tool_use_response("search"), "usage": _DEAR}
    use_mock_upstream(lambda _r: httpx.Response(200, json=reply))

    assert post(client).json()["stop_reason"] == "tool_use"
    assert [b["type"] for b in post(client).json()["content"]] == ["text", "tool_result"]
    # Another run has its own total.
    assert post(client, session="sess-2").json()["stop_reason"] == "tool_use"


def test_without_an_operator_run_id_cost_stays_under_the_session_id(client, cost_limited, monkeypatch):  # noqa: F811
    monkeypatch.delenv("BYOAI_PROXY_RUN_ID", raising=False)
    use_mock_upstream(lambda _r: httpx.Response(
        200, json={**tool_use_response("search"), "usage": _DEAR}))

    post(client, session="a")
    assert post(client, session="b").json()["stop_reason"] == "tool_use"
    assert set(cost_limited._trajectory_costs) == {"hdr:a", "hdr:b"}


@pytest.mark.parametrize("stream", [False, True])
def test_an_operator_run_id_is_not_reset_by_the_caller(client, cost_limited, monkeypatch, stream):  # noqa: F811
    monkeypatch.setenv("BYOAI_PROXY_RUN_ID", "ops-1")
    if stream:
        frames = stream_frames("search")
        frames[-2] = sse("message_delta", {
            "type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": _DEAR})
        use_mock_upstream(lambda _r: httpx.Response(
            200, content=b"".join(frames), headers={"content-type": "text/event-stream"}))
    else:
        use_mock_upstream(lambda _r: httpx.Response(
            200, json={**tool_use_response("search"), "usage": _DEAR}))

    def called_tool(session: str) -> bool:
        reply = post(client, session=session, stream=stream)
        return '"type":"tool_use"' in reply.text.replace(" ", "")

    assert called_tool("a")
    # A new session id, and one spelled like the operator's, find the budget spent.
    assert not called_tool("b")
    assert not called_tool("ops-1")
    assert set(cost_limited._trajectory_costs) == {"ops-1"}


def test_an_unpriced_model_uses_up_the_operator_run(client, cost_limited, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BYOAI_PROXY_RUN_ID", "ops-1")
    monkeypatch.delenv(pricing.PRICE_TABLE_ENV)
    use_mock_upstream(lambda _r: httpx.Response(200, json=tool_use_response("search")))

    post(client, session="a")
    assert cost_limited._trajectory_costs == {"ops-1": math.inf}


def test_the_cost_run_id_is_limited_without_a_trajectory(cost_limited):
    cost_limited.record_actual_cost("ops-1", 5.0)

    assert not cost_limited.decide(ProposedAction(tool="search", cost_run_id="ops-1")).allowed
    assert cost_limited.decide(ProposedAction(tool="search")).allowed


def test_a_streamed_response_counts_against_the_run(client, cost_limited):  # noqa: F811
    frames = stream_frames("search")
    frames[-2] = sse("message_delta", {
        "type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": _DEAR})
    use_mock_upstream(lambda _r: httpx.Response(
        200, content=b"".join(frames), headers={"content-type": "text/event-stream"}))

    assert '"tool_use"' in post(client, stream=True).text
    assert '"type": "tool_use"' not in post(client, stream=True).text.replace('":"', '": "')


def test_an_unlisted_model_under_a_cost_limit_has_its_tool_calls_refused(client, cost_limited, monkeypatch):  # noqa: F811
    monkeypatch.delenv(pricing.PRICE_TABLE_ENV)
    use_mock_upstream(lambda _r: httpx.Response(200, json=tool_use_response("search")))

    assert [b["type"] for b in post(client).json()["content"]] == ["text", "tool_result"]


def _leave_after_first_chunk() -> None:
    """One streamed request whose client goes away at the first body chunk."""
    request = json.dumps({"model": "claude-x", "max_tokens": 100_000, "stream": True,
                          "messages": [{"role": "user", "content": "hi"}]}).encode()
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": "/v1/messages", "raw_path": b"/v1/messages",
        "query_string": b"", "root_path": "", "client": ("127.0.0.1", 1), "server": ("test", 80),
        "headers": [(b"content-type", b"application/json"), (b"x-api-key", b"test-key"),
                    (b"x-byoai-session-id", b"gone")],
    }

    async def receive():
        return {"type": "http.request", "body": request, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.body":
            raise OSError("client gone")

    with pytest.raises(Exception):  # noqa: B017 - ClientDisconnect, however wrapped
        asyncio.run(acc_main.app(scope, receive, send))


def test_a_client_that_disconnects_is_still_charged(client, cost_limited):  # noqa: F811
    start = sse("message_start", {"type": "message_start", "message": {
        "id": "msg_1", "usage": {"input_tokens": 1_000, "output_tokens": 1}}})
    use_mock_upstream(lambda _r: httpx.Response(
        200, content=start, headers={"content-type": "text/event-stream"}))

    _leave_after_first_chunk()

    # The reported prompt, plus all the output the request allowed.
    assert cost_limited._trajectory_costs["hdr:gone"] == pytest.approx(0.01 + 5.0)

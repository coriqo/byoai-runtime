"""The proxy prices each response and counts it against the run's cost limit."""

from __future__ import annotations

import json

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
from byoai.recorder.proxy_gate import clear_proxy_gates, register_proxy_gate

#: 200,000 output tokens at the unlisted-model rate is $10.
_DEAR = {"input_tokens": 0, "output_tokens": 200_000}


@pytest.fixture
def cost_limited(monkeypatch):
    monkeypatch.setenv("BYOAI_PROXY_ENFORCEMENT", "1")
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


def test_an_unlisted_model_is_charged_at_the_highest_rate():
    assert pricing.cost_usd("who-knows", {"input_tokens": 1_000_000}) == 10.0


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


def test_a_streamed_response_counts_against_the_run(client, cost_limited):  # noqa: F811
    frames = stream_frames("search")
    frames[-2] = sse("message_delta", {
        "type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": _DEAR})
    use_mock_upstream(lambda _r: httpx.Response(
        200, content=b"".join(frames), headers={"content-type": "text/event-stream"}))

    assert '"tool_use"' in post(client, stream=True).text
    assert '"type": "tool_use"' not in post(client, stream=True).text.replace('":"', '": "')

"""The mandate's payment map, on each path that decides a call."""

from __future__ import annotations

import pytest

from byoai.recorder.governed_tool import MandateDeniedError, governed_tool
from byoai.recorder.mandate import MandateGate, Reason
from byoai.recorder.proxy_gate import ProxyEnforcer

SNAPSHOT = {
    "max_transaction_usd": 1000,
    "payment_tools": {"send_money": {"amount": "value", "currency": "ccy"}},
    "required_fields": ["payment_tools"],
}


def _gate() -> MandateGate:
    async def source(etag):
        return None, etag

    gate = MandateGate(source, agent_id="a1")
    gate.apply_snapshot(SNAPSHOT)
    return gate


@pytest.mark.parametrize(
    ("arguments", "allowed"),
    [
        ({"value": 500, "ccy": "USD"}, True),
        ({"value": 5000, "ccy": "USD"}, False),
        ({"value": 5000, "ccy": "USD", "amount_usd": 1}, False),
        ({"value": 500, "ccy": "EUR"}, False),
        ({"value": 500}, False),
        ({"value": "5,000", "ccy": "USD"}, False),
        ({}, False),
    ],
)
def test_proxy_and_mcp_read_the_mapped_amount(arguments, allowed):
    # coriqo-mcp decides through the same ProxyEnforcer as the proxy.
    decision = ProxyEnforcer(_gate(), run_id=f"run-{sorted(arguments.items())}").decide(
        "send_money", arguments=arguments
    )
    assert decision.allowed is allowed
    if not allowed:
        assert decision.verdict.reason == Reason.TRANSACTION_LIMIT_EXCEEDED


def test_governed_tool_is_refused_without_an_asset_annotation():
    calls = []

    @governed_tool(name="send_money", gate=_gate())
    def send_money(value, ccy="USD"):
        calls.append(value)

    send_money(500)
    with pytest.raises(MandateDeniedError):
        send_money(5000)
    assert calls == [500]


def test_a_tool_outside_the_map_is_unchanged():
    decision = ProxyEnforcer(_gate(), run_id="other").decide("lookup", arguments={"value": 5000})
    assert decision.allowed


def test_kwargs_cannot_override_the_mapped_parameter():
    calls = []

    @governed_tool(name="send_money", gate=_gate())
    def send_money(value, /, ccy="USD", **extra):
        calls.append(value)

    with pytest.raises(MandateDeniedError):
        send_money(5000, value=1)
    assert calls == []

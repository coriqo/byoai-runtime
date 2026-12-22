"""The mandate's payment limits apply to tool calls seen by the proxy and coriqo-mcp.

Both only see a tool's name and arguments, so the amount is read from the
arguments: ``amount_usd``, or an ``asset`` object. ``@governed_tool`` declares
the same thing with its ``asset=`` mapping.
"""

from __future__ import annotations

import pytest
from tests.recorder.test_proxy_gate import gate_with

from byoai.recorder.denial_latch import DenialLatch, use_denial_latch
from byoai.recorder.proxy_gate import ProxyEnforcer, enforce_response_body


@pytest.fixture(autouse=True)
def _isolated_latch():
    with use_denial_latch(DenialLatch()):
        yield


def run(arguments, **mandate):
    gate = gate_with(allowed_tools=["pay"], **mandate)
    return ProxyEnforcer(gate, run_id="r1").decide("pay", arguments=arguments)


@pytest.mark.parametrize(
    "arguments",
    [
        {"amount_usd": 5000},
        {"amount_usd": "5000"},
        {"asset": {"amount_usd": 5000}},
    ],
)
def test_over_the_per_payment_limit_is_refused(arguments):
    decision = run(arguments, max_transaction_usd=100)
    assert not decision.allowed
    assert decision.verdict.reason == "transaction_limit_exceeded"


def test_within_the_limit_is_allowed():
    assert run({"amount_usd": 100}, max_transaction_usd=100).allowed


@pytest.mark.parametrize("amount", ["lots", True, -5, None])
def test_an_unreadable_amount_is_refused_under_a_limit(amount):
    assert not run({"amount_usd": amount}, max_transaction_usd=100).allowed


def test_daily_limit_adds_up_and_a_refusal_does_not_halt_the_tool():
    enforcer = ProxyEnforcer(
        gate_with(allowed_tools=["pay"], max_transaction_usd_per_day=150), run_id="r1"
    )
    assert enforcer.decide("pay", arguments={"amount_usd": 100}).allowed
    refused = enforcer.decide("pay", arguments={"amount_usd": 100})
    assert refused.verdict.reason == "daily_transaction_limit_exceeded"
    assert enforcer.decide("pay", arguments={"amount_usd": 50}).allowed


def test_the_response_body_path_refuses_it_too():
    gate = gate_with(allowed_tools=["pay"], max_transaction_usd=100)
    body = {
        "stop_reason": "tool_use",
        "content": [
            {"type": "tool_use", "id": "t1", "name": "pay", "input": {"amount_usd": 5000}}
        ],
    }
    out, changed = enforce_response_body(body, ProxyEnforcer(gate, run_id="r1"))
    assert changed
    assert [block["type"] for block in out["content"]] == ["tool_result"]


def test_asset_scope_applies_to_a_declared_asset():
    scope = {"asset_classes": ["fiat"], "venues": None}
    decision = run({"asset": {"asset_class": "crypto_asset"}}, asset_scope=scope)
    assert decision.verdict.reason == "asset_class_not_allowed"


def test_without_payment_limits_an_amount_argument_changes_nothing():
    scope = {"asset_classes": ["fiat"], "venues": None}
    assert run({"amount_usd": 5000}).allowed
    assert run({"amount_usd": 5000}, asset_scope=scope).allowed


def test_other_arguments_are_not_treated_as_payments():
    assert run({"query": "x"}, max_transaction_usd=100).allowed
    assert run({"asset": "BTC"}, max_transaction_usd=100).allowed
    assert run({"asset": {"symbol": "BTC"}}, max_transaction_usd=100).allowed

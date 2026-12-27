"""policy_sha256, amount_usd, approval_request_id and arguments_sha256 on verdicts,
from all three paths, and absent when there is nothing to say."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from byoai.errors import MandateDeniedError
from byoai.integrations.coriqo_mcp import Interposer, arguments_sha256
from byoai.recorder.approval_use import nth_request_id
from byoai.recorder.canonical import canonicalize
from byoai.recorder.delegation import DelegatedGate, EffectiveScope
from byoai.recorder.governed_tool import governed_tool, use_gate
from byoai.recorder.ledger import Ledger
from byoai.recorder.mandate import MandateGate, approval_request_id
from byoai.recorder.policy_signature import PolicyCheck, SignedPolicy
from byoai.recorder.proxy_gate import ProxyEnforcer
from byoai.recorder.verdicts import VerdictOutbox, VerdictRecorder, use_verdict_recorder

from .test_mandate import gate_with

SHA = "a" * 64
NEW = {"policy_sha256", "amount_usd", "approval_request_id", "arguments_sha256"}


def _hash(args) -> str:
    return hashlib.sha256(canonicalize(args)).hexdigest()


@pytest.fixture
def outbox(tmp_path):
    ledger = Ledger(tmp_path / "ledger.db", "dev_test")
    box = VerdictOutbox(tmp_path / "verdicts.db")
    with use_verdict_recorder(VerdictRecorder(ledger=ledger, outbox=box, device_id="dev_test")):
        yield box
    ledger.close()
    box.close()


def _bodies(box) -> list[dict]:
    return [json.loads(r["body"]) if isinstance(r["body"], str) else r["body"] for r in box.rows()]


def _signed(**overrides):
    gate = gate_with(**overrides)
    gate._snapshot = replace(gate.snapshot, policy=PolicyCheck(sha256=SHA, served=True, verified=True))
    return gate


def test_decorator_records_policy_amount_and_arguments(outbox):
    @governed_tool(name="search", capture_arguments=True, asset=lambda a: {"amount_usd": a["n"]})
    def search(n):
        return n

    with use_gate(_signed()):
        search(42.5)
    body = _bodies(outbox)[0]
    assert body["policy_sha256"] == SHA
    assert body["amount_usd"] == "42.5"
    assert body["arguments_sha256"] == _hash({"n": 42.5})
    assert "approval_request_id" not in body


def test_nothing_to_say_leaves_the_wire_as_it_was(outbox):
    @governed_tool(name="search")
    def search(n):
        return n

    with use_gate(gate_with()):
        search(1)
    assert not NEW & set(_bodies(outbox)[0])


def test_a_held_call_names_its_approval_request(outbox):
    @governed_tool(name="search")
    def search():
        return 1

    with use_gate(gate_with(approval_required_tools=["search"])), pytest.raises(MandateDeniedError):
        search()
    body = _bodies(outbox)[0]
    assert body["verdict"] == "pending_approval"
    assert len(body["approval_request_id"]) == 32


def test_an_approved_call_keeps_the_payload_mode_rule_for_its_amount(outbox, monkeypatch):
    monkeypatch.delenv("BYOAI_RECORDER_PAYLOAD_MODE", raising=False)
    args = {"amount_usd": 9}
    request_id = approval_request_id("search", "t1", 0, args)
    gate = gate_with(
        approval_required_tools=["search"],
        # One approval per call, so the second needs its own.
        resolved_approvals={request_id: "approved", nth_request_id(request_id, 1): "approved"},
    )
    enforcer = ProxyEnforcer(gate, run_id="t1")
    enforcer.decide("search", arguments=args, step_index=0)
    monkeypatch.setenv("BYOAI_RECORDER_PAYLOAD_MODE", "full")
    enforcer.decide("search", arguments=args, step_index=0)
    redacted, full = _bodies(outbox)
    assert redacted["approval_request_id"] == request_id and "amount_usd" not in redacted
    assert full["amount_usd"] == "9"


def test_proxy_records_the_amount_it_read_and_hash_only_drops_it(outbox, monkeypatch):
    args = {"amount_usd": 7, "to": "x"}
    gate = _signed(max_transaction_usd=100)
    ProxyEnforcer(gate, run_id="r1").decide("search", arguments=args)
    monkeypatch.setenv("BYOAI_RECORDER_PAYLOAD_MODE", "hash-only")
    ProxyEnforcer(gate, run_id="r1").decide("search", arguments=args)
    first, second = _bodies(outbox)
    assert (first["amount_usd"], first["policy_sha256"], first["arguments_sha256"]) == (
        "7.0", SHA, _hash(args))
    assert "amount_usd" not in second


def test_coriqo_mcp_sends_the_bare_hash(outbox):
    gate = _signed(max_transaction_usd=100)
    args = {"amount_usd": 3}
    Interposer(gate).decide_call({"params": {"name": "search", "arguments": args}})
    body = _bodies(outbox)[0]
    assert body["arguments_sha256"] == arguments_sha256(args).removeprefix("sha256:") == _hash(args)
    assert body["amount_usd"] == "3.0"


def test_arguments_that_cannot_be_hashed_canonically_are_left_out(outbox):
    Interposer(gate_with()).decide_call(
        {"params": {"name": "search", "arguments": {"n": float("nan")}}})
    assert "arguments_sha256" not in _bodies(outbox)[0]


def test_negative_zero_is_sent_as_an_amount_coriqo_accepts(outbox):
    """"-0.0" fails Coriqo's pattern and would refuse the whole batch."""
    gate = _signed(max_transaction_usd=100)
    ProxyEnforcer(gate, run_id="r1").decide("search", arguments={"amount_usd": -0.0})
    assert _bodies(outbox)[0]["amount_usd"] == "0.0"


@pytest.mark.parametrize(("setting", "mode", "sent"), [
    ({}, "redacted", True),
    ({"redacted_hosts_send_amounts": True}, "redacted", True),
    ({"redacted_hosts_send_amounts": False}, "redacted", False),
    ({"redacted_hosts_send_amounts": 1}, "redacted", False),
    ({"redacted_hosts_send_amounts": False}, "full", True),
    ({"redacted_hosts_send_amounts": False}, "hash-only", False),
])
def test_amount_reporting_setting(outbox, monkeypatch, setting, mode, sent):
    monkeypatch.setenv("BYOAI_RECORDER_PAYLOAD_MODE", mode)

    @governed_tool(name="search", asset=lambda a: {"amount_usd": a["n"]})
    def search(n):
        return n

    gate = gate_with(max_transaction_usd=100, **setting)
    with use_gate(gate):
        search(7)
    ProxyEnforcer(gate, run_id="r1").decide("search", arguments={"amount_usd": 7})
    assert ["amount_usd" in b for b in _bodies(outbox)] == [sent, sent]
    assert gate.unreadable_keys == ()


def test_amounts_off_still_enforces_the_limit_including_latched_repeats(outbox):
    gate = gate_with(max_transaction_usd=5, redacted_hosts_send_amounts=False)
    enforcer = ProxyEnforcer(gate, run_id="r1")
    for _ in range(2):
        assert not enforcer.decide("search", arguments={"amount_usd": 7}).allowed
    assert [("amount_usd" in b) for b in _bodies(outbox)] == [False, False]


@pytest.mark.parametrize(("held", "offered"), [(False, True), (True, False)])
def test_an_unverified_policy_can_turn_amounts_off_but_not_on(held, offered):
    gate = gate_with(redacted_hosts_send_amounts=held)
    payload = SignedPolicy(
        {"allowed_tools": ["search"], "redacted_hosts_send_amounts": offered},
        PolicyCheck(problem="bad signature"),
    )
    assert gate.apply_snapshot(payload).redacted_hosts_send_amounts is False


@pytest.mark.parametrize("off", ["parent", "child"])
def test_delegation_keeps_amounts_off(off):
    values = {"parent": True, "child": True, off: False}
    gates = {k: gate_with(redacted_hosts_send_amounts=v) for k, v in values.items()}
    scope = EffectiveScope(allowed_tools=None, mandate_version_id="m", agent_id="c")
    assert DelegatedGate(gates["child"], scope, parent=gates["parent"]).sends_amounts() is False


@pytest.mark.parametrize(("send", "mode", "shown"), [
    (False, "redacted", False), (True, "redacted", True), (False, "full", True),
])
@pytest.mark.parametrize("limit", ["max_transaction_usd", "max_transaction_usd_per_day"])
def test_the_shipped_ledger_does_not_state_a_refused_amount_when_off(
    tmp_path, monkeypatch, limit, send, mode, shown
):
    monkeypatch.setenv("BYOAI_RECORDER_PAYLOAD_MODE", mode)
    ledger = Ledger(tmp_path / "l.db", "dev_test")
    gate = gate_with(redacted_hosts_send_amounts=send, **{limit: 5})
    with use_verdict_recorder(VerdictRecorder(ledger=ledger, device_id="dev_test")):
        assert not ProxyEnforcer(gate, run_id="r1").decide(
            "search", arguments={"amount_usd": 7319.25}
        ).allowed
    (entry,) = ledger.read_unsynced(limit=10)
    ledger.close()
    assert ("7319.25" in json.dumps(entry.event.to_dict())) is shown
    assert "limit" in entry.event.payload["detail"]


@pytest.mark.parametrize("send", [True, False])
def test_a_hash_only_host_ships_no_refused_amount(outbox, monkeypatch, send):
    monkeypatch.setenv("BYOAI_RECORDER_PAYLOAD_MODE", "hash-only")
    gate = gate_with(max_transaction_usd=5, redacted_hosts_send_amounts=send)
    ProxyEnforcer(gate, run_id="r1").decide("search", arguments={"amount_usd": 7})
    assert "$7" not in repr(_bodies(outbox)) + repr(outbox.__dict__)


def test_nothing_is_reported_before_the_first_mandate_arrives():
    async def never(etag):
        raise OSError("unreachable")

    assert MandateGate(never).sends_amounts() is False

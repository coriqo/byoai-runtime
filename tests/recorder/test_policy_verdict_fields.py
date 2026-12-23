"""policy_sha256, amount_usd, approval_request_id and arguments_sha256 on verdicts,
from all three paths, and absent when there is nothing to say."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from byoai.errors import MandateDeniedError
from byoai.integrations.coriqo_mcp import Interposer, arguments_sha256
from byoai.recorder.canonical import canonicalize
from byoai.recorder.governed_tool import governed_tool, use_gate
from byoai.recorder.ledger import Ledger
from byoai.recorder.mandate import approval_request_id
from byoai.recorder.policy_signature import PolicyCheck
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
        resolved_approvals={request_id: "approved"},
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

"""One approval lets one call run."""

from __future__ import annotations

from byoai.recorder import approval_use
from byoai.recorder.approval_use import ApprovalUses, nth_request_id
from byoai.recorder.mandate import (
    MandateGate,
    ProposedAction,
    Reason,
    RequireApproval,
    approval_request_id,
)

ACTION = ProposedAction(tool="send_money", arguments={"value": 5})
BASE = approval_request_id("send_money", None, None, ACTION.arguments)


def _gate(*approved: str) -> MandateGate:
    async def source(etag):
        return None, etag

    gate = MandateGate(source, agent_id="a1")
    gate.apply_snapshot(
        {
            "approval_required_tools": ["send_money"],
            "resolved_approvals": {request_id: "approved" for request_id in approved},
        }
    )
    return gate


def test_the_second_identical_call_needs_a_new_approval():
    gate = _gate(BASE)
    first = gate.decide(ACTION)
    assert first.reason == Reason.APPROVAL_GRANTED and first.approval_id == BASE

    second = gate.decide(ACTION)
    assert isinstance(second, RequireApproval)
    assert second.request_id == nth_request_id(BASE, 1) != BASE

    # A new gate stands for a restarted process.
    assert isinstance(_gate(BASE).decide(ACTION), RequireApproval)

    again = _gate(BASE, second.request_id)
    assert again.decide(ACTION).approval_id == second.request_id
    assert isinstance(again.decide(ACTION), RequireApproval)


def test_an_approval_whose_use_cannot_be_recorded_does_not_run(tmp_path, monkeypatch):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(approval_use, "default_path", lambda: blocker / "uses.jsonl")
    assert isinstance(_gate(BASE).decide(ACTION), RequireApproval)


def test_a_torn_write_does_not_hide_later_uses(tmp_path):
    uses = ApprovalUses(tmp_path / "uses.jsonl")
    uses.path.write_bytes(b'["a1", "trunc')
    assert uses.claim("a1", BASE, 0)
    assert uses.count("a1", BASE) == 1
    assert not uses.claim("a1", BASE, 0)

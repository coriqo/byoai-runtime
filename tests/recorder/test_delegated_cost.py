"""Cost recorded on a delegated gate counts against the limits that decide."""

from __future__ import annotations

import pytest

from byoai.agent_context_cache import main as acc_main
from byoai.recorder.delegation import delegated_gate
from byoai.recorder.mandate import MandateGate, ProposedAction


def _gate(agent_id: str, max_cost: float | None) -> MandateGate:
    async def never_called(_etag):  # pragma: no cover - decide does no I/O
        raise AssertionError("decide must not refresh")

    gate = MandateGate(never_called, agent_id=agent_id)
    gate.apply_snapshot({
        "mandate_version_id": f"mv_{agent_id}", "allowed_tools": ["search"], "status": "approved",
        "mandate_enforcement": "enforce", "max_staleness_s": 600, "max_run_cost_usd": max_cost,
        "delegation_policy": "attenuated",
    })
    return gate


@pytest.mark.parametrize(("parent_limit", "child_limit"), [(1.0, None), (None, 1.0)])
def test_either_limit_stops_the_delegated_run(parent_limit, child_limit):
    gate = delegated_gate(_gate("parent", parent_limit), _gate("child", child_limit))
    call = ProposedAction(tool="search", trajectory_id="run-1")
    assert gate.limits_cost()
    assert acc_main._cost_limited(type("E", (), {"gate": gate})())
    assert gate.decide(call).allowed
    gate.record_actual_cost("run-1", 5.0)
    assert not gate.decide(call).allowed

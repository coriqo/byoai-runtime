"""A run stays queued on disk until Coriqo has it, and is recorded once."""

from __future__ import annotations

import json

import httpx
import pytest
from tests.recorder.test_coriqo_agents import (  # noqa: F401 - fixtures
    _CORIQO_AGENT,
    _client,
    _seal_run,
    ledger,
)

from byoai.recorder.coriqo_agents import (
    CoriqoAgentsClient,
    CoriqoAgentsError,
    CoriqoCredentials,
    flush_trace_outbox,
    publish_session,
)
from byoai.recorder.redact import PayloadMode
from byoai.recorder.trace_outbox import TraceOutbox


class Coriqo:
    """Records a step of a trajectory once, as Coriqo does."""

    def __init__(self) -> None:
        self.opened = 0
        self.steps: list[tuple[str, int]] = []
        self.down = False
        self.lose_answer = False
        self.flags = False
        self.requests = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if self.down:
            return httpx.Response(503, json={"detail": "unavailable"})
        path = request.url.path
        if path.endswith("/trajectories"):
            self.opened += 1
            return httpx.Response(201, json={"trajectory_id": f"traj-{self.opened}"})
        if path.endswith("/complete"):
            return httpx.Response(200, json={"status": "flagged" if self.flags else "completed"})
        traces = json.loads(request.content)["traces"]
        keys = [(t["trajectory_id"], t["step_index"]) for t in traces]
        if set(keys) & set(self.steps):
            return httpx.Response(409, json={
                "detail": "Step 0 is already recorded for this trajectory."})
        self.steps.extend(keys)
        if self.lose_answer:
            self.lose_answer = False
            return httpx.Response(502, json={"detail": "bad gateway"})
        return httpx.Response(201, json={"recorded": len(traces), "flagged": 0, "traces": []})


def _publish(client, led, **kwargs):
    return publish_session(
        client, coriqo_agent_id=_CORIQO_AGENT, ledger=led, session_id="run_1", **kwargs)


def _flush(client, led, payload_mode=PayloadMode.REDACTED):
    return flush_trace_outbox(client, led, payload_mode=payload_mode)


def test_a_run_published_during_an_outage_goes_up_after_a_restart(ledger):  # noqa: F811
    _seal_run(ledger, "run_1", ["a", "b"])
    server = Coriqo()
    server.down = True
    with _client(server) as client:
        with pytest.raises(CoriqoAgentsError):
            _publish(client, ledger)
    assert len(TraceOutbox.for_ledger(ledger).pending()) == 1

    server.down = False
    with _client(server) as client:  # nothing carried over but the files on disk
        assert _flush(client, ledger) == 1
    assert server.steps == [("traj-1", 0), ("traj-1", 1)]
    assert TraceOutbox.for_ledger(ledger).pending() == []


def test_a_lost_answer_does_not_record_the_steps_twice(ledger):  # noqa: F811
    _seal_run(ledger, "run_1", ["a", "b"])
    server = Coriqo()
    server.lose_answer = True
    with _client(server) as client:
        with pytest.raises(CoriqoAgentsError):
            _publish(client, ledger)
        result = _publish(client, ledger)
    assert server.opened == 1
    assert len(server.steps) == 2
    assert result is not None and (result.recorded, result.status) == (2, "completed")


def test_publishing_again_sends_only_new_steps(ledger):  # noqa: F811
    _seal_run(ledger, "run_1", ["a"])
    server = Coriqo()
    with _client(server) as client:
        first = _publish(client, ledger)
        assert _publish(client, ledger) == first
        assert server.opened == 1
        _seal_run(ledger, "run_1", ["b"])
        assert _publish(client, ledger) is not None
    assert len(server.steps) == 2 and server.opened == 2


def test_steps_sealed_during_an_outage_go_up_with_the_next_publish(ledger):  # noqa: F811
    _seal_run(ledger, "run_1", ["a"])
    server = Coriqo()
    server.down = True
    with _client(server) as client:
        with pytest.raises(CoriqoAgentsError):
            _publish(client, ledger)
        _seal_run(ledger, "run_1", ["b"])
        server.down = False
        _publish(client, ledger)
    assert server.steps == [("traj-1", 0), ("traj-2", 1)]


def test_a_flag_in_a_lost_answer_is_still_reported(ledger):  # noqa: F811
    _seal_run(ledger, "run_1", ["a"])
    server = Coriqo()
    server.lose_answer = server.flags = True
    with _client(server) as client:
        with pytest.raises(CoriqoAgentsError):
            _publish(client, ledger)
        assert _publish(client, ledger).status == "flagged"
        assert _publish(client, ledger).status == "flagged"


def test_a_flush_stops_at_the_first_sign_of_an_outage(ledger):  # noqa: F811
    server = Coriqo()
    server.down = True
    with _client(server) as client:
        for run in ("run_1", "run_2"):
            _seal_run(ledger, run, ["a"])
            with pytest.raises(CoriqoAgentsError):
                publish_session(client, coriqo_agent_id=_CORIQO_AGENT, ledger=ledger, session_id=run)
        server.requests = 0
        assert _flush(client, ledger) == 0
    assert server.requests == 1
    assert len(TraceOutbox.for_ledger(ledger).pending()) == 2


def test_a_queued_run_goes_only_where_it_was_prepared_for(ledger, caplog):  # noqa: F811
    _seal_run(ledger, "run_1", ["a"])
    server = Coriqo()
    server.down = True
    with _client(server) as client, pytest.raises(CoriqoAgentsError):
        _publish(client, ledger)
    server.down, server.requests = False, 0
    for base_url, tenant in (("https://coriqo.test", "other_bank"), ("https://other.test", "acme_bank")):
        elsewhere = CoriqoAgentsClient(
            CoriqoCredentials(base_url=base_url, api_key="k", tenant_slug=tenant),
            http_client=httpx.Client(base_url=base_url, transport=httpx.MockTransport(server)),
        )
        assert _flush(elsewhere, ledger) == 0
    assert server.requests == 0 and "another server or tenant" in caplog.text
    with _client(server) as client:
        assert _flush(client, ledger) == 1


@pytest.mark.parametrize(("mode", "expected"), [
    (PayloadMode.HASH_ONLY, None),
    (PayloadMode.REDACTED, "ask [REDACTED:email]"),
])
def test_a_queued_run_is_not_sent_looser_than_the_current_mode(ledger, mode, expected):  # noqa: F811
    _seal_run(ledger, "run_1", ["a"])
    server = Coriqo()
    server.down = True
    with _client(server) as client, pytest.raises(CoriqoAgentsError):
        _publish(client, ledger, final_output="ask a@example.com", payload_mode=PayloadMode.FULL)
    server.down = False
    sent: list = []

    def spy(request):
        if request.url.path.endswith("/traces") or b'"traces"' in request.content:
            sent.append((request.headers["x-coriqo-payload-mode"], json.loads(request.content)))
        return server(request)

    with _client(spy) as client:
        assert _flush(client, ledger, mode) == 1
    header, body = sent[0]
    assert (header, body["traces"][0]["output"]) == (mode.value, expected)

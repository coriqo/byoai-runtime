"""The live stop channel client and the dead-man lease.

No network: the channel's client is a stub that yields events, the stream parser runs on ``httpx.MockTransport``,
and time is injected, so a lease test never sleeps.

 1. A gate whose lease was never armed (the channel is off) decides exactly as before.
 2. fail_closed: once the lease runs out the gate refuses (``lease_expired``, ``uncontrolled``), stays refused
    through a heartbeat and through the network coming back, and runs again only after a mandate fetch succeeds.
 3. fail_open: after expiry the gate still decides from its snapshot, flags an allowed call and marks every
    verdict ``uncontrolled`` in the ledger payload; a record made while in contact has no such key.
 4. An invalidate hint makes the gate fetch at once through its normal source; the hint decides nothing.
 5. The channel: a heartbeat arms the lease, an invalidate reaches only its own agent's gate, a dropped stream
    reconnects with Last-Event-ID and backoff, an off channel leaves polling alone, ``poll`` never opens a stream.
 6. The stream parser and the refusals (409 off, 429 busy).
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from byoai.recorder.control_channel import (
    ControlChannel,
    control_lease_override_s,
    control_transport,
)
from byoai.recorder.coriqo_async import (
    AsyncCoriqoAgentsClient,
    ControlChannelBusy,
    ControlChannelOff,
    ControlEvent,
)
from byoai.recorder.identity import CoriqoIdentity
from byoai.recorder.keys import load_or_create_device_key
from byoai.recorder.mandate import Allow, Deny, Flag, MandateGate, Posture, ProposedAction, Reason
from byoai.recorder.verdicts import ledger_payload

from .test_mandate import FakeClock, snapshot_payload


def _gate(posture: str, clock: FakeClock, fetches: list | None = None, **kw) -> MandateGate:
    payload = snapshot_payload(enforcement_posture=posture, max_staleness_s=3600, allowed_tools=["search"])

    async def source(etag):
        if fetches is not None:
            fetches.append(clock.now)
        return payload, "etag-1"

    gate = MandateGate(source, agent_id="ag1", clock=clock, **kw)
    gate.apply_snapshot(payload)
    return gate


# --- 1. unarmed lease is today's behaviour ---------------------------------------------------------------------

@pytest.mark.parametrize("posture", [Posture.FAIL_OPEN, Posture.FAIL_CLOSED])
def test_lease_never_armed_changes_nothing(posture):
    clock = FakeClock()
    gate = _gate(posture, clock)
    clock.advance(3000)  # far beyond any lease, still inside the 3600 s staleness budget
    verdict = gate.decide("search")
    assert type(verdict) is Allow and verdict.uncontrolled is False
    assert gate.lease_expired is False
    assert "uncontrolled" not in ledger_payload(verdict, agent_id="ag1")


# --- 2. fail_closed -------------------------------------------------------------------------------------------

def test_fail_closed_refuses_after_the_lease_and_only_a_fetch_lifts_it():
    clock = FakeClock()
    gate = _gate(Posture.FAIL_CLOSED, clock)
    gate.control_beat(30)
    clock.advance(29)
    assert gate.decide("search").allowed
    clock.advance(2)  # 31 s without a heartbeat or a fetch
    verdict = gate.decide("search")
    assert isinstance(verdict, Deny) and verdict.reason == Reason.LEASE_EXPIRED and verdict.uncontrolled
    assert verdict.model_message == "This action is not permitted."  # the model learns nothing about why
    # A heartbeat, and the network coming back, do not release it: only a confirmed snapshot does.
    gate.control_beat(30)
    assert isinstance(gate.decide("search"), Deny)
    clock.advance(1)
    assert isinstance(gate.decide("search"), Deny)
    asyncio.run(gate.refresh())
    assert gate.decide("search").allowed
    assert gate.lease_expired is False


def test_a_failed_fetch_leaves_a_halted_gate_halted():
    clock = FakeClock()

    async def broken(etag):
        raise ConnectionError("coriqo unreachable")

    gate = MandateGate(broken, agent_id="ag1", clock=clock)
    gate.apply_snapshot(snapshot_payload(enforcement_posture=Posture.FAIL_CLOSED, max_staleness_s=3600))
    gate.control_beat(10)
    clock.advance(11)
    assert isinstance(gate.decide("search"), Deny)
    assert asyncio.run(gate.refresh_safely()) is False
    assert isinstance(gate.decide("search"), Deny)


def test_a_suspension_keeps_its_own_reason_under_an_expired_lease():
    clock = FakeClock()
    gate = _gate(Posture.FAIL_CLOSED, clock)
    gate.apply_snapshot(snapshot_payload(enforcement_posture=Posture.FAIL_CLOSED, status="suspended"))
    gate.control_beat(5)
    clock.advance(6)
    assert gate.decide("search").reason == Reason.AGENT_SUSPENDED


def test_a_late_heartbeat_does_not_undo_an_expiry_nobody_recorded_yet():
    clock = FakeClock()
    gate = _gate(Posture.FAIL_CLOSED, clock)
    gate.control_beat(30)
    clock.advance(40)  # expired, but no decision ran and the loop has not looked yet
    gate.control_beat(30)
    verdict = gate.decide("search")
    assert isinstance(verdict, Deny) and verdict.reason == Reason.LEASE_EXPIRED


def test_a_down_channel_with_no_lease_causes_no_extra_fetch():
    clock = FakeClock()
    gate = _gate(Posture.FAIL_CLOSED, clock)
    gate.control_down()
    assert not gate._wake.is_set()  # noqa: SLF001
    gate.control_beat(30)
    gate.control_down()
    assert gate._wake.is_set()  # noqa: SLF001


def test_lease_values_from_the_wire_are_bounded():
    async def go():
        client = StubClient([[ControlEvent("lease", {"lease_s": 1e9, "expires_in_s": 1e9})], "hang"])
        sleep, _ = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: gate.beats)
        assert gate.beats == [3600.0] and channel._silence_s <= 240.0  # noqa: SLF001
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_a_stream_that_closes_straight_after_opening_keeps_backing_off():
    async def go():
        beat = [ControlEvent("lease", {"lease_s": 5, "expires_in_s": 10})]
        client = StubClient([beat, beat, beat, beat, "hang"])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: len(client.opened) >= 5)
        assert delays[0] < delays[3], delays  # grows: the first event no longer resets the backoff
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


# --- 3. fail_open ------------------------------------------------------------------------------------------------

def test_fail_open_keeps_running_flags_and_marks_every_verdict_uncontrolled():
    clock = FakeClock()
    gate = _gate(Posture.FAIL_OPEN, clock)
    gate.control_beat(30)
    assert type(gate.decide("search")) is Allow
    clock.advance(31)
    allowed = gate.decide("search")
    assert isinstance(allowed, Flag) and allowed.allowed and allowed.uncontrolled
    assert allowed.reason == Reason.LEASE_EXPIRED
    denied = gate.decide(ProposedAction(tool="transfer_funds"))
    assert isinstance(denied, Deny) and denied.uncontrolled, "an out-of-scope call is still denied, and marked"
    assert ledger_payload(allowed, agent_id="ag1")["uncontrolled"] is True
    assert ledger_payload(denied, agent_id="ag1")["uncontrolled"] is True
    asyncio.run(gate.refresh())
    again = gate.decide("search")
    assert type(again) is Allow and "uncontrolled" not in ledger_payload(again, agent_id="ag1")


# --- 4. an invalidate hint fetches now ------------------------------------------------------------------------------

def test_invalidate_wakes_the_loop_and_the_fetch_uses_the_normal_source():
    async def go():
        fetches: list = []
        clock = FakeClock()
        gate = _gate(Posture.FAIL_OPEN, clock, fetches)
        await gate.start()  # first fetch, then a loop that would sleep 1800 s
        assert len(fetches) == 1
        gate.control_invalidate("ag1")
        for _ in range(100):
            if len(fetches) >= 2:
                break
            await asyncio.sleep(0.01)
        assert len(fetches) == 2
        await gate.stop()
    asyncio.run(go())


def test_lease_expiry_wakes_the_loop_and_a_good_fetch_keeps_the_gate_running():
    async def go():
        fetches: list = []
        gate = MandateGate(_source_counting(fetches), agent_id="ag1",
                           default_posture=Posture.FAIL_CLOSED, default_max_staleness_s=3600)
        await gate.start()
        gate.control_beat(0.2)  # armed with a 200 ms lease, and no stream
        await asyncio.sleep(0.8)
        assert len(fetches) >= 3, "with the stream down the gate pulls faster than the staleness budget asks"
        assert gate.decide("search").allowed, "every expiry was followed by a good fetch, so it never stays halted"
        await gate.stop()
    asyncio.run(go())


def _source_counting(fetches):
    async def source(etag):
        fetches.append(1)
        return snapshot_payload(enforcement_posture=Posture.FAIL_CLOSED, max_staleness_s=3600), "e"
    return source


# --- 5. the channel --------------------------------------------------------------------------------------------------

class StubClient:
    """open_control_stream yields scripted connections, one per call."""

    def __init__(self, scripts):
        self.scripts = list(scripts)
        self.opened: list[str | None] = []

    async def open_control_stream(self, *, last_event_id=None, read_timeout_s=60.0):
        self.opened.append(last_event_id)
        script = self.scripts.pop(0) if self.scripts else "hang"
        if script == "hang":
            await asyncio.sleep(3600)
        if isinstance(script, Exception):
            raise script
        for item in script:
            yield item


class SpyGate:
    def __init__(self, agent_id):
        self.agent_id = agent_id
        self.beats, self.invalidations, self.down = [], 0, 0

    def control_beat(self, w):
        self.beats.append(w)

    def control_invalidate(self, a):
        self.invalidations += 1

    def control_down(self):
        self.down += 1


async def _settle(cond, tries=200):
    for _ in range(tries):
        if cond():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("condition not reached")


def _no_sleep():
    delays: list[float] = []

    async def sleep(s):
        delays.append(s)
        await asyncio.sleep(0)
    return sleep, delays


def test_heartbeat_arms_the_lease_and_an_invalidate_reaches_only_its_own_gate():
    async def go():
        client = StubClient([[
            ControlEvent("lease", {"lease_s": 15, "expires_in_s": 30}),
            ControlEvent("snapshot_invalidate", {"agent_id": "ag1", "kind": "suspended"}, "10-0"),
            ControlEvent("snapshot_invalidate", {"agent_id": "someone-else"}, "11-0"),
        ], "hang"])
        sleep, _ = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        mine, other = SpyGate("ag1"), SpyGate("ag2")
        channel.attach(mine)  # type: ignore[arg-type]
        channel.attach(other)  # type: ignore[arg-type]
        await _settle(lambda: mine.beats and mine.invalidations >= 2)
        assert mine.beats == [30.0] and other.beats == [30.0]
        # On connect every gate refetches once (covers what a first connection could not replay), then its own hint.
        assert mine.invalidations == 2 and other.invalidations == 1
        await channel.detach(mine)  # type: ignore[arg-type]
        await channel.detach(other)  # type: ignore[arg-type]
    asyncio.run(go())


def test_a_dropped_stream_reconnects_with_last_event_id_and_backoff():
    async def go():
        client = StubClient([
            [ControlEvent("lease", {"lease_s": 5, "expires_in_s": 10}),
             ControlEvent("snapshot_invalidate", {"agent_id": "ag1"}, "42-0")],
            OSError("connection reset"),
            [ControlEvent("lease", {"lease_s": 5, "expires_in_s": 10})],
            "hang",
        ])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: len(client.opened) >= 4)
        assert client.opened[0] is None and client.opened[1:] == ["42-0", "42-0", "42-0"]
        assert gate.down >= 2, "the gate is told each time the stream is not open"
        assert all(0.4 <= d <= 120 for d in delays), delays
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_an_off_channel_leaves_pulling_alone_and_is_rechecked_later():
    async def go():
        client = StubClient([ControlChannelOff(409, "The live stop channel is off"), "hang"])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep, off_recheck_s=300)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: len(client.opened) >= 2)
        assert channel.state in ("connecting", "off") and gate.beats == [], "no heartbeat, so no lease is armed"
        assert delays[0] == 300
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_a_busy_channel_backs_off_by_what_coriqo_asked():
    async def go():
        client = StubClient([ControlChannelBusy(429, "limit", retry_after=30.0), "hang"])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: len(client.opened) >= 2)
        assert delays[0] >= 30.0
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_a_silent_stream_is_called_blocked_once_and_polling_carries_on(caplog):
    """A proxy that buffers the stream opens it and then delivers nothing: the read times out after two heartbeat
    intervals. One clear line says why, the gate is told the stream is down (so it keeps pulling), and the retry backs off."""
    async def go():
        client = StubClient([
            [ControlEvent("lease", {"lease_s": 15, "expires_in_s": 30})],
            httpx.ReadTimeout("no bytes"), httpx.ReadTimeout("no bytes"), "hang"])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        with caplog.at_level("WARNING", logger="byoai"):
            channel.attach(gate)  # type: ignore[arg-type]
            await _settle(lambda: len(client.opened) >= 4)
        assert channel._silence_s == 30.0  # two heartbeat intervals  # noqa: SLF001
        assert gate.down >= 2
        assert len([r for r in caplog.records if "blocking or buffering" in r.getMessage()]) == 1
        assert all(0.4 <= d <= 120 for d in delays), delays
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_silence_is_judged_on_the_current_window_not_the_one_the_stream_was_opened_with():
    from byoai.recorder.control_channel import _within_silence

    async def slow():
        yield "first"
        await asyncio.sleep(3600)
        yield "never"

    async def go():
        window = [30.0]
        seen = []
        with pytest.raises(TimeoutError):
            async for item in _within_silence(slow(), lambda: window[0]):
                seen.append(item)
                window[0] = 0.05  # the first heartbeat named a shorter interval
        assert seen == ["first"]
    asyncio.run(go())


def test_a_stream_closed_for_the_address_is_named_and_rechecked_later(caplog):
    async def go():
        client = StubClient([[ControlEvent("closed", {"reason": "address_not_allowed"})], "hang"])
        sleep, delays = _no_sleep()
        channel = ControlChannel(client, transport="auto", sleep=sleep, off_recheck_s=300)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        with caplog.at_level("WARNING", logger="byoai"):
            channel.attach(gate)  # type: ignore[arg-type]
            await _settle(lambda: len(client.opened) >= 2)
        assert delays[0] == 300 and gate.down >= 1
        assert any("inbound allowlist" in r.getMessage() for r in caplog.records)
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


def test_poll_transport_never_opens_a_stream_and_the_env_settings_are_read(monkeypatch):
    async def go():
        client = StubClient(["hang"])
        channel = ControlChannel(client, transport="poll")  # type: ignore[arg-type]
        channel.attach(SpyGate("ag1"))  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        assert client.opened == []
    asyncio.run(go())
    monkeypatch.setenv("BYOAI_CONTROL_TRANSPORT", "SSE")
    assert control_transport() == "sse"
    monkeypatch.setenv("BYOAI_CONTROL_TRANSPORT", "nonsense")
    assert control_transport() == "auto"
    monkeypatch.setenv("BYOAI_CONTROL_LEASE_S", "20")
    assert control_lease_override_s() == 20.0
    monkeypatch.setenv("BYOAI_CONTROL_LEASE_S", "0")
    assert control_lease_override_s() is None


def test_a_host_set_lease_overrides_the_one_coriqo_announces():
    async def go():
        client = StubClient([[ControlEvent("lease", {"lease_s": 15, "expires_in_s": 30})], "hang"])
        sleep, _ = _no_sleep()
        channel = ControlChannel(client, transport="auto", lease_override_s=8, sleep=sleep)  # type: ignore[arg-type]
        gate = SpyGate("ag1")
        channel.attach(gate)  # type: ignore[arg-type]
        await _settle(lambda: gate.beats)
        assert gate.beats == [8]
        await channel.detach(gate)  # type: ignore[arg-type]
    asyncio.run(go())


# --- 6. the stream parser and refusals --------------------------------------------------------------------------------

def _client(handler, tmp_path) -> AsyncCoriqoAgentsClient:
    key = load_or_create_device_key(tmp_path)
    identity = CoriqoIdentity.from_device(
        base_url="https://coriqo.test", device_id=key.device_id, signer=key, tenant_slug="bank")
    return AsyncCoriqoAgentsClient(identity, http_client=httpx.AsyncClient(
        base_url="https://coriqo.test", transport=httpx.MockTransport(handler)))


def test_the_stream_is_signed_and_parsed(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["headers"] = dict(request.headers)
        seen["path"] = request.url.path
        body = (
            "retry: 3000\n\n"
            "event: lease\ndata: {\"lease_s\":15,\"expires_in_s\":30}\n\n"
            ": a comment\n\n"
            "id: 7-0\nevent: snapshot_invalidate\ndata: {\"agent_id\":\"ag1\"}\n\n"
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body.encode())

    async def go():
        client = _client(handler, tmp_path)
        out = [e async for e in client.open_control_stream(last_event_id="3-0")]
        assert [e.event for e in out] == ["lease", "snapshot_invalidate"]
        assert out[1].data == {"agent_id": "ag1"} and out[1].id == "7-0"
        assert seen["path"] == "/api/v1/agent-runtime/control/stream"
        assert seen["headers"]["last-event-id"] == "3-0"
        assert "x-coriqo-signature" in seen["headers"] and "x-api-key" not in seen["headers"]
    asyncio.run(go())


@pytest.mark.parametrize("status, exc", [(409, ControlChannelOff), (404, ControlChannelOff), (429, ControlChannelBusy)])
def test_refusals_are_named(status, exc, tmp_path):
    def handler(request):
        return httpx.Response(status, json={"detail": "off for this workspace"}, headers={"retry-after": "12"})

    async def go():
        client = _client(handler, tmp_path)
        with pytest.raises(exc) as info:
            async for _ in client.open_control_stream():
                pass
        assert "off for this workspace" in info.value.detail
        if exc is ControlChannelBusy:
            assert info.value.retry_after == 12.0
    asyncio.run(go())

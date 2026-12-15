"""The live stop channel client: an optional accelerator for the mandate refresh.

Pulling the mandate stays the source of truth. Every :class:`~byoai.recorder.mandate.MandateGate` refreshes its
mandate on an interval, and that is how a suspension, a resume or a changed mandate reaches an agent host. This
channel only shortens the wait. Coriqo holds a server-sent event stream open and sends two things:

``snapshot_invalidate``
    "This agent's mandate changed; fetch it now." The gate fetches through its normal signed mandate read and
    decides from the snapshot it gets back. The event itself decides nothing, so a forged or replayed event costs
    one extra fetch and cannot stop or start an agent.

``lease``
    A heartbeat that proves Coriqo can still reach this host. It feeds the gate's dead-man lease (see
    :meth:`~byoai.recorder.mandate.MandateGate.control_beat`): a host that hears nothing from Coriqo, neither a
    heartbeat nor a successful mandate fetch, for longer than the lease is no longer under control.

The channel is off unless Coriqo's administrator turns it on for the workspace. A Coriqo that has no channel, or
has it switched off, answers 409 or 404 and the host goes on pulling, with a re-check every few minutes. A host
that cannot hold the stream open (a proxy that buffers or blocks server-sent events, an outage, a limit) goes on
pulling too: a dropped stream changes nothing about enforcement. Nothing here is a runtime dependency on Coriqo
that was not already there.

Settings (environment):

``BYOAI_CONTROL_TRANSPORT``
    ``auto`` (default): use the stream when Coriqo offers it and fall back to pulling. ``sse``: the same, and warn
    when the channel is not available. ``poll``: never open a stream.
``BYOAI_CONTROL_LEASE_S``
    Seconds the gate waits for any sign of Coriqo before it counts as out of contact. Unset, it follows the lease
    Coriqo announces in each heartbeat. Setting it makes the lease this host's own choice.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import TYPE_CHECKING, Any

from .coriqo_async import (
    AsyncCoriqoAgentsClient,
    ControlChannelBusy,
    ControlChannelOff,
    RetryPolicy,
)

if TYPE_CHECKING:
    from .mandate import MandateGate

__all__ = [
    "ControlChannel",
    "ControlTransport",
    "channel_for",
    "control_lease_override_s",
    "control_transport",
]

log = logging.getLogger(__name__)


class ControlTransport:
    AUTO = "auto"
    SSE = "sse"
    POLL = "poll"


#: Seconds to wait before looking again once Coriqo says the channel is off.
OFF_RECHECK_S = 300.0
#: Backoff between reconnects: exponential with jitter, the same shape the client uses for its reads.
RECONNECT_POLICY = RetryPolicy(attempts=1_000_000, base_delay=1.0, max_delay=60.0, jitter=0.5)
#: Read timeout on an open stream, as a multiple of the heartbeat interval Coriqo announced. Coriqo sends a
#: heartbeat every interval, so two intervals of silence mean the stream is blocked or buffered (a corporate
#: proxy that inspects TLS, for example), not merely quiet.
SILENCE_FACTOR = 2.0
#: Used until the first heartbeat names the interval: twice Coriqo's default of 15 s.
DEFAULT_SILENCE_S = 30.0
#: Longest heartbeat interval believed from the wire (Coriqo's own limit is 120 s).
MAX_HEARTBEAT_S = 120.0
#: A connection must stay up this long before its backoff starts over.
STABLE_AFTER_S = 30.0


async def _within_silence(stream: Any, window: Callable[[], float]) -> AsyncIterator[Any]:
    """Yield the stream's events, raising ``TimeoutError`` when none arrives within ``window()`` seconds. The
    window is read before every event, so it follows the heartbeat interval Coriqo announces (two intervals)
    rather than the value the connection was opened with."""
    iterator = stream.__aiter__()
    try:
        while True:
            try:
                event = await asyncio.wait_for(iterator.__anext__(), window())
            except StopAsyncIteration:
                return
            except asyncio.TimeoutError as exc:
                # On Python 3.10 asyncio.TimeoutError is not the builtin
                # TimeoutError, so re-raise as the builtin that _is_silence and
                # the callers below look for. A no-op on 3.11+, where they are
                # the same class.
                raise TimeoutError("no control event within the silence window") from exc
            yield event
    finally:
        aclose = getattr(iterator, "aclose", None)
        if aclose is not None:
            await aclose()


def _is_silence(exc: BaseException) -> bool:
    """A read timeout on the open stream (httpx.ReadTimeout or the stdlib's), as opposed to a refused connection."""
    return isinstance(exc, TimeoutError) or type(exc).__name__ == "ReadTimeout"


def control_transport() -> str:
    value = (os.getenv("BYOAI_CONTROL_TRANSPORT") or "").strip().lower()
    return value if value in (ControlTransport.AUTO, ControlTransport.SSE, ControlTransport.POLL) else ControlTransport.AUTO


def control_lease_override_s() -> float | None:
    raw = (os.getenv("BYOAI_CONTROL_LEASE_S") or "").strip()
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        log.warning("coriqo: BYOAI_CONTROL_LEASE_S=%r is not a number; following Coriqo's lease", raw)
        return None
    if not 1.0 <= value <= 3600.0:
        log.warning("coriqo: BYOAI_CONTROL_LEASE_S=%r is outside 1 to 3600 seconds; following Coriqo's lease", raw)
        return None
    return value


class ControlChannel:
    """One stream per Coriqo device identity, shared by every gate in the process that uses it."""

    def __init__(
        self,
        client: AsyncCoriqoAgentsClient,
        *,
        transport: str | None = None,
        lease_override_s: float | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        off_recheck_s: float = OFF_RECHECK_S,
    ) -> None:
        self._client = client
        self._transport = transport or control_transport()
        self._lease_override_s = lease_override_s if lease_override_s is not None else control_lease_override_s()
        self._sleep = sleep
        self._off_recheck_s = off_recheck_s
        self._gates: dict[str, MandateGate] = {}
        self._task: asyncio.Task[None] | None = None
        self._last_id: str | None = None
        self._silence_s = DEFAULT_SILENCE_S
        self._warned_off = False
        self._warned_blocked = False
        #: ``"connecting"``, ``"live"``, ``"off"`` or ``"down"``; for diagnostics and tests.
        self.state = "connecting"

    @property
    def transport(self) -> str:
        return self._transport

    @property
    def enabled(self) -> bool:
        return self._transport != ControlTransport.POLL

    # -- gates -------------------------------------------------------------

    def attach(self, gate: MandateGate) -> None:
        """Start listening for this gate's agent. The first gate starts the stream."""
        if not self.enabled or gate.agent_id is None:
            return
        self._gates[gate.agent_id] = gate
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def detach(self, gate: MandateGate) -> None:
        if gate.agent_id is not None and self._gates.get(gate.agent_id) is gate:
            del self._gates[gate.agent_id]
        if not self._gates:
            task, self._task = self._task, None
            for key, ch in list(_channels.items()):
                if ch is self:
                    del _channels[key]  # the next gate builds a fresh channel on its own client and loop
            if task is not None:
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):  # noqa: BLE001 - shutting down
                    pass

    def _each_gate(self, call: Callable[[MandateGate], None]) -> None:
        for gate in list(self._gates.values()):
            try:
                call(gate)
            except Exception:  # noqa: BLE001 - one gate must not break the stream for the others
                log.exception("coriqo: a gate failed to handle a control event")

    # -- the loop ----------------------------------------------------------

    async def _run(self) -> None:
        attempt = 0
        loop = asyncio.get_running_loop()
        while self._gates:
            delay: float | None = None
            live_since: float | None = None
            try:
                self.state = "connecting"
                stream = self._client.open_control_stream(
                    last_event_id=self._last_id, read_timeout_s=self._silence_s
                )
                async for event in _within_silence(stream, lambda: self._silence_s):
                    if self.state != "live":
                        # The stream is open and Coriqo is talking: anything this host missed while it was away
                        # is replayed, and a refetch covers whatever the replay could not (no Last-Event-ID yet).
                        self.state = "live"
                        live_since = loop.time()
                        self._warned_off = False
                        self._warned_blocked = False
                        self._each_gate(lambda g: g.control_invalidate(None))
                    if event.id:
                        self._last_id = event.id
                    if event.event == "closed":
                        reason = event.data.get("reason")
                        if reason in ("revoked", "address_not_allowed"):
                            delay = self._off_recheck_s
                            if reason == "address_not_allowed":
                                log.warning(
                                    "coriqo: the live stop channel was closed because this host's address is not on the "
                                    "workspace's inbound allowlist; pulling the mandate instead, checking again every %d s",
                                    int(self._off_recheck_s),
                                )
                        break
                    self._handle(event.event, event.data)
            except asyncio.CancelledError:
                raise
            except ControlChannelOff as exc:
                self.state = "off"
                self._warn_off(exc)
                delay = self._off_recheck_s
            except ControlChannelBusy as exc:
                self.state = "down"
                delay = max(exc.retry_after or 0.0, RECONNECT_POLICY.delay_for(attempt))
                attempt += 1
            except Exception as exc:  # noqa: BLE001 - any failure means "keep pulling"
                self.state = "down"
                if _is_silence(exc):
                    self._warn_blocked()
                log.debug("coriqo: live stop channel dropped (%s: %s); pulling continues", type(exc).__name__, exc)
            if live_since is not None and loop.time() - live_since >= STABLE_AFTER_S:
                attempt = 0  # a connection that held for a while was healthy; one that flaps keeps backing off
            self._each_gate(lambda g: g.control_down())
            if not self._gates:
                return
            if delay is None:
                delay = RECONNECT_POLICY.delay_for(attempt)
                attempt += 1
            await self._sleep(delay)

    def _warn_blocked(self) -> None:
        """One clear line per outage: the stream opened but nothing arrived in two heartbeat intervals."""
        if not self._warned_blocked:
            log.warning(
                "coriqo: no event or heartbeat on the live stop channel for %d s, so a proxy or firewall is probably "
                "blocking or buffering it; pulling the mandate on its normal interval instead (a stop then takes up to "
                "one refresh interval) and retrying with backoff",
                int(self._silence_s),
            )
        self._warned_blocked = True

    def _warn_off(self, exc: ControlChannelOff) -> None:
        if self._transport == ControlTransport.SSE and not self._warned_off:
            log.warning(
                "coriqo: BYOAI_CONTROL_TRANSPORT=sse but Coriqo has no live stop channel for this host (%s); "
                "pulling the mandate instead, and checking again every %d s",
                exc.detail,
                int(self._off_recheck_s),
            )
        self._warned_off = True

    def _handle(self, name: str, data: dict[str, Any]) -> None:
        if name == "lease":
            window = self._lease_override_s
            if window is None:
                announced = data.get("expires_in_s")
                window = float(announced) if isinstance(announced, (int, float)) and announced > 0 else None
            if window is not None:
                # A value from the wire never switches the dead-man lease off: same bounds as the env override.
                window = min(max(window, 1.0), 3600.0)
            lease_s = data.get("lease_s")
            if isinstance(lease_s, (int, float)) and lease_s > 0:
                self._silence_s = min(max(5.0, float(lease_s) * SILENCE_FACTOR), 2 * MAX_HEARTBEAT_S)
            if window is not None:
                self._each_gate(lambda g, w=window: g.control_beat(w))
        elif name == "snapshot_invalidate":
            agent_id = data.get("agent_id")
            if isinstance(agent_id, str) and agent_id in self._gates:
                self._gates[agent_id].control_invalidate(agent_id)


_channels: dict[tuple[str, str], ControlChannel] = {}


def channel_for(client: AsyncCoriqoAgentsClient) -> ControlChannel | None:
    """The shared channel for this client's device, or ``None`` when ``BYOAI_CONTROL_TRANSPORT=poll`` or the
    identity cannot sign (a static key never opens a stream)."""
    if control_transport() == ControlTransport.POLL:
        return None
    try:
        signer = client.identity.require_enforcement()
        key = (str(client.identity.base_url), signer.public_key_b64)
    except Exception:  # noqa: BLE001 - no device identity, no channel
        return None
    channel = _channels.get(key)
    if channel is None:
        channel = _channels[key] = ControlChannel(client)
    return channel


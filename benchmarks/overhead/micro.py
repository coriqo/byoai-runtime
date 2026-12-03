"""In-process micro-benchmarks of the pieces behind one coriqo-mcp decision.

Runs under the interpreter being tested. Prints one JSON object to stdout:
``{component: [ns, ...]}`` (raw per-call samples). The driver (run.py) calls it
once per run and per SQLite synchronous level; the level is applied by
sqlite_patch from BENCH_SQLITE_SYNCHRONOUS, so the ledger components show what
that level costs. Heartbeats are off in this process (the driver sets
BYOAI_RECORDER_HEARTBEAT_SECONDS=0) so nothing else writes to the ledger.

Components (all timed per call with perf_counter_ns; set-up is outside the timer):
  timer_floor          two back-to-back clock reads: the cost of measuring
  json_roundtrip       parse_message + dump_message of one request (what the relay does)
  args_hash_small      arguments_sha256 of a small arguments object
  args_hash_10KB       ... of a 10 KB one
  decision_rules_1/20/200   Interposer.gate_request, no ledger, N allowed tools (call hits the last)
  decision_ledger_nocp      gate_request + ledger write, no checkpointer (what the README test measured)
  decision_ledger_cp        gate_request + ledger write + checkpointer (what coriqo-mcp ships)
  ledger_append        Ledger.append of a prebuilt event
  checkpoint_emit      Checkpointer.flush() after one appended event (sign + write)
  heartbeat_append     build_heartbeat_event + Ledger.append_stamped
  capture_<mode>_<size>  Recorder.record of one event payload (the provider-proxy path),
                       payload modes hash-only / redacted / full, 1 KB and 100 KB
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sqlite_patch  # noqa: E402

sqlite_patch.install()

from byoai.integrations.coriqo_mcp import (  # noqa: E402
    Interposer,
    arguments_sha256,
    dump_message,
    parse_message,
)
from byoai.recorder.canonical import canonicalize, sha256_hex  # noqa: E402
from byoai.recorder.checkpoint import Checkpointer  # noqa: E402
from byoai.recorder.denial_latch import denial_latch  # noqa: E402
from byoai.recorder.extract import PartialEvent  # noqa: E402
from byoai.recorder.heartbeat import build_heartbeat_event  # noqa: E402
from byoai.recorder.integration import Recorder  # noqa: E402
from byoai.recorder.keys import load_or_create_device_key  # noqa: E402
from byoai.recorder.ledger import Ledger  # noqa: E402
from byoai.recorder.mandate import MandateGate  # noqa: E402
from byoai.recorder.mandate_file import load_mandate_text  # noqa: E402
from byoai.recorder.redact import PayloadMode  # noqa: E402
from byoai.recorder.schema import EVENT_SCHEMA_VERSION, AgentEvent, EventKind  # noqa: E402
from byoai.recorder.verdicts import VerdictRecorder, use_verdict_recorder  # noqa: E402

perf_ns = time.perf_counter_ns


def mandate_text(rules: int) -> str:
    names = [f"tool_{i:03d}" for i in range(rules - 1)] + ["search"]
    return ("spec: coriqo.mandate/v1\nagent:\n  name: bench-agent\nmode: enforce\n"
            "on_stale_snapshot: fail_closed\ntools:\n"
            f"  allowed: [{', '.join(names)}]\n  prohibited: [delete_account]\non_violation: deny\n")


def make_gate(rules: int) -> MandateGate:
    loaded = load_mandate_text(mandate_text(rules))

    async def same(_etag):
        return None, loaded.sha256

    gate = MandateGate(same, agent_id=loaded.agent_name)
    gate.apply_snapshot(loaded.payload(), etag=loaded.sha256)
    return gate


def request(i: int, pad: int = 0) -> dict:
    args = {"query": "quarterly fees", "limit": 10}
    if pad:
        args["pad"] = "p" * pad
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call",
            "params": {"name": "search", "arguments": args}}


def timed(n: int, warmup: int, fn, prep=None) -> list[int]:
    out: list[int] = []
    for i in range(warmup + n):
        arg = prep(i) if prep else i
        t0 = perf_ns()
        fn(arg)
        t1 = perf_ns()
        if i >= warmup:
            out.append(t1 - t0)
    return out


def event(device_id: str, i: int, payload: dict) -> AgentEvent:
    return AgentEvent(
        schema_version=EVENT_SCHEMA_VERSION, event_id=f"bench-{i}-{random.getrandbits(48):x}",
        device_id=device_id, session_id="bench", seq=0, kind=EventKind.MANDATE_VERDICT.value,
        ts_device="2026-01-01T00:00:00.000Z", ts_monotonic_ns=perf_ns(), tool_use_id=None,
        tool_name="search", payload=payload, payload_hash=sha256_hex(canonicalize(payload)),
        model=None, provider="bench", trace_id="t" * 32, span_id="s" * 16)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--calls", type=int, default=1400)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--work", default=tempfile.mkdtemp())
    a = ap.parse_args()
    n, w = a.calls, a.warmup
    work = Path(a.work)
    results: dict[str, list[int]] = {}
    denial_latch().reset()

    def comp(name: str, fn) -> None:
        results[name] = fn()

    line = json.dumps(request(1)).encode() + b"\n"
    big = request(1, 10 * 1024)

    def timer_floor() -> list[int]:
        out = []
        for _ in range(n):
            t0 = perf_ns()
            t1 = perf_ns()
            out.append(t1 - t0)
        return out

    comps = {
        "timer_floor": timer_floor,
        "json_roundtrip": lambda: timed(n, w, lambda _: dump_message(parse_message(line))),
        "args_hash_small": lambda: timed(n, w, lambda _: arguments_sha256(request(1)["params"]["arguments"])),
        "args_hash_10KB": lambda: timed(n, w, lambda _: arguments_sha256(big["params"]["arguments"])),
    }
    for rules in (1, 20, 200):
        def dec(rules=rules) -> list[int]:
            ip = Interposer(make_gate(rules))
            msg = request(1)
            return timed(n, w, lambda _: ip.gate_request(msg))
        comps[f"decision_rules_{rules}"] = dec

    def ledger_comp(with_cp: bool, kind: str):
        def run() -> list[int]:
            d = work / f"{kind}-{with_cp}"
            key = load_or_create_device_key(d)
            ledger = Ledger(d / "ledger.db", key.device_id)
            cp = Checkpointer(ledger, key) if with_cp else None
            ip = Interposer(make_gate(1))
            msg = request(1)
            with use_verdict_recorder(VerdictRecorder(ledger=ledger, checkpointer=cp)):
                out = timed(n, w, lambda _: ip.gate_request(msg))
            ledger.close()
            return out
        return run

    comps["decision_ledger_nocp"] = ledger_comp(False, "dl")
    comps["decision_ledger_cp"] = ledger_comp(True, "dl")

    def ledger_append() -> list[int]:
        d = work / "la"
        key = load_or_create_device_key(d)
        ledger = Ledger(d / "ledger.db", key.device_id)
        evs = [event(key.device_id, i, {"verdict": "allowed", "tool": "search", "i": i})
               for i in range(n + w)]
        out = timed(n, w, lambda ev: ledger.append(ev), prep=lambda i: evs[i])
        ledger.close()
        return out

    def checkpoint_emit() -> list[int]:
        d = work / "cp"
        key = load_or_create_device_key(d)
        ledger = Ledger(d / "ledger.db", key.device_id)
        cp = Checkpointer(ledger, key, every_events=10**9, every_seconds=10**9)

        def prep(i: int):
            entry = ledger.append(event(key.device_id, i, {"i": i}))
            cp.note(entry.seq)
            return None

        out = timed(n, w, lambda _: cp.flush(), prep=prep)
        ledger.close()
        return out

    def heartbeat_append() -> list[int]:
        d = work / "hb"
        key = load_or_create_device_key(d)
        ledger = Ledger(d / "ledger.db", key.device_id)

        def one(_):
            ledger.append_stamped(lambda last: build_heartbeat_event(
                key.device_id, last, 900.0, time.time()))

        out = timed(n, w, one)
        ledger.close()
        return out

    comps["ledger_append"] = ledger_append
    comps["checkpoint_emit"] = checkpoint_emit
    comps["heartbeat_append"] = heartbeat_append

    def capture(mode: PayloadMode, size: int):
        def run() -> list[int]:
            d = work / f"cap-{mode.value}-{size}"
            rec = Recorder(dir=d, payload_mode=mode)
            text = "".join(random.Random(7).choice("abcdefghij klmnop") for _ in range(size))
            parts = [PartialEvent(session_id="bench", kind=EventKind.MESSAGE.value,
                                  ts_device="2026-01-01T00:00:00.000Z", ts_monotonic_ns=perf_ns(),
                                  tool_use_id=None, tool_name=None,
                                  payload={"role": "user", "text": text, "i": 0}, model="m",
                                  trace_id="t" * 32, span_id="s" * 16) for _ in range(1)]
            calls = n if size <= 1024 else max(n // 4, 300)  # 100 KB calls cost milliseconds
            out = timed(calls, w // 4, lambda _: rec.record(parts[0]))
            rec.close()
            return out
        return run

    if os.environ.get("BENCH_SQLITE_SYNCHRONOUS", "NORMAL").upper() == "NORMAL":
        # Payload modes do not depend on the synchronous level: measured once, as shipped.
        for mode in (PayloadMode.HASH_ONLY, PayloadMode.REDACTED, PayloadMode.FULL):
            for size, label in ((1024, "1KB"), (100 * 1024, "100KB")):
                comps[f"capture_{mode.value}_{label}"] = capture(mode, size)

    names = list(comps)
    random.Random(a.seed).shuffle(names)
    for name in names:
        # Ledger-free components do not depend on the synchronous level; the
        # driver keeps them from the NORMAL pass only (see summarize.py).
        comp(name, comps[name])
    json.dump(results, sys.stdout)


if __name__ == "__main__":
    asyncio.run(asyncio.sleep(0))  # make sure an event loop policy exists on all platforms
    main()

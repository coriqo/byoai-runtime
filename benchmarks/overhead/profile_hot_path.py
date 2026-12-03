"""cProfile of one coriqo-mcp decision with the ledger on (the hot path).

Runs under the interpreter being tested:

    python benchmarks/overhead/profile_hot_path.py [--calls 20000] [--sync NORMAL] > profile.txt

Prints the functions with the most own time (tottime) and cumulative time for
``Interposer.gate_request`` + ledger write + checkpointer note. cProfile adds
overhead of its own to every Python call, so read the *ranking and shares*, not
the absolute microseconds (the micro-benchmarks have the real figures).
"""

from __future__ import annotations

import argparse
import cProfile
import io
import os
import pstats
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sqlite_patch  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--calls", type=int, default=20000)
ap.add_argument("--sync", default=None)
ap.add_argument("--top", type=int, default=25)
a = ap.parse_args()
sqlite_patch.install(a.sync)
os.environ.setdefault("BYOAI_RECORDER_HEARTBEAT_SECONDS", "0")

from micro import make_gate, request  # noqa: E402

from byoai.integrations.coriqo_mcp import Interposer  # noqa: E402
from byoai.recorder.checkpoint import Checkpointer  # noqa: E402
from byoai.recorder.keys import load_or_create_device_key  # noqa: E402
from byoai.recorder.ledger import Ledger  # noqa: E402
from byoai.recorder.verdicts import VerdictRecorder, use_verdict_recorder  # noqa: E402

d = Path(tempfile.mkdtemp(prefix="profile-"))
key = load_or_create_device_key(d)
ledger = Ledger(d / "ledger.db", key.device_id)
ip = Interposer(make_gate(1))
msg = request(1)
prof = cProfile.Profile()
with use_verdict_recorder(VerdictRecorder(ledger=ledger, checkpointer=Checkpointer(ledger, key))):
    for _ in range(500):
        ip.gate_request(msg)
    prof.enable()
    for _ in range(a.calls):
        ip.gate_request(msg)
    prof.disable()
ledger.close()
for sort in ("tottime", "cumulative"):
    buf = io.StringIO()
    pstats.Stats(prof, stream=buf).strip_dirs().sort_stats(sort).print_stats(a.top)
    print(f"=== sorted by {sort}, {a.calls} calls, sync={a.sync or 'NORMAL (shipped)'} ===")
    print(buf.getvalue())

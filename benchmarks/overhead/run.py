#!/usr/bin/env python3
"""Overhead benchmark for byoai-runtime (coriqo-mcp and the recorder).

One command:

    python3 benchmarks/overhead/run.py all --python /path/to/venv/bin/python \\
        --wheel dist/byoai_runtime-0.1.0-py3-none-any.whl --label azure-d8als

Sub-commands: env, micro, matrix, soak, summarize, all. See benchmarks/README.md.
The driver itself uses only the standard library; the interpreter given with
--python is the one under test (it must have byoai-runtime[coriqo-mcp,recorder]).
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from array import array
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.setswitchinterval(0.0005)

import conditions  # noqa: E402
import envinfo  # noqa: E402
import load  # noqa: E402

REPO = HERE.parent.parent
WARMUP = 200


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


# -- setup -------------------------------------------------------------------


def mandate_text(rules: int) -> str:
    names = [f"tool_{i:03d}" for i in range(rules - 1)] + ["search"]
    allowed = ", ".join(names)
    return ("spec: coriqo.mandate/v1\nagent:\n  name: bench-agent\nmode: enforce\n"
            "on_stale_snapshot: fail_closed\ntools:\n"
            f"  allowed: [{allowed}]\n  prohibited: [delete_account]\non_violation: deny\n")


class Ctx:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out = Path(args.out)
        self.work = Path(args.work_dir)
        self.work.mkdir(parents=True, exist_ok=True)
        self.pys: dict[str, str] = {"default": args.python}
        for item in args.py or []:
            label, path = item.split("=", 1)
            self.pys[label] = path
        self.mandates: dict[int, str] = {}

    def python(self, label: str) -> str | None:
        return self.pys["default"] if label == "default" else self.pys.get(label)

    def mandate(self, rules: int) -> str:
        if rules not in self.mandates:
            p = self.work / f"mandate-{rules}.yaml"
            p.write_text(mandate_text(rules))
            self.mandates[rules] = str(p)
        return self.mandates[rules]


def clean_env(cond: conditions.Cond) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("BYOAI_") and not k.startswith("BENCH_") and k != "PYTHONPATH"}
    if cond.hb is not None:
        env["BYOAI_RECORDER_HEARTBEAT_SECONDS"] = cond.hb
    if cond.sync:
        env["BENCH_SQLITE_SYNCHRONOUS"] = cond.sync
    return env


# -- one arm -----------------------------------------------------------------


def run_arm(ctx: Ctx, cond: conditions.Cond, arm: str, rnd: int, calls: int,
            soak_monitor: bool = False) -> dict[str, object]:
    py = ctx.python(cond.py)
    assert py, f"no interpreter for {cond.py}"
    through = arm == "through" and not cond.aa
    env = clean_env(cond)
    rec_dir = tempfile.mkdtemp(prefix="rec-", dir=ctx.work)
    server = [py, str(HERE / "bench_server.py")]
    total = cond.calls(calls) + WARMUP
    procs: list[subprocess.Popen] = []
    steal0, load0, t_wall0 = envinfo.proc_stat_cpu(), envinfo.loadavg(), time.time()
    rec: dict[str, object] = {"cond": cond.id, "arm": arm, "round": rnd, "calls": total - WARMUP,
                              "warmup": WARMUP}
    try:
        if cond.transport == "stdio":
            if through:
                argv = [py, str(HERE / "launcher.py"), "--mandate", ctx.mandate(cond.rules)]
                argv += ["--recorder-dir", rec_dir] if cond.record else ["--no-record"]
                argv += ["--"] + server
            else:
                argv = server
            proc = load.spawn_stdio(argv, env)
            procs.append(proc)
            load.handshake(proc)
            line = load.make_request(cond.result_bytes, cond.args_bytes, cond.tool)
            if cond.mode == "open":
                res = load.run_open(proc, total=total, warmup=WARMUP, rate=cond.rate, line=line)
            else:
                res = load.run_pipelined(proc, total=total, warmup=WARMUP, conc=cond.conc,
                                         line=line)
            rec["rss_kb_interposer"] = load.rss_kb(proc.pid) if through else None
            rec["exit_code"] = load.stop_stdio(proc)
        else:
            up = load.free_port()
            s = subprocess.Popen([py, str(HERE / "http_server.py"), str(up)], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(s)
            load.wait_port(up)
            port = up
            if through:
                port = load.free_port()
                argv = [py, str(HERE / "launcher.py"), "--mandate", ctx.mandate(cond.rules),
                        "--http", "--upstream", f"http://127.0.0.1:{up}",
                        "--listen", f"127.0.0.1:{port}"]
                argv += ["--recorder-dir", rec_dir] if cond.record else ["--no-record"]
                p = subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
                procs.append(p)
                load.wait_port(port)
            res = load.run_http_closed(port, total=total, warmup=WARMUP, conc=cond.conc,
                                       body=load.make_body(cond.result_bytes, cond.args_bytes, cond.tool))
            if through:
                rec["rss_kb_interposer"] = load.rss_kb(procs[-1].pid)
            rec["exit_code"] = 0
    except Exception as exc:  # noqa: BLE001 - a failed arm is data, not a crash
        rec["fatal"] = f"{type(exc).__name__}: {exc}"
        res = load.Result()
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    p.kill()
    steal1 = envinfo.proc_stat_cpu()
    rec.update({
        "samples_ns": list(res.samples_ns),
        "lateness_ns": list(res.lateness_ns) if res.lateness_ns else None,
        "errors": res.errors, "timeouts": res.timeouts, "first_error": res.first_error,
        "wall_s": round(res.wall_s, 3), "sent": res.sent, "received": res.received,
        "steal": envinfo.steal_delta(steal0, steal1),
        "loadavg_before": load0, "t_start": t_wall0,
        "ledger": load.ledger_stats(rec_dir) if (through and cond.record
                                                 and cond.transport == "stdio") else None,
    })
    shutil.rmtree(rec_dir, ignore_errors=True)
    return rec


# -- matrix ------------------------------------------------------------------


def raw_file(ctx: Ctx, name: str) -> Path:
    d = ctx.out / "raw"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{name}.jsonl.gz"


def done_keys(path: Path) -> set[tuple[int, str, str]]:
    keys: set[tuple[int, str, str]] = set()
    if path.exists():
        try:
            with gzip.open(path, "rt") as fh:
                for line in fh:
                    r = json.loads(line)
                    keys.add((r["round"], r["cond"], r["arm"]))
        except (OSError, EOFError, json.JSONDecodeError):
            pass
    return keys


def cmd_matrix(ctx: Ctx) -> None:
    a = ctx.args
    groups = set(a.groups.split(","))
    if "py" in groups:
        groups_py = [lbl for lbl in ("3.12", "3.13") if lbl in ctx.pys]
        if not groups_py:
            log("no --py 3.12=... / 3.13=... given: skipping the python-version group")
    conds = [c for c in conditions.build(groups, open_seconds=a.open_seconds,
                                         hb_seconds=a.hb_seconds)
             if ctx.python(c.py)]
    if a.only:
        conds = [c for c in conds if c.id in set(a.only.split(","))]
    log(f"matrix: {len(conds)} conditions x 2 arms x {a.rounds} rounds, {a.calls} calls per arm")
    path = raw_file(ctx, "matrix")
    done = done_keys(path)
    t_begin = time.time()
    deadline = t_begin + a.max_minutes * 60 if a.max_minutes else None
    with gzip.open(path, "at") as out:
        for rnd in range(a.rounds):
            order = list(conds)
            random.Random(1000 + rnd).shuffle(order)
            round_t = time.time()
            for idx, cond in enumerate(order):
                arms = ["direct", "through"] if (rnd + idx) % 2 == 0 else ["through", "direct"]
                for arm in arms:
                    if (rnd, cond.id, arm) in done:
                        continue
                    r = run_arm(ctx, cond, arm, rnd, a.calls)
                    out.write(json.dumps(r) + "\n")
                    out.flush()
                    expected_denials = cond.tool != "search" and r["errors"] == r["calls"] + WARMUP
                    if r.get("fatal") or (r["errors"] and not expected_denials) or r["timeouts"]:
                        log(f"  !! round {rnd} {cond.id}/{arm}: fatal={r.get('fatal')} "
                            f"errors={r['errors']} timeouts={r['timeouts']} {r['first_error']}")
            elapsed = time.time() - t_begin
            log(f"round {rnd + 1}/{a.rounds} done in {time.time() - round_t:.0f}s "
                f"(total {elapsed / 60:.1f} min, load {envinfo.loadavg()})")
            if deadline and time.time() + (time.time() - round_t) > deadline:
                log(f"stopping after round {rnd + 1}: --max-minutes {a.max_minutes} would be exceeded")
                break


# -- micro, env, soak ----------------------------------------------------------


def cmd_micro(ctx: Ctx) -> None:
    a = ctx.args
    path = raw_file(ctx, "micro")
    py = ctx.python("default")
    log(f"micro: {a.micro_runs} runs x {a.micro_calls} calls per component")
    with gzip.open(path, "wt") as out:
        for r in range(a.micro_runs):
            for sync in ("NORMAL", "FULL", "EXTRA"):
                wd = tempfile.mkdtemp(prefix="micro-", dir=ctx.work)
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith(("BYOAI_", "BENCH_")) and k != "PYTHONPATH"}
                env["BYOAI_RECORDER_HEARTBEAT_SECONDS"] = "0"
                env["BENCH_SQLITE_SYNCHRONOUS"] = sync
                p = subprocess.run([py, str(HERE / "micro.py"), "--calls", str(a.micro_calls),
                                    "--seed", str(r), "--work", wd], env=env,
                                   capture_output=True, text=True)
                shutil.rmtree(wd, ignore_errors=True)
                if p.returncode != 0:
                    log(f"micro run {r}/{sync} failed: {p.stderr[-500:]}")
                    continue
                rec = json.loads(p.stdout)
                rec.update({"run": r, "sync": sync})
                out.write(json.dumps(rec) + "\n")
            if (r + 1) % 5 == 0:
                log(f"micro run {r + 1}/{a.micro_runs}")


def cmd_env(ctx: Ctx) -> None:
    py = ctx.python("default")
    info = envinfo.capture(work_dir=str(ctx.work), python=py, repo=REPO, wheel=ctx.args.wheel,
                           fsync_samples=1000)
    info["label"] = ctx.args.label
    info["python_versions"] = {lbl: envinfo.python_info(p) for lbl, p in ctx.pys.items()}
    info["command"] = " ".join(sys.argv)
    info["groups"] = ctx.args.groups
    ctx.out.mkdir(parents=True, exist_ok=True)
    (ctx.out / "env.json").write_text(json.dumps(info, indent=2))
    log(f"env written; fsync p50 {info['fsync_probe'].get('fsync_ms', {}).get('p50')} ms, "
        f"p99 {info['fsync_probe'].get('fsync_ms', {}).get('p99')} ms")


def cmd_soak(ctx: Ctx) -> None:
    a = ctx.args
    cond = conditions.Cond(id="soak", group="soak", mode="open", rate=a.soak_rate,
                           seconds=a.soak_minutes * 60, hb=str(a.soak_hb))
    py = ctx.python("default")
    rec_dir = tempfile.mkdtemp(prefix="soak-", dir=ctx.work)
    env = clean_env(cond)
    argv = [py, str(HERE / "launcher.py"), "--mandate", ctx.mandate(1), "--recorder-dir", rec_dir,
            "--", py, str(HERE / "bench_server.py")]
    log(f"soak: {a.soak_minutes} min at {a.soak_rate}/s, heartbeat {a.soak_hb}s, ledger {rec_dir}")
    proc = load.spawn_stdio(argv, env)
    load.handshake(proc)
    series: list[dict[str, object]] = []
    stop = threading.Event()
    t0 = time.time()

    def monitor() -> None:
        while not stop.wait(10):
            row: dict[str, object] = {"t_s": round(time.time() - t0, 1),
                                      "rss_kb": load.rss_kb(proc.pid)}
            for suffix, key in (("", "db_bytes"), ("-wal", "wal_bytes")):
                try:
                    row[key] = os.path.getsize(os.path.join(rec_dir, "ledger.db" + suffix))
                except OSError:
                    row[key] = None
            row["steal_cpu"] = envinfo.proc_stat_cpu()
            row["loadavg"] = envinfo.loadavg()
            series.append(row)

    threading.Thread(target=monitor, daemon=True).start()
    total = cond.calls(0) + WARMUP
    steal0 = envinfo.proc_stat_cpu()
    res = load.run_open(proc, total=total, warmup=WARMUP, rate=cond.rate,
                        line=load.make_request(1024, 0))
    stop.set()
    rss_end = load.rss_kb(proc.pid)
    code = load.stop_stdio(proc)
    rec = {"cond": cond.label(), "samples_ns": list(res.samples_ns),
           "lateness_ns": list(res.lateness_ns), "errors": res.errors, "timeouts": res.timeouts,
           "first_error": res.first_error, "wall_s": res.wall_s, "exit_code": code,
           "series": series, "rss_kb_end": rss_end,
           "steal": envinfo.steal_delta(steal0, envinfo.proc_stat_cpu()),
           "ledger": load.ledger_stats(rec_dir)}
    with gzip.open(raw_file(ctx, "soak"), "wt") as fh:
        fh.write(json.dumps(rec) + "\n")
    shutil.rmtree(rec_dir, ignore_errors=True)
    log(f"soak done: {res.received} replies, errors {res.errors}, timeouts {res.timeouts}")


def cmd_env_after(ctx: Ctx) -> None:
    """Cumulative CPU counters (incl. steal) and load at the end, next to env.json's start values."""
    (ctx.out / "env-after.json").write_text(json.dumps({
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "proc_stat_cpu": envinfo.proc_stat_cpu(), "loadavg": envinfo.loadavg(),
        "top_by_cpu": envinfo.top_processes()}, indent=2))


def cmd_summarize(ctx: Ctx) -> None:
    import summarize

    summarize.main(ctx.out)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("command", choices=["env", "micro", "matrix", "soak", "summarize", "all"])
    p.add_argument("--python", default=sys.executable,
                   help="interpreter under test (has byoai-runtime[coriqo-mcp,recorder])")
    p.add_argument("--py", action="append", metavar="3.12=/path/python",
                   help="more interpreters for the python-version group (repeatable)")
    p.add_argument("--wheel", help="the wheel installed in --python (recorded with its sha256)")
    p.add_argument("--label", default=socket.gethostname().split(".")[0])
    p.add_argument("--out", help="results directory (default benchmarks/results/<date>-<label>)")
    p.add_argument("--work-dir", help="where ledgers are written: put it on the disk under test "
                   "(default: a directory under the system temp dir)")
    p.add_argument("--groups", default="calib,core,conc,open,hb,py,http")
    p.add_argument("--only", help="comma-separated condition ids (debug)")
    p.add_argument("--rounds", type=int, default=15)
    p.add_argument("--calls", type=int, default=1500, help="measured calls per arm (closed loop)")
    p.add_argument("--open-seconds", type=float, default=10.0)
    p.add_argument("--hb-seconds", type=float, default=12.0)
    p.add_argument("--max-minutes", type=float, default=0, help="stop starting new rounds after this")
    p.add_argument("--micro-runs", type=int, default=15)
    p.add_argument("--micro-calls", type=int, default=1400)
    p.add_argument("--soak-minutes", type=float, default=10)
    p.add_argument("--soak-rate", type=int, default=100)
    p.add_argument("--soak-hb", type=float, default=30)
    p.add_argument("--skip", default="", help="with `all`: comma list of env,micro,matrix,soak")
    return p


def main() -> None:
    args = parser().parse_args()
    args.out = args.out or str(HERE.parent / "results" /
                               f"{time.strftime('%Y-%m-%d')}-{args.label}")
    # Always a fresh directory of our own inside --work-dir (or the temp dir), and only that
    # one is deleted at the end: a --work-dir the user named is never removed.
    base = args.work_dir or tempfile.gettempdir()
    Path(base).mkdir(parents=True, exist_ok=True)
    args.work_dir = tempfile.mkdtemp(prefix="byoai-bench-", dir=base)
    ctx = Ctx(args)
    Path(args.out).mkdir(parents=True, exist_ok=True)
    steps = {"env": cmd_env, "micro": cmd_micro, "matrix": cmd_matrix, "soak": cmd_soak,
             "summarize": cmd_summarize}
    try:
        if args.command == "all":
            skip = set(args.skip.split(","))
            for name in ("env", "micro", "matrix", "soak"):
                if name not in skip:
                    log(f"== {name}")
                    steps[name](ctx)
            cmd_env_after(ctx)
            cmd_summarize(ctx)
        else:
            steps[args.command](ctx)
    finally:
        shutil.rmtree(ctx.work, ignore_errors=True)


if __name__ == "__main__":
    main()

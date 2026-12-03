"""Turn raw/*.jsonl.gz into summary.json and summary.md. Standard library only."""

from __future__ import annotations

import gzip
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import conditions  # noqa: E402
import stats  # noqa: E402

NS_MS = 1e-6
QS = (0.5, 0.9, 0.99, 0.999)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    with gzip.open(path, "rt") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def ms(x: float, d: int = 3) -> str:
    return f"{x * NS_MS:.{d}f}"


def ci(pair: list[float], d: int = 3) -> str:
    return f"[{pair[0] * NS_MS:.{d}f}, {pair[1] * NS_MS:.{d}f}]"


def sgn(x: float, d: int = 3) -> str:
    return f"{x * NS_MS:+.{d}f}"


def analyse_condition(cid: str, rows: list[dict], resamples: int) -> dict:
    by_round: dict[int, dict[str, dict]] = defaultdict(dict)
    failed = []
    for r in rows:
        if r.get("fatal") or not r["samples_ns"]:
            failed.append({"round": r["round"], "arm": r["arm"], "fatal": r.get("fatal"),
                           "first_error": r.get("first_error")})
            continue
        by_round[r["round"]][r["arm"]] = r
    rounds = sorted(k for k, v in by_round.items() if "direct" in v and "through" in v)
    d_runs = [by_round[k]["direct"]["samples_ns"] for k in rounds]
    t_runs = [by_round[k]["through"]["samples_ns"] for k in rounds]
    out: dict = {"id": cid, "pairs": len(rounds), "failed_arms": failed,
                 "errors": sum(r["errors"] for r in rows),
                 "timeouts": sum(r["timeouts"] for r in rows)}
    if not rounds:
        return out
    pd = [x for r in d_runs for x in r]
    pt = [x for r in t_runs for x in r]
    out["calls_per_arm"] = len(pt)
    out["direct"] = stats.summarize(pd)
    out["through"] = stats.summarize(pt)
    out["through_trimmed_copy"] = stats.summarize(stats.trimmed_copy(pt, 0.001))
    out["overhead"] = stats.paired_overhead(d_runs, t_runs, quantiles=QS, resamples=resamples)
    out["through_p50_run_spread"] = stats.spread(stats.run_quantiles(t_runs, 0.5))
    out["direct_p50_run_spread"] = stats.spread(stats.run_quantiles(d_runs, 0.5))
    steals = [r["steal"]["steal_pct"] for k in rounds for r in by_round[k].values() if r.get("steal")]
    out["steal_pct"] = ({"median": statistics.median(steals), "max": max(steals)} if steals else None)
    late = [x for k in rounds for x in (by_round[k]["through"].get("lateness_ns") or [])]
    out["generator_lateness_ms"] = ({"p50": stats.percentile(sorted(late), .5) * NS_MS,
                                     "p99": stats.percentile(sorted(late), .99) * NS_MS,
                                     "max": max(late) * NS_MS} if late else None)
    kinds: dict[str, list[int]] = defaultdict(list)
    cps, dbs, rss = [], [], []
    for k in rounds:
        t = by_round[k]["through"]
        led = t.get("ledger")
        if led:
            for kind, c in (led.get("events_by_kind") or {}).items():
                kinds[kind].append(c)
            cps.append(led.get("checkpoints", 0))
            dbs.append(led.get("db_bytes", 0) + led.get("wal_bytes", 0))
        if t.get("rss_kb_interposer"):
            rss.append(t["rss_kb_interposer"])
    if kinds:
        out["ledger_events_per_run_median"] = {k: statistics.median(v) for k, v in kinds.items()}
        out["checkpoints_per_run_median"] = statistics.median(cps)
        out["ledger_bytes_per_run_median"] = statistics.median(dbs)
    if rss:
        out["interposer_rss_kb_median"] = statistics.median(rss)
    return out


def micro_analysis(rows: list[dict]) -> dict:
    """component -> sync level -> pooled summary (us) and run spread of p50."""
    acc: dict[str, dict[str, list[list[int]]]] = defaultdict(lambda: defaultdict(list))
    ledgerless = {"timer_floor", "json_roundtrip", "args_hash_small", "args_hash_10KB",
                  "decision_rules_1", "decision_rules_20", "decision_rules_200"}
    for r in rows:
        for comp, samples in r.items():
            if comp in ("run", "sync"):
                continue
            if comp in ledgerless and r["sync"] != "NORMAL":
                continue
            acc[comp][r["sync"]].append(samples)
    out: dict = {}
    for comp, per in acc.items():
        out[comp] = {}
        for sync, runs in per.items():
            pooled = [x for r in runs for x in r]
            s = stats.summarize(pooled)
            s["runs"] = len(runs)
            s["p50_run_spread"] = stats.spread(stats.run_quantiles(runs, 0.5))
            out[comp][sync] = s
    return out


def soak_analysis(rows: list[dict]) -> dict | None:
    if not rows:
        return None
    r = rows[0]
    samples = r["samples_ns"]
    rate = r["cond"].get("rate", 100)
    per_min = rate * 60
    windows = []
    for i in range(0, len(samples), per_min):
        w = samples[i:i + per_min]
        if len(w) >= per_min // 2:
            s = stats.summarize(w)
            windows.append({"minute": i // per_min + 1, "n": len(w), "p50_ms": s["p50"] * NS_MS,
                            "p99_ms": s["p99"] * NS_MS, "p99.9_ms": s["p99.9"] * NS_MS,
                            "max_ms": s["max"] * NS_MS})
    series = r.get("series") or []
    first = next((s for s in series if s.get("rss_kb")), None)
    last = next((s for s in reversed(series) if s.get("rss_kb")), None)
    return {"cond": r["cond"], "replies": len(samples), "errors": r["errors"],
            "timeouts": r["timeouts"], "first_error": r["first_error"], "wall_s": r["wall_s"],
            "windows": windows, "overall": stats.summarize(samples),
            "rss_kb_first_sample": first["rss_kb"] if first else None,
            "rss_kb_last_sample": last["rss_kb"] if last else None,
            "rss_kb_end": r.get("rss_kb_end"), "ledger": r.get("ledger"),
            "steal": r.get("steal"), "series": series,
            "lateness_p99_ms": stats.percentile(sorted(r["lateness_ns"]), .99) * NS_MS
            if r.get("lateness_ns") else None}


# -- markdown ----------------------------------------------------------------


def md_env(env: dict) -> list[str]:
    tp = env.get("target_python", {})
    fs = env.get("fsync_probe", {})
    f1 = fs.get("fsync_ms", {})
    f2 = fs.get("fdatasync_ms", {})
    mnt = env.get("work_dir_mount", {})
    mem = env.get("memory_bytes")
    lines = [
        f"- Label: `{env.get('label')}`, host `{env.get('host')}`, captured {env.get('captured_at_utc')}",
        f"- CPU: {env.get('cpu_model')}; {env.get('vcpus')} vCPU; hypervisor flag: {env.get('hypervisor_flag')}; "
        f"memory {mem / 2**30:.1f} GiB" if mem else f"- CPU: {env.get('cpu_model')}",
        f"- OS / kernel: {env.get('os')} / {env.get('kernel')} ({env.get('machine')})",
        f"- CPU frequency: governor {env.get('cpu_freq', {}).get('governor')}, "
        f"{env.get('cpu_freq', {}).get('note') or 'cpufreq interface present'}",
        f"- Python under test: {tp.get('impl')} {tp.get('version')}; byoai-runtime {tp.get('byoai')}; "
        f"SQLite {tp.get('sqlite')}; cryptography {tp.get('cryptography')}",
        f"- byoai git sha: `{env.get('byoai_git_sha')}`; wheel sha256: "
        f"`{(env.get('wheel') or {}).get('sha256')}`",
        f"- Ledger directory device: `{mnt.get('source')}` ({mnt.get('fstype')}), "
        f"rotational {mnt.get('rotational')}, free {env.get('disk_free_gb')} GB",
        f"- fsync of a 512 B append on that device (1000 samples): p50 {f1.get('p50')} ms, "
        f"p99 {f1.get('p99')} ms, max {f1.get('max')} ms"
        + (f"; fdatasync p50 {f2.get('p50')} ms, p99 {f2.get('p99')} ms" if f2 else ""),
        f"- Timer: {env.get('timer', {}).get('clock')}; back-to-back read cost p50 "
        f"{env.get('timer', {}).get('back_to_back_ns', {}).get('p50')} ns",
        f"- Load average at start: {env.get('loadavg')}",
    ]
    svc = env.get("other_services", {})
    if svc.get("docker_ps"):
        lines.append("- Containers running: " + "; ".join(x.split("\t")[0] for x in svc["docker_ps"]))
    elif svc.get("docker_note"):
        lines.append(f"- Containers: {svc['docker_note']}")
    top = svc.get("top_by_cpu")
    if top:
        lines.append("- Busiest processes at start: " + " | ".join(t.strip() for t in top[1:6]))
    return lines


def headline_table(rows: list[dict]) -> list[str]:
    hdr = ("| Condition | pairs | calls/arm | direct p50 | through p50 | overhead p50 (median of pairs, 95% CI) "
           "| direct p99 | through p99 | overhead p99 (median of pairs, 95% CI) | overhead p99.9 (pooled) "
           "| through max | errors / timeouts |")
    sep = "|" + "---|" * 12
    out = [hdr, sep]
    for a in rows:
        if "direct" not in a:
            out.append(f"| {a['id']} | 0 | | | | | | | | | | no complete pair; failed arms {len(a['failed_arms'])} |")
            continue
        o = a["overhead"]
        out.append(
            f"| {a['id']} | {a['pairs']} | {a['calls_per_arm']} | {ms(a['direct']['p50'])} | "
            f"{ms(a['through']['p50'])} | {sgn(o['p50']['pair_median'])} {ci(o['p50']['pair_median_ci95'])} | "
            f"{ms(a['direct']['p99'])} | {ms(a['through']['p99'])} | "
            f"{sgn(o['p99']['pair_median'])} {ci(o['p99']['pair_median_ci95'])} | "
            f"{sgn(o['p99.9']['pooled'])} | {ms(a['through']['max'], 1)} | "
            f"{a['errors']} / {a['timeouts']} |")
    return out


def variance_table(rows: list[dict]) -> list[str]:
    out = ["| Condition | through p50 across runs: min / median / max | direct p50 across runs: min / median / max "
           "| overhead p50 across pairs: min / median / max | overhead p99 across pairs: min / median / max "
           "| overhead p50, pooled (cluster-bootstrap 95% CI) | overhead p99, pooled (cluster-bootstrap 95% CI) |",
           "|" + "---|" * 7]
    for a in rows:
        if "direct" not in a:
            continue
        o = a["overhead"]
        t, d = a["through_p50_run_spread"], a["direct_p50_run_spread"]
        s50, s99 = o["p50"]["pair_spread"], o["p99"]["pair_spread"]
        out.append(
            f"| {a['id']} | {ms(t['min'])} / {ms(t['median'])} / {ms(t['max'])} | "
            f"{ms(d['min'])} / {ms(d['median'])} / {ms(d['max'])} | "
            f"{sgn(s50['min'])} / {sgn(s50['median'])} / {sgn(s50['max'])} | "
            f"{sgn(s99['min'])} / {sgn(s99['median'])} / {sgn(s99['max'])} | "
            f"{sgn(o['p50']['pooled'])} {ci(o['p50']['pooled_ci95'])} | "
            f"{sgn(o['p99']['pooled'])} {ci(o['p99']['pooled_ci95'])} |")
    return out


def tail_table(rows: list[dict]) -> list[str]:
    out = ["| Condition | through p90 | p99 | p99.9 | max | mean | stdev | mean without slowest 0.1% (trimmed copy) | stdev trimmed copy "
           "| steal % median / max | generator lateness p99 (open loop) |",
           "|" + "---|" * 11]
    for a in rows:
        if "direct" not in a:
            continue
        t, tt = a["through"], a["through_trimmed_copy"]
        st = a.get("steal_pct")
        late = a.get("generator_lateness_ms")
        out.append(
            f"| {a['id']} | {ms(t['p90'])} | {ms(t['p99'])} | {ms(t['p99.9'])} | {ms(t['max'], 2)} | "
            f"{ms(t['mean'])} | {ms(t['stdev'])} | {ms(tt['mean'])} | {ms(tt['stdev'])} | "
            + (f"{st['median']:.2f} / {st['max']:.2f}" if st else "n/a") + " | "
            + (f"{late['p99']:.3f} ms" if late else "") + " |")
    return out


def micro_table(micro: dict) -> list[str]:
    out = ["| Component | synchronous | runs | calls | p50 us | p90 us | p99 us | p99.9 us | max us | p50 across runs (min / max) us |",
           "|" + "---|" * 10]
    for comp in sorted(micro):
        for sync in ("NORMAL", "FULL", "EXTRA"):
            s = micro[comp].get(sync)
            if not s:
                continue
            sp = s["p50_run_spread"]
            out.append(f"| {comp} | {sync if comp not in ('timer_floor','json_roundtrip','args_hash_small','args_hash_10KB','decision_rules_1','decision_rules_20','decision_rules_200') else 'n/a'} | {s['runs']} | "
                       f"{int(s['n'])} | {s['p50']/1e3:.1f} | {s['p90']/1e3:.1f} | {s['p99']/1e3:.1f} | "
                       f"{s['p99.9']/1e3:.1f} | {s['max']/1e3:.0f} | {sp['min']/1e3:.1f} / {sp['max']/1e3:.1f} |")
    return out


def main(out_dir: Path, resamples: int = 1000) -> None:
    out_dir = Path(out_dir)
    env_path = out_dir / "env.json"
    env = json.loads(env_path.read_text()) if env_path.exists() else {}
    matrix = read_jsonl(out_dir / "raw" / "matrix.jsonl.gz")
    by_cond: dict[str, list[dict]] = defaultdict(list)
    for r in matrix:
        by_cond[r["cond"]].append(r)
    order = [c.id for c in conditions.build({"calib", "core", "conc", "open", "hb", "py", "http"})]
    analysed = [analyse_condition(cid, by_cond[cid], resamples) for cid in order if cid in by_cond]
    micro = micro_analysis(read_jsonl(out_dir / "raw" / "micro.jsonl.gz"))
    soak = soak_analysis(read_jsonl(out_dir / "raw" / "soak.jsonl.gz"))
    (out_dir / "summary.json").write_text(json.dumps(
        {"env": env, "conditions": analysed, "micro": micro, "soak": soak}, indent=1))

    L: list[str] = []
    L += [f"# Overhead benchmark results: {env.get('label')}", "",
          "Generated by `benchmarks/overhead/summarize.py` from `raw/`. All times are milliseconds unless a "
          "column says us. Overhead = through coriqo-mcp minus direct, paired by round.", "",
          "## Environment", ""] + md_env(env) + [""]
    pairs = [a["pairs"] for a in analysed if "direct" in a]
    if pairs:
        L += [f"Rounds completed per condition: min {min(pairs)}, max {max(pairs)} "
              f"(target 15; `--max-minutes` stops early and says so in the run log).", ""]
    failed = [a for a in analysed if a["failed_arms"]]
    if failed:
        L += ["**Failed arms (no samples):** " + "; ".join(
            f"{a['id']} ({len(a['failed_arms'])})" for a in failed), ""]
    L += ["## Headline: added latency per condition", "",
          "Conditions that are not the baseline change exactly one thing from it (1 KB result, "
          "1 allowed tool, ledger on, synchronous=NORMAL as shipped, default heartbeat, stdio, "
          "1 request at a time). The overhead columns are the median over rounds of the paired "
          "difference, with a bootstrap 95% CI over rounds.", ""] + headline_table(analysed) + [""]
    L += ["## Run-to-run variance and pooled overhead", ""] + variance_table(analysed) + [""]
    L += ["## Tails of the through-interposer arm (untrimmed, with a trimmed copy for comparison)", ""] + tail_table(analysed) + [""]
    if micro:
        L += ["## In-process pieces (micro-benchmarks)", ""] + micro_table(micro) + [""]
    if soak:
        L += ["## Soak", "",
              f"{soak['replies']} replies in {soak['wall_s']:.0f} s; errors {soak['errors']}, "
              f"timeouts {soak['timeouts']}; RSS first/last sample {soak['rss_kb_first_sample']} / "
              f"{soak['rss_kb_last_sample']} KB; ledger {soak['ledger']}; steal {soak['steal']}.", "",
              "| minute | n | p50 ms | p99 ms | p99.9 ms | max ms |", "|---|---|---|---|---|---|"]
        for w in soak["windows"]:
            L.append(f"| {w['minute']} | {w['n']} | {w['p50_ms']:.3f} | {w['p99_ms']:.3f} | "
                     f"{w['p99.9_ms']:.3f} | {w['max_ms']:.2f} |")
        L.append("")
    (out_dir / "summary.md").write_text("\n".join(L))
    print(f"wrote {out_dir / 'summary.md'}", file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))

# Overhead benchmark for `coriqo-mcp` and the recorder

This directory holds a reproducible latency benchmark of what byoai-runtime
adds to a tool call. It exists to check the README's "Overhead, measured"
section (`README.md`, under `coriqo-mcp`) against a controlled machine, and to
give anyone a harness they can run on their own hardware.

The older scripts in this directory (`bench_runtime.py`, `loadtest.py`, ...)
measure the provider runtime and HTTP transports and are described in
`RESULTS.md`. They are unrelated to this benchmark. Everything for this one is
in `benchmarks/overhead/`. It is not under `tests/`, so CI does not run it.

## What is measured

| | Question | How |
|---|---|---|
| **Through vs direct** | How much latency does a `tools/call` pick up when it goes through `coriqo-mcp` instead of straight to the MCP server? | The same client sends the same request to (a) a minimal echo server directly, (b) `coriqo-mcp --mandate ... -- <same server>`. Per-call latency is recorded for each arm. |
| **In-process pieces** | Where does the time go inside one decision? | `micro.py` times the pieces in isolation: JSON parse and re-encode, argument hashing, the mandate decision, a ledger append, a checkpoint, a heartbeat, a provider-proxy capture. |
| **Soak** | Does it drift, leak or fail over time? | 10 minutes at a fixed rate, with RSS, ledger size and per-minute percentiles. |

The unit of overhead is **through minus direct**, in milliseconds, with the
two arms run back to back in the same round.

## Method

1. **Environment capture** (`env.json`): CPU model, vCPU count, kernel, OS,
   Python and SQLite versions, byoai version, git SHA, wheel SHA-256, CPU
   governor and frequency when readable, memory, the device holding the
   ledger directory, **fsync latency of that device (1000 timed 512-byte
   append+fsync calls; on macOS also `F_FULLFSYNC`)**, timer resolution,
   `/proc/stat` CPU counters including `steal` (noisy-neighbour detector),
   load average, running containers and the busiest processes. Steal is also
   recorded for every individual run (`steal.steal_pct` in the raw files);
   `env-after.json` has the counters at the end.
2. **Per-call timing.** Every call is timed on its own with
   `time.perf_counter_ns` (request written to the pipe up to the reply line
   read), and all samples are stored. The first 200 calls of every run are
   discarded as warm-up. Reply validation happens after the timestamp.
3. **Many independent runs, interleaved.** One *run* is one process lifetime
   (spawn, handshake, warm-up, N measured calls, exit). A *round* runs every
   condition once, in a per-round shuffled order, and within a condition the
   direct and through arms alternate order from round to round. 15 rounds by
   default, 1,500 measured calls per arm, so each arm of each closed-loop
   condition has 22,500 samples. Drift and neighbour noise therefore land on
   both arms of a pair and on every condition equally.
4. **Statistics** (`stats.py`, unit-tested with synthetic data in
   `test_stats.py`). Percentiles are exact, from raw samples, linear
   interpolation between closest ranks (numpy's default). Reported: p50, p90,
   p99, p99.9, max, mean, stdev. Calls inside a run are autocorrelated, so
   every confidence interval **resamples runs, not calls**:
   - *overhead, median of pairs*: for each round, `q(through) - q(direct)`; the
     headline is the median of those 15 differences and a bootstrap 95%
     interval for it (10,000 resamples of the pairs);
   - *overhead, pooled*: `q(all through calls) - q(all direct calls)`, with a
     cluster bootstrap 95% interval (resample whole pairs of runs, 1,000
     times, pool, recompute);
   - run-to-run variance: min / median / max of the per-run values and of the
     per-pair differences.
   With only 15 pairs an interval for p99 is wide on purpose; that is what 15
   runs can support. No outlier is removed from any headline figure. The only
   trimmed number is a clearly labelled copy (mean and stdev without the
   slowest 0.1%) shown next to the untrimmed one.
5. **Closed loop and open loop.** Closed loop keeps `conc` requests in
   flight: 1 (one at a time), 8, 32. `coriqo-mcp` over stdio serves one host
   connection, so "clients" are requests in flight on that connection. Open
   loop sends on a fixed schedule (200 and 500 requests/s) whatever the server
   is doing, and measures each latency from the **scheduled** send time, so a
   stall cannot hide itself (coordinated omission). The open-loop generator is
   a single thread with non-blocking pipes and a busy poll; its own lateness
   is recorded per request and reported (p99 of a few microseconds on the
   machines tried).
6. **Calibration** (conditions `calib`): `aa-null` runs the *direct path
   against itself* (an A/A test: the overhead must come out at zero within its
   interval, otherwise the harness is the signal); `deny-path` calls a
   prohibited tool, so the interposer answers without reaching the server.
   `errors` in that row are the denials, by design. The `timer_floor` micro
   component and `env.json`'s timer block give the cost of measuring.
7. **Failures are data.** Errors (a reply that is not a successful tool
   result), timeouts (no reply; a watchdog kills a process that is silent for
   20 s), and failed arms are counted and printed next to every row.

### The matrix

Baseline: stdio, one request at a time, 1 KB result, a mandate with 1 allowed
tool, ledger on with the shipped SQLite setting (`synchronous=NORMAL`, WAL),
default heartbeat (900 s), checkpoints and signing on (always on). Every other
condition changes one thing.

| Group | Conditions |
|---|---|
| `core` | `baseline`; result size 100 B / 10 KB / 100 KB; mandate with 20 / 200 allowed tools (the call hits the last entry, the worst case for the tuple scan); request arguments 10 KB / 100 KB; `ledger-off` (`--no-record`); `sync-FULL`, `sync-EXTRA`; `hb-off` (`BYOAI_RECORDER_HEARTBEAT_SECONDS=0`); `hb-0.25s` (a deliberately extreme heartbeat) |
| `conc` | 8 and 32 requests in flight |
| `open` | open loop at 200 and 500 requests/s, and 500 requests/s with `sync-FULL` and with the ledger off |
| `hb` | 500 requests/s for 12 s per run with heartbeat at the default 900 s, off, and every 5 s (the ledger's heartbeat count is read back after each run to prove heartbeats happened) |
| `py` | the baseline under Python 3.12 and 3.13 (3.11 is the baseline interpreter) |
| `http` | `coriqo-mcp --http` in front of a minimal HTTP server, 1 and 8 clients |
| `calib` | `aa-null`, `deny-path` |

**Durability.** The ledger sets `PRAGMA synchronous=NORMAL` with
`journal_mode=WAL` and nothing in byoai-runtime changes it (no setting, no
environment variable). With WAL and NORMAL a commit is not fsynced; SQLite
fsyncs when it checkpoints the WAL. The strongest SQLite offers is `EXTRA`.
To measure what a stronger setting would cost, `sqlite_patch.py` rewrites that
one pragma in the benchmarked process (`BENCH_SQLITE_SYNCHRONOUS=FULL|EXTRA`).
**That is a benchmark-only patch, not a shipped feature.** On macOS
`synchronous=FULL` does not force the drive cache either (that needs
`PRAGMA fullfsync`), so a laptop's FULL numbers say little about FULL on Linux.

**Payload modes.** `BYOAI_RECORDER_PAYLOAD_MODE` (`hash-only`, `redacted`,
`full`) applies to the provider-proxy capture path (`Recorder.record`), not to
`coriqo-mcp`: the MCP interposer records one verdict per call (tool name,
decision, the SHA-256 of the arguments) whatever that variable says, and never
reads tool results. The three modes are therefore measured as `capture_*`
micro components, not as `coriqo-mcp` conditions.

**What the tool-result size changes.** `coriqo-mcp` relays results as lines;
it parses and re-encodes only requests. Result size therefore shows up as
relay cost (and as the pipe's cost, which the direct arm also pays), while
**request** size shows up in the hash (`args-*` conditions).

### What this does not measure

- Network, TLS, the MCP server's real work, or an LLM. The echo server does no
  I/O, so these numbers are the interposer's cost on its own, and a real tool
  call is usually thousands of times longer.
- A ledger that has grown large: every run starts from a fresh ledger. The
  soak covers one hour-scale growth (about 60,000 rows).
- Decisions shipped to Coriqo (needs an enrolled device); the benchmark runs
  the default "decisions stay in the local ledger" mode.
- The OpenTelemetry trace-reading path. It is not in the request path of the
  agent at all (it reads traces after the fact), so there is nothing to time
  per call; see the verdict in the results summary for what can honestly be
  said about it.

## Reproduce

Requirements: Linux or macOS, `python3` 3.9+, network access to PyPI, the
wheel to test. Build it from the commit under test:

```
python -m build --wheel          # or: uv build --wheel
```

Then one command (creates Python 3.11/3.12/3.13 virtualenvs under
`/tmp/byoai-bench-$USER`, installs the wheel with `coriqo-mcp` and `recorder`
extras, runs everything, writes the results):

```
benchmarks/overhead/run_all.sh dist/byoai_runtime-0.1.0-py3-none-any.whl my-host \
    --work-dir /path/on/the/disk/you/want/to/measure
```

Full run time is about 70-100 minutes with the defaults (see "Timing" below).
Useful options of `run.py` (all pass through `run_all.sh`):

| Option | Effect |
|---|---|
| `--rounds N` / `--calls N` | rounds (default 15) and measured calls per arm (default 1500) |
| `--groups core,conc,open,hb,py,http,calib` | which condition groups |
| `--only id,id` | run just those conditions |
| `--max-minutes M` | do not start a round that would finish after M minutes |
| `--skip env,micro,matrix,soak` | with `all`, skip steps |
| `--soak-minutes`, `--soak-rate`, `--soak-hb` | soak length (10), rate (100/s), heartbeat (30 s) |
| `--out DIR` | results directory (default `benchmarks/results/<date>-<label>`) |

Steps can run on their own: `run.py env|micro|matrix|soak|summarize`. The
matrix is resumable: re-running `matrix` with the same `--out` skips the
(round, condition, arm) triples already in `raw/matrix.jsonl.gz`.
`run.py summarize --out DIR` rebuilds `summary.md` and `summary.json` from the
raw files.

Check the statistics code without running anything:

```
python3 -m pytest benchmarks/overhead/test_stats.py
```

### Results directory

```
benchmarks/results/<date>-<label>/
  env.json            machine, interpreter, byoai, fsync probe, steal counters (start)
  env-after.json      counters at the end
  raw/matrix.jsonl.gz one JSON line per arm: every sample in ns, errors, steal, ledger stats
  raw/micro.jsonl.gz  per-run samples of each in-process component and sync level
  raw/soak.jsonl.gz   the soak's samples and time series
  summary.json        every number in the Markdown, machine-readable
  summary.md          tables
```

### How to read `summary.md`

- **Headline table.** `direct`/`through` columns are pooled over all rounds.
  `overhead p50` is the median over rounds of the paired difference with its
  bootstrap 95% interval; read the interval, not just the point. A condition
  whose interval includes 0 shows no measurable overhead at that quantile.
- **Run-to-run variance.** If "through p50 across runs" has a wide min/max,
  the machine was noisy: do not quote a single number.
- **Tails.** `p99.9` and `max` need care: with 22,500 samples p99.9 rests on
  about 22 calls. A trimmed copy is shown only to tell whether a few spikes
  carry the mean.
- **Closed loop at 8 or 32 in flight.** Latency there is mostly queueing
  (Little's law: in-flight x service time), not a per-call cost. Read the
  overhead at 1 in flight for the per-call cost and the high-concurrency rows
  for the throughput ceiling.
- **Steal %.** Above about 1% a neighbour took CPU during the run; the summary
  prints the median and the maximum per condition.

### Timing

Measured on the laptop used to check the harness: `env` under 1 min, `micro`
about 25 s per run (15 runs: about 6 min), `matrix` about 160 s per round with
5 s open-loop runs (about 200 s per round with the default 10 s; 15 rounds is
about 50 min), `soak` 10 min. Expect 70-100 minutes in total on a Linux VM (a
disk with a slow fsync makes the `sync-FULL`/`EXTRA` conditions the long ones). Use `--max-minutes` to bound the matrix and `--rounds`
to trade interval width for time.

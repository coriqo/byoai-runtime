"""Load generators and process control for the overhead benchmark.

Standard library only. Three ways to drive a server, all timing every call
individually with ``time.perf_counter_ns``:

* ``run_pipelined``: closed loop. ``conc`` requests are always in flight on one
  connection (``conc=1`` is one request at a time). Single thread: no client
  threads, so no client-side GIL noise.
* ``run_open``: open loop. Requests are sent on a fixed schedule whatever the
  server is doing, and each latency is measured from the *scheduled* send time,
  so a stalled server cannot hide its own stall (no coordinated omission).
* ``run_http_closed``: the same closed loop over HTTP keep-alive connections.

A request line is built before its timestamp is taken; the reply is validated
after the timestamp, outside the timed span.
"""

from __future__ import annotations

import http.client
import json
import os
import select
import subprocess
import threading
import time
from array import array
from dataclasses import dataclass, field

perf_ns = time.perf_counter_ns


def make_request(result_bytes: int, args_bytes: int, tool: str = "search"):
    """Return ``line(i) -> bytes``: a ``tools/call`` request with id ``i``."""
    args: dict[str, object] = {"query": "quarterly fees", "limit": 10, "result_bytes": result_bytes}
    if args_bytes:
        args["pad"] = "p" * args_bytes
    body = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}, separators=(",", ":"))
    pre, post = body.split('"id":0', 1)
    pre_b = (pre + '"id":').encode()
    post_b = (post + "\n").encode()

    def line(i: int) -> bytes:
        return pre_b + str(i).encode() + post_b

    return line


def make_body(result_bytes: int, args_bytes: int, tool: str = "search"):
    """Like make_request, for an HTTP body (no trailing newline)."""
    line = make_request(result_bytes, args_bytes, tool)

    def body(i: int) -> bytes:
        return line(i)[:-1]

    return body


@dataclass
class Result:
    samples_ns: array = field(default_factory=lambda: array("q"))
    lateness_ns: array = field(default_factory=lambda: array("q"))
    errors: int = 0          # replies that were not a successful tool result
    timeouts: int = 0        # requests that never got a reply
    first_error: str | None = None
    wall_s: float = 0.0
    sent: int = 0
    received: int = 0


def _reply_ok(line: bytes) -> bool:
    return line.endswith(b'"isError":false}}\n')


def _reply_id(line: bytes) -> int:
    # b'{"jsonrpc":"2.0","id":123,"result":...'
    start = 22
    return int(line[start:line.index(b",", start)])


class Watchdog:
    """Kills the process when no reply has arrived for ``stall_s`` seconds, so a
    hung server becomes a recorded timeout instead of a hung benchmark."""

    def __init__(self, proc: subprocess.Popen, stall_s: float = 20.0) -> None:
        self.proc, self.stall_s = proc, stall_s
        self.progress = 0
        self.fired = False
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        last, last_t = -1, time.monotonic()
        while not self._stop.wait(1.0):
            if self.progress != last:
                last, last_t = self.progress, time.monotonic()
            elif time.monotonic() - last_t > self.stall_s:
                self.fired = True
                try:
                    self.proc.kill()
                except OSError:
                    pass
                return

    def stop(self) -> None:
        self._stop.set()


def run_pipelined(proc: subprocess.Popen, *, total: int, warmup: int, conc: int,
                  line) -> Result:
    """Closed loop with ``conc`` requests in flight. ``total`` includes warm-up."""
    w, r = proc.stdin, proc.stdout
    assert w is not None and r is not None
    res = Result()
    send_t = array("q", [0]) * total
    wd = Watchdog(proc)
    sent = done = 0
    t_start = time.monotonic()
    try:
        while sent < min(conc, total):
            data = line(sent)
            send_t[sent] = perf_ns()
            w.write(data)
            w.flush()
            sent += 1
        while done < sent:
            reply = r.readline()
            t1 = perf_ns()
            if not reply:
                break
            wd.progress += 1
            done += 1
            try:
                i = _reply_id(reply)
            except ValueError:
                res.errors += 1
                res.first_error = res.first_error or reply[:200].decode("utf-8", "replace")
                i = -1
            if i >= warmup:
                res.samples_ns.append(t1 - send_t[i])
            if not _reply_ok(reply):
                res.errors += 1
                res.first_error = res.first_error or reply[:200].decode("utf-8", "replace")
            if sent < total:
                data = line(sent)
                send_t[sent] = perf_ns()
                w.write(data)
                w.flush()
                sent += 1
    except (BrokenPipeError, OSError) as exc:
        res.first_error = res.first_error or f"pipe: {exc}"
    finally:
        wd.stop()
    res.sent, res.received = sent, done
    res.timeouts = total - done
    if wd.fired:
        res.first_error = res.first_error or "watchdog: no reply for 20 s, process killed"
    res.wall_s = time.monotonic() - t_start
    return res


def run_open(proc: subprocess.Popen, *, total: int, warmup: int, rate: float, line) -> Result:
    """Open loop at ``rate`` requests/s. Latency is measured from the scheduled
    send time, so a stall in the server shows up as latency for every request
    that was due during it (no coordinated omission). ``lateness_ns`` is how
    late each send actually left: the generator's own error.

    One thread, non-blocking pipes, a busy poll when the next send is close:
    no second thread means no GIL hand-off and no ``sleep`` overshoot in the
    timing. It uses one CPU core while it runs. Calls are assumed to complete
    in order (one server process), which the id check enforces.
    """
    import fcntl

    assert proc.stdin and proc.stdout
    wfd, rfd = proc.stdin.fileno(), proc.stdout.fileno()
    for fd in (wfd, rfd):
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)
    res = Result()
    period = int(1e9 / rate)
    t0 = perf_ns() + 50_000_000
    intended = array("q", (t0 + i * period for i in range(total)))
    actual = array("q", [0]) * total
    outbuf, inbuf = bytearray(), bytearray()
    poller = select.poll()
    poller.register(rfd, select.POLLIN)
    next_i = done = 0
    last_progress = time.monotonic()
    t_start = time.monotonic()
    killed = False
    try:
        while done < total:
            now = perf_ns()
            if next_i < total and intended[next_i] <= now:
                data = line(next_i)
                actual[next_i] = perf_ns()
                outbuf += data
                next_i += 1
            if outbuf:
                try:
                    n = os.write(wfd, outbuf)
                    del outbuf[:n]
                except BlockingIOError:
                    pass
            try:
                chunk = os.read(rfd, 1 << 20)
            except BlockingIOError:
                chunk = None
            if chunk == b"":
                break
            if chunk:
                t1 = perf_ns()
                last_progress = time.monotonic()
                inbuf += chunk
                while True:
                    nl = inbuf.find(b"\n")
                    if nl < 0:
                        break
                    reply = bytes(inbuf[:nl + 1])
                    del inbuf[:nl + 1]
                    done += 1
                    try:
                        i = _reply_id(reply)
                    except ValueError:
                        res.errors += 1
                        res.first_error = res.first_error or reply[:200].decode("utf-8", "replace")
                        continue
                    if i >= warmup:
                        res.samples_ns.append(t1 - intended[i])
                        res.lateness_ns.append(actual[i] - intended[i])
                    if not _reply_ok(reply):
                        res.errors += 1
                        res.first_error = res.first_error or reply[:200].decode("utf-8", "replace")
                continue
            if outbuf:
                continue
            # Nothing to do right now: sleep in poll until the next send is close.
            gap = (intended[next_i] - perf_ns()) if next_i < total else 1_000_000_000
            if gap > 1_500_000:
                poller.poll(int((gap - 1_000_000) / 1e6))
            if time.monotonic() - last_progress > 20.0 and done < next_i:
                killed = True
                proc.kill()
                break
    except (BrokenPipeError, OSError) as exc:
        res.first_error = res.first_error or f"pipe: {exc}"
    res.sent, res.received = next_i, done
    res.timeouts = total - done
    if killed:
        res.first_error = res.first_error or "watchdog: no reply for 20 s, process killed"
    res.wall_s = time.monotonic() - t_start
    return res


def run_http_closed(port: int, *, total: int, warmup: int, conc: int, body) -> Result:
    """Closed loop over HTTP/1.1 keep-alive; ``conc`` client threads."""
    res = Result()
    lock = threading.Lock()
    per = total // conc
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    barrier = threading.Barrier(conc)

    def worker(k: int) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        local = array("q")
        errs = 0
        first = None
        try:
            barrier.wait()
            for j in range(per):
                data = body(k * per + j)
                t0 = perf_ns()
                try:
                    conn.request("POST", "/mcp", body=data, headers=headers)
                    resp = conn.getresponse()
                    payload = resp.read()
                    t1 = perf_ns()
                except (OSError, http.client.HTTPException) as exc:
                    errs += 1
                    first = first or f"http: {exc}"
                    conn.close()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                    continue
                if j >= warmup // conc + (1 if warmup % conc else 0):
                    local.append(t1 - t0)
                if resp.status != 200 or b"false}" not in payload[-24:]:
                    errs += 1
                    first = first or f"status {resp.status}: {payload[:120]!r}"
        finally:
            conn.close()
            with lock:
                res.samples_ns.extend(local)
                res.errors += errs
                res.first_error = res.first_error or first
                res.sent += per

    t_start = time.monotonic()
    threads = [threading.Thread(target=worker, args=(k,)) for k in range(conc)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    res.received = res.sent - res.errors
    res.wall_s = time.monotonic() - t_start
    return res


# -- process control ---------------------------------------------------------


def rss_kb(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    try:
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True,
                             text=True, timeout=5).stdout.strip()
        return int(out) if out else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def spawn_stdio(argv: list[str], env: dict[str, str]) -> subprocess.Popen:
    return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, bufsize=1 << 16)


def handshake(proc: subprocess.Popen) -> None:
    """initialize + tools/list, untimed. Fails loudly if the process is not up."""
    assert proc.stdin and proc.stdout
    for n, (mid, method) in enumerate(((10_000_001, "initialize"), (10_000_002, "tools/list"))):
        proc.stdin.write((json.dumps({"jsonrpc": "2.0", "id": mid, "method": method,
                                      "params": {}}) + "\n").encode())
        proc.stdin.flush()
        reply = proc.stdout.readline()
        if not reply or b'"error"' in reply:
            raise RuntimeError(f"handshake {method} failed: {reply[:200]!r}")


def stop_stdio(proc: subprocess.Popen, timeout: float = 30.0) -> int:
    try:
        if proc.stdin:
            proc.stdin.close()
    except OSError:
        pass
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.wait()


def wait_port(port: int, timeout: float = 30.0) -> None:
    import socket

    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open in {timeout}s")


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ledger_stats(rec_dir: str) -> dict[str, object] | None:
    """Row counts by kind, checkpoints and file sizes of a finished run's ledger."""
    import sqlite3

    db = os.path.join(rec_dir, "ledger.db")
    if not os.path.exists(db):
        return None
    out: dict[str, object] = {}
    for suffix, key in (("", "db_bytes"), ("-wal", "wal_bytes")):
        try:
            out[key] = os.path.getsize(db + suffix)
        except OSError:
            out[key] = 0
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        out["events_by_kind"] = dict(conn.execute(
            "SELECT kind, COUNT(*) FROM agent_events GROUP BY kind").fetchall())
        out["checkpoints"] = conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0]
        conn.close()
    except sqlite3.Error as exc:
        out["error"] = str(exc)
    return out

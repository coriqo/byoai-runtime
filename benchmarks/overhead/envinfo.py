"""Capture everything about the machine that could explain a number.

Standard library only. Every probe is read-only and tolerates being absent
(returns None), so the same code runs on a laptop and on a Linux VM.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _read(path: str) -> str | None:
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def _run(argv: list[str], timeout: float = 10.0) -> str | None:
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def cpu_model() -> str | None:
    info = _read("/proc/cpuinfo")
    if info:
        for line in info.splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return _run(["sysctl", "-n", "machdep.cpu.brand_string"])


def memory_bytes() -> int | None:
    info = _read("/proc/meminfo")
    if info:
        for line in info.splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    out = _run(["sysctl", "-n", "hw.memsize"])
    return int(out) if out else None


def os_description() -> str:
    rel = _read("/etc/os-release")
    if rel:
        for line in rel.splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip('"')
    if platform.system() == "Darwin":
        return f"macOS {platform.mac_ver()[0]}"
    return platform.platform()


def cpu_freq_info() -> dict[str, object]:
    base = "/sys/devices/system/cpu/cpu0/cpufreq/"
    return {
        "governor": _read(base + "scaling_governor"),
        "scaling_cur_khz": _read(base + "scaling_cur_freq"),
        "scaling_max_khz": _read(base + "scaling_max_freq"),
        "no_turbo": _read("/sys/devices/system/cpu/intel_pstate/no_turbo"),
        "note": None if os.path.exists(base) else
        "no cpufreq interface (typical for a VM or macOS): frequency is not observable here",
    }


def proc_stat_cpu() -> dict[str, int] | None:
    """Aggregate CPU jiffies from /proc/stat (Linux only), including ``steal``."""
    text = _read("/proc/stat")
    if not text:
        return None
    first = text.splitlines()[0].split()
    names = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
             "guest", "guest_nice"]
    vals = [int(x) for x in first[1:1 + len(names)]]
    return dict(zip(names, vals, strict=False))  # a short /proc/stat line leaves later fields out


def steal_delta(before: dict[str, int] | None, after: dict[str, int] | None) -> dict[str, float] | None:
    if not before or not after:
        return None
    total = sum(after.values()) - sum(before.values())
    steal = after.get("steal", 0) - before.get("steal", 0)
    return {"steal_jiffies": steal, "total_jiffies": total,
            "steal_pct": (100.0 * steal / total) if total > 0 else 0.0}


def loadavg() -> list[float] | None:
    try:
        return list(os.getloadavg())
    except OSError:
        return None


def mount_info(path: str) -> dict[str, object]:
    """Device, filesystem and rotational flag of the device holding ``path``."""
    info: dict[str, object] = {"path": path}
    findmnt = _run(["findmnt", "-n", "-o", "SOURCE,FSTYPE,OPTIONS", "--target", path])
    if findmnt:
        parts = findmnt.split(None, 2)
        info["source"], info["fstype"] = parts[0], parts[1]
        info["options"] = parts[2] if len(parts) > 2 else None
    else:
        df = _run(["df", path])
        if df and len(df.splitlines()) > 1:
            info["source"] = df.splitlines()[1].split()[0]
    src = str(info.get("source") or "")
    if src.startswith("/dev/"):
        dev = os.path.basename(src)
        base = dev.rstrip("0123456789") if not dev.startswith("nvme") else dev.split("p")[0]
        info["rotational"] = _read(f"/sys/block/{base}/queue/rotational")
        info["scheduler"] = _read(f"/sys/block/{base}/queue/scheduler")
        info["write_cache"] = _read(f"/sys/block/{base}/queue/write_cache")
        info["model"] = _read(f"/sys/block/{base}/device/model")
    return info


def fsync_probe(directory: str, samples: int = 1000, size: int = 512) -> dict[str, object]:
    """Time ``samples`` small append+fsync calls on the device holding ``directory``.

    This is the floor for any write that must reach stable storage there. On
    macOS ``os.fsync`` does not force the drive's cache (that needs F_FULLFSYNC),
    so the number is a lower bound there; on Linux it is the real flush.
    """
    from stats import summarize  # local import: harness-only helper

    Path(directory).mkdir(parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="fsync-probe-", dir=directory)
    block = b"x" * size
    out: dict[str, object] = {"directory": directory, "samples": samples, "bytes_each": size}
    try:
        fns = [("fsync", os.fsync), ("fdatasync", getattr(os, "fdatasync", None))]
        full = getattr(__import__("fcntl"), "F_FULLFSYNC", None)
        if full is not None:  # macOS: the call that actually flushes the drive cache
            import fcntl
            fns.append(("fullfsync", lambda f: fcntl.fcntl(f, full)))
        for label, fn in fns:
            if fn is None:
                continue
            lat = []
            for _ in range(samples):
                t0 = time.perf_counter_ns()
                os.write(fd, block)
                fn(fd)
                lat.append(time.perf_counter_ns() - t0)
            s = summarize([x / 1e6 for x in lat])  # ms
            out[label + "_ms"] = {k: round(v, 4) for k, v in s.items()}
    finally:
        os.close(fd)
        os.unlink(path)
    return out


def timer_resolution(samples: int = 200_000) -> dict[str, object]:
    """Back-to-back perf_counter_ns reads: the smallest measurable step, and the
    cost of the timer itself, so a reader can tell the harness floor."""
    from stats import summarize

    deltas = []
    prev = time.perf_counter_ns()
    for _ in range(samples):
        now = time.perf_counter_ns()
        deltas.append(now - prev)
        prev = now
    nonzero = [d for d in deltas if d > 0]
    s = summarize(deltas)
    return {"clock": time.get_clock_info("perf_counter").implementation,
            "reported_resolution_ns": time.get_clock_info("perf_counter").resolution * 1e9,
            "min_nonzero_step_ns": min(nonzero) if nonzero else None,
            "back_to_back_ns": {k: round(v, 1) for k, v in s.items()}}


def top_processes(n: int = 12) -> list[str] | None:
    if sys.platform == "darwin":
        out = _run(["ps", "-Ao", "pid,pcpu,pmem,comm", "-r"])
    else:
        out = _run(["ps", "-eo", "pid,pcpu,pmem,comm", "--sort=-pcpu"])
    return out.splitlines()[: n + 1] if out else None


def other_services() -> dict[str, object]:
    """What else is on the machine (read-only): containers and busy processes."""
    docker = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"])
    return {
        "docker_ps": docker.splitlines() if docker else None,
        "docker_note": None if docker is not None else "docker not available to this user or not installed",
        "top_by_cpu": top_processes(),
        "virtualization": _run(["systemd-detect-virt"]),
    }


def git_sha(repo: Path) -> str | None:
    sha = _run(["git", "-C", str(repo), "rev-parse", "HEAD"])
    dirty = _run(["git", "-C", str(repo), "status", "--porcelain", "--", "src"])
    return None if not sha else sha + ("-dirty" if dirty else "")


def file_sha256(path: str | None) -> str | None:
    if not path or not os.path.exists(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def python_info(python: str) -> dict[str, object]:
    """Version and byoai install of a target interpreter (the one under test)."""
    code = ("import sys, json, importlib.metadata as m;"
            "import byoai, sqlite3;"
            "print(json.dumps({'version': sys.version.split()[0], 'impl': sys.implementation.name,"
            "'byoai': byoai.__version__, 'byoai_file': byoai.__file__,"
            "'sqlite': sqlite3.sqlite_version,"
            "'cryptography': m.version('cryptography'),"
            "'uvicorn': (m.version('uvicorn') if m.distribution('uvicorn') else None)}))")
    out = _run([python, "-c", code])
    try:
        return json.loads(out) if out else {"error": "could not import byoai", "python": python}
    except json.JSONDecodeError:
        return {"error": out}


def capture(*, work_dir: str, python: str, repo: Path, wheel: str | None,
            fsync_samples: int = 1000) -> dict[str, object]:
    return {
        "captured_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": socket.gethostname(),
        "os": os_description(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu_model": cpu_model(),
        "vcpus": os.cpu_count(),
        "memory_bytes": memory_bytes(),
        "cpu_freq": cpu_freq_info(),
        "hypervisor_flag": "hypervisor" in (_read("/proc/cpuinfo") or ""),
        "driver_python": sys.version.split()[0],
        "target_python": python_info(python),
        "byoai_git_sha": git_sha(repo),
        "wheel": {"path": wheel, "sha256": file_sha256(wheel)},
        "work_dir_mount": mount_info(work_dir),
        "fsync_probe": fsync_probe(work_dir, fsync_samples),
        "timer": timer_resolution(),
        "proc_stat_cpu": proc_stat_cpu(),
        "loadavg": loadavg(),
        "cpus_online": os.cpu_count(),
        "disk_free_gb": round(shutil.disk_usage(work_dir).free / 1e9, 1),
        "other_services": other_services(),
    }

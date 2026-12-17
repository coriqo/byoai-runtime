"""See which programs on this computer talk to AI services, with no proxy.

Every 20 seconds it asks the operating system for this user's open TCP connections
(``libproc`` on macOS, ``GetExtendedTcpTable`` on Windows, ``lsof`` elsewhere): which program, which
remote address. No certificate, no proxy setting, no admin rights, and nothing is
decrypted: **what was sent is never seen**. A connection is matched one of three ways:

``program``         a known AI program (Claude Code, Codex, Cursor, ...) has a connection open
``address``         another program is connected to an address only that AI service uses
``shared_address``  the address also serves other sites (Cloudflare and the like): possible
                    AI use, not shown as more than that, and never sent to Coriqo

One ``desktop.net.seen`` ledger row per program, host and day: the host, the program's name
and how it was matched. A row says a connection was open, not that a message was sent.

What it cannot see: a connection that opens and closes between two looks, QUIC (UDP), web
browsers (left to the extension), another user's programs, and a script that calls Gemini,
Bedrock or Azure OpenAI, whose addresses do not tell AI from the vendor's other services.

To know the addresses it looks up the hosts in ``SERVICES`` by DNS about every 30 minutes, so
those names appear in the network's DNS log. ``discovery_mode: "off"`` in the policy stops all
of it. The AI services themselves are never contacted. What the network's resolver can be asked:
one pass of ``len(SERVICES)`` names, one at a time,
at most once a minute and normally once in 30 to 40; a pass stops when the first 3 names get no
answer and the next waits twice as long each time (a network that blocks only some names is
still asked the rest); every computer starts at its own random moment.
"""
from __future__ import annotations

import ipaddress
import os
import random
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, NamedTuple

KIND = "desktop.net.seen"
MATCHES = ("program", "address", "shared_address")
POLL_S = 20
DNS_EVERY_S = 30 * 60
DNS_SPREAD_S = 10 * 60      # added at random, so a whole office never asks at the same moment
DNS_FIRST_WITHIN_S = 60     # the first pass waits a random part of this: everyone logs in at nine
DNS_RETRY_S = 60            # after a failed pass, doubling up to DNS_EVERY_S
DNS_GIVE_UP_AFTER = 3       # names tried with no answer to any: the network or its DNS is down
#: Service addresses rotate: one is remembered this long after DNS last returned it.
ADDRESS_TTL_S = 6 * 3600
#: A program is "connected now" when it was seen this recently.
CURRENT_S = 120
_CMD_TIMEOUT_S = 10

#: Known AI programs, first match wins: (id, name shown, the service it talks to, pattern over
#: the program's full path, lower case with forward slashes).
PROGRAMS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = tuple(
    (i, label, host, re.compile(rx)) for i, label, host, rx in (
        ("claude_code", "Claude Code", "api.anthropic.com",
         r"/claude-code|/\.local/bin/claude(\.exe)?$|/claude/versions/[^/]+$|^claude$"),
        ("claude_desktop", "Claude desktop app", "claude.ai",
         r"/claude\.app/|/anthropicclaude/|/windowsapps/claude_"),
        ("codex", "Codex", "chatgpt.com", r"/codex(-[a-z0-9_-]+)?(\.exe)?$|/codex\.app/"),
        ("chatgpt_desktop", "ChatGPT desktop app", "chatgpt.com",
         r"/chatgpt\.app/|/windowsapps/openai\.chatgpt"),
        ("cursor", "Cursor", "api2.cursor.sh", r"/cursor\.app/|/programs/cursor/|/cursor-agent"),
        ("windsurf", "Windsurf", "server.codeium.com",
         r"/windsurf\.app/|/programs/windsurf/|/\.codeium/"),
        ("github_copilot", "GitHub Copilot", "api.githubcopilot.com",
         r"/copilot-runtime|/copilot-language-server|/copilot-agent|/@github/copilot"),
        ("gemini_cli", "Gemini CLI", "gemini.google.com", r"/gemini-cli/|/bin/gemini$"),
        ("perplexity_desktop", "Perplexity desktop app", "www.perplexity.ai",
         r"/perplexity\.app/|/programs/perplexity/"),
        ("microsoft_copilot", "Microsoft Copilot", "copilot.microsoft.com",
         r"/microsoft copilot\.app/|/windowsapps/microsoft\.copilot_"),
    ))
PROGRAM_LABEL = {i: label for i, label, _, _ in PROGRAMS}

#: AI services found by address: host -> True when its addresses also serve other sites.
#: Hosts inside ``_SHARED_NETS`` count as shared whatever is written here.
SERVICES: dict[str, bool] = {
    "api.anthropic.com": False, "api.githubcopilot.com": False,
    "api.individual.githubcopilot.com": False, "api2.cursor.sh": False,
    "server.codeium.com": False, "api.cohere.com": False, "api.fireworks.ai": False,
    "api.openai.com": True, "chatgpt.com": True, "api.mistral.ai": True, "api.x.ai": True,
    "api.deepseek.com": True, "api.groq.com": True, "openrouter.ai": True,
    "api.together.xyz": True, "api.perplexity.ai": True,
}
#: Cloudflare's published ranges that front the services above.
_SHARED_NETS = tuple(ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "104.24.0.0/14", "162.158.0.0/15", "172.64.0.0/13", "188.114.96.0/20",
    "2606:4700::/32", "2a06:98c0::/29"))

_BROWSER = re.compile(
    r"google chrome|/chrome(\.exe)?$|chromium|firefox|safari|com\.apple\.webkit|microsoft edge|"
    r"/msedge|brave|/arc\.app/|opera|vivaldi|/dia\.app/|/comet\.app/")
_INTERPRETER = re.compile(r"/(node|bun|deno|python[0-9.]*)(\.exe)?$")
_SELF = re.compile(r"/byoai-shield(\.exe)?$|/coriqoshield[^/]*$")
_NAME_DROP = re.compile(r"[^A-Za-z0-9 ._-]")


class Conn(NamedTuple):
    pid: int
    ip: str


class Hit(NamedTuple):
    program: str          # a PROGRAMS id, or the program's file name
    host: str
    match: str


# ---- what the operating system says --------------------------------------

def _run(argv: list[str]) -> str:
    """Output of a system command, "" when it can't run. ``lsof`` exits 1 when some file
    could not be read, with good output all the same, so the exit code is not looked at."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, errors="replace",
                              timeout=_CMD_TIMEOUT_S, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_lsof(text: str) -> list[Conn]:
    """``lsof -F pn``: a ``p<pid>`` line, then one ``n<local>-><remote>`` per connection."""
    out: list[Conn] = []
    pid = 0
    for line in text.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and "->" in line and pid:
            remote = line.split("->", 1)[1].rsplit(":", 1)[0].strip("[]")
            out.append(Conn(pid, remote))
    return out


def parse_socket(raw: bytes) -> str | None:
    """Remote address of an established TCP connection in a macOS ``socket_fdinfo``
    (``<sys/proc_info.h>``), else None."""
    if len(raw) < 348:
        return None
    kind, state = struct.unpack_from("<i", raw, 256)[0], struct.unpack_from("<i", raw, 344)[0]
    if kind != 2 or state != 4:  # SOCKINFO_TCP, TSI_S_ESTABLISHED
        return None
    if raw[288] & 1:  # INI_IPV4: the last 4 of the 16 address bytes
        return str(ipaddress.IPv4Address(raw[308:312]))
    ip = ipaddress.IPv6Address(raw[296:312])
    return str(ip.ipv4_mapped or ip)


def _macos_connections() -> list[Conn]:
    """Straight from libproc, as lsof does it, at about a twentieth of lsof's cost."""
    import ctypes

    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    info, fdinfo = lib.proc_pidinfo, lib.proc_pidfdinfo
    info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    fdinfo.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    pids = (ctypes.c_int * 16384)()
    count = min(lib.proc_listallpids(pids, ctypes.sizeof(pids)), len(pids))
    fds, sock = ctypes.create_string_buffer(8 * 16384), ctypes.create_string_buffer(1024)
    out: list[Conn] = []
    for pid in pids[:max(count, 0)]:
        size = info(pid, 1, 0, fds, len(fds))  # PROC_PIDLISTFDS; 0 for another user's program
        for fd, kind in struct.iter_unpack("<iI", ctypes.string_at(fds, max(size, 0) // 8 * 8)):
            if kind != 2:  # PROX_FDTYPE_SOCKET
                continue
            n = fdinfo(pid, fd, 3, sock, len(sock))  # PROC_PIDFDSOCKETINFO
            ip = parse_socket(ctypes.string_at(sock, max(n, 0)))
            if ip:
                out.append(Conn(pid, ip))
    return out


def parse_tcp_table(raw: bytes, *, v6: bool) -> list[Conn]:
    """Established rows of a ``MIB_TCPTABLE_OWNER_PID`` / ``MIB_TCP6TABLE_OWNER_PID`` buffer."""
    size = 56 if v6 else 24
    if len(raw) < 4:
        return []
    count = min(struct.unpack_from("<I", raw)[0], (len(raw) - 4) // size)
    out: list[Conn] = []
    for i in range(count):
        row = raw[4 + i * size:4 + (i + 1) * size]
        if v6:  # local 16, scope 4, port 4, remote 16, scope 4, port 4, state 4, pid 4
            state, pid = struct.unpack_from("<II", row, 48)
            ip = str(ipaddress.IPv6Address(row[24:40]))
        else:   # state, local, port, remote, port, pid
            state, pid = struct.unpack_from("<I", row)[0], struct.unpack_from("<I", row, 20)[0]
            ip = str(ipaddress.IPv4Address(row[12:16]))
        if state == 5:  # MIB_TCP_STATE_ESTAB
            out.append(Conn(pid, ip))
    return out


def _windows_connections() -> list[Conn]:
    import ctypes
    from ctypes import wintypes

    fn = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable  # type: ignore[attr-defined]
    fn.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                   wintypes.ULONG, ctypes.c_int, wintypes.ULONG)
    fn.restype = wintypes.DWORD
    out: list[Conn] = []
    for family, v6 in ((2, False), (23, True)):  # AF_INET, AF_INET6
        size = wintypes.DWORD(0)
        buf = None
        for _ in range(5):  # the table can grow between asking its size and reading it
            rc = fn(buf, ctypes.byref(size), False, family, 4, 0)  # OWNER_PID_CONNECTIONS
            if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
            buf = ctypes.create_string_buffer(size.value)
        else:
            continue
        if rc == 0 and buf is not None:
            out += parse_tcp_table(buf.raw, v6=v6)
    return out


def connections() -> list[Conn] | None:
    """This user's established TCP connections, or None when the system can't say."""
    if sys.platform == "win32":
        return _windows_connections()
    if sys.platform == "darwin":
        return _macos_connections()
    lsof = next((p for p in ("/usr/sbin/lsof", "/usr/bin/lsof") if os.path.exists(p)), None)
    if lsof is None:
        return None
    return parse_lsof(_run([lsof, "-nPw", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"]))


def _windows_path(pid: int) -> str:
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                               ctypes.POINTER(wintypes.DWORD))
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        return buf.value if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)) else ""
    finally:
        k32.CloseHandle(handle)


def program_paths(pids: Iterable[int]) -> dict[int, str]:
    """Full path of each program. For ``node`` and ``python`` the script they run is used
    instead when it is a known AI tool: only the first two words after the interpreter are
    looked at, in memory, because the rest of a command line can hold what someone typed."""
    pids = sorted(set(pids))
    if not pids:
        return {}
    if sys.platform == "win32":
        return {p: path for p in pids if (path := _windows_path(p))}
    out = _ps(pids, "comm=")
    if sys.platform.startswith("linux"):  # comm is 15 characters there
        for p in pids:
            try:
                out[p] = os.readlink(f"/proc/{p}/exe")
            except OSError:
                pass
    scripts = [p for p, path in out.items() if _INTERPRETER.search(path.lower())]
    for p, args in _ps(scripts, "args=").items():
        for word in args.split()[1:3]:
            if not word.startswith("-") and known_program(word):
                out[p] = word
                break
    return out


def _ps(pids: list[int], column: str) -> dict[int, str]:
    if not pids:
        return {}
    out: dict[int, str] = {}
    for line in _run(["/bin/ps", "-ww", "-o", "pid=", "-o", column,
                      "-p", ",".join(map(str, pids))]).splitlines():
        pid, _, rest = line.strip().partition(" ")
        if pid.isdigit() and rest.strip():
            out[int(pid)] = rest.strip()
    return out


# ---- matching -------------------------------------------------------------

def _norm(path: str) -> str:
    return path.replace("\\", "/").lower()


def known_program(path: str) -> tuple[str, str] | None:
    """(id, host) of a known AI program, or None."""
    p = _norm(path)
    return next(((i, host) for i, _, host, rx in PROGRAMS if rx.search(p)), None)


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _shared(host: str, ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return SERVICES.get(host, True) or any(a.version == n.version and a in n for n in _SHARED_NETS)


def match(conn: Conn, path: str, addresses: dict[str, str]) -> Hit | None:
    """What one connection says, or None when it is not (known to be) AI. ``addresses`` maps
    a remote address to the service it was looked up for."""
    if not path or not _public(conn.ip):
        return None  # loopback and the local network: Shield's own proxy, a database, a printer
    p = _norm(path)
    if _SELF.search(p) or _BROWSER.search(p):
        return None
    known = known_program(path)
    if known:
        return Hit(known[0], known[1], "program")
    host = addresses.get(conn.ip)
    if host is None:
        return None
    name = _NAME_DROP.sub("", path.replace("\\", "/").rsplit("/", 1)[-1]).strip()[:40] or "unknown"
    return Hit(name, host, "shared_address" if _shared(host, conn.ip) else "address")


def clean_row(r: dict) -> dict | None:
    """The fields of a ``desktop.net.seen`` row that may be read back, or None when malformed."""
    host, program, how = r.get("target"), r.get("program"), r.get("match")
    if not (isinstance(host, str) and re.fullmatch(r"[a-z0-9.-]{1,253}", host)
            and isinstance(program, str) and re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", program)
            and how in MATCHES):
        return None
    return {"host": host, "program": program, "match": how}


def _resolve(host: str) -> list[str]:
    try:
        return sorted({str(a[4][0]) for a in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


# ---- the loop ---------------------------------------------------------------

class NetWatch:
    """Looks every ``POLL_S`` seconds, writes new sightings, and remembers what is connected now."""

    def __init__(self, ledger: Path, enabled: Callable[[], bool] = lambda: True, *,
                 connections: Callable[[], list[Conn] | None] = connections,
                 paths: Callable[[Iterable[int]], dict[int, str]] = program_paths,
                 resolve: Callable[[str], list[str]] = _resolve,
                 now: Callable[[], float] = time.time,
                 rand: Callable[[], float] = random.random) -> None:
        self.ledger, self._enabled = ledger, enabled
        self._connections, self._paths, self._resolve, self._now = connections, paths, resolve, now
        self._lock = threading.Lock()
        self._addresses: dict[str, tuple[str, float]] = {}  # ip -> (host, last returned)
        self._rand = rand
        self._dns_next: float | None = None  # when the next pass is due; None before the first look
        self._dns_failures = 0
        self._live: dict[Hit, float] = {}
        self._written: set[tuple[str, str, str]] | None = None  # (date, program, host)
        self._checked_at: float | None = None
        self._state = "starting"

    def _refresh_addresses(self, now: float) -> None:
        """One pass over ``SERVICES`` when it is due. Known programs need no address, so nothing
        waits for this."""
        if self._dns_next is None:
            self._dns_next = now + self._rand() * DNS_FIRST_WITHIN_S
        if now < self._dns_next:
            return
        # Start at the next names each time nothing answered, so three blocked names don't hide the rest.
        names = list(SERVICES)
        first = self._dns_failures * DNS_GIVE_UP_AFTER % len(names)
        tried, answered = 0, False
        for host in names[first:] + names[:first]:
            ips = self._resolve(host)
            tried, answered = tried + 1, answered or bool(ips)
            for ip in ips:
                # Two services on one address: the one only AI uses wins, else the first listed.
                have = self._addresses.get(ip)
                if have is None or have[0] == host or (SERVICES[have[0]] and not SERVICES[host]):
                    self._addresses[ip] = (host, now)
            if tried >= DNS_GIVE_UP_AFTER and not answered:
                break
        if not answered:
            wait = min(DNS_RETRY_S * 2 ** self._dns_failures, DNS_EVERY_S)
            self._dns_failures = min(self._dns_failures + 1, 10)
            self._dns_next = now + wait * (1 + self._rand() / 2)
        else:
            self._dns_failures = 0
            self._dns_next = now + DNS_EVERY_S + self._rand() * DNS_SPREAD_S
        self._addresses = {ip: v for ip, v in self._addresses.items() if now - v[1] < ADDRESS_TTL_S}

    def _already_written(self) -> set[tuple[str, str, str]]:
        """Today's rows, so a restart does not write them again."""
        from byoai.integrations.shield_apps_view import _read_rows
        return {(str(r.get("wall_clock"))[:10], str(r.get("program")), str(r.get("target")))
                for r in _read_rows(self.ledger) if r.get("kind") == KIND}

    def look(self) -> list[Hit]:
        """One look. Returns the sightings written to the ledger."""
        from byoai.integrations.shield import append_row
        now = self._now()
        if not self._enabled():
            with self._lock:
                self._state, self._live = "off", {}
            return []
        conns = self._connections()
        if conns is None:
            with self._lock:
                self._state = "unsupported"
            return []
        self._refresh_addresses(now)
        conns = [c for c in conns if _public(c.ip)]
        paths = self._paths({c.pid for c in conns})
        addresses = {ip: host for ip, (host, _) in self._addresses.items()}
        hits = {h for c in conns if (h := match(c, paths.get(c.pid, ""), addresses))}
        clock = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        if self._written is None:
            self._written = self._already_written()
        self._written = {w for w in self._written if w[0] == clock[:10]}
        new = [h for h in sorted(hits) if (clock[:10], h.program, h.host) not in self._written]
        for h in new:
            append_row(self.ledger, {"wall_clock": clock, "kind": KIND, "target": h.host,
                                     "program": h.program, "match": h.match})
            self._written.add((clock[:10], h.program, h.host))
        with self._lock:
            self._live.update(dict.fromkeys(hits, now))
            self._live = {h: t for h, t in self._live.items() if now - t < CURRENT_S}
            self._state, self._checked_at = "watching", now
        return new

    def status(self) -> dict[str, Any]:
        """For ``GET /api/network``: is it looking, and what is connected now."""
        with self._lock:
            return {"state": self._state, "checked_at": self._checked_at, "every_s": POLL_S,
                    "current": [{"program": h.program, "label": PROGRAM_LABEL.get(h.program, h.program),
                                 "host": h.host, "match": h.match, "last_seen": t}
                                for h, t in sorted(self._live.items())]}

    def start(self) -> None:
        def run() -> None:
            while True:
                try:
                    self.look()
                except Exception:  # noqa: BLE001 - a failed look must not end the watch
                    with self._lock:
                        self._state = "error"
                time.sleep(POLL_S)
        threading.Thread(target=run, name="shield-netwatch", daemon=True).start()

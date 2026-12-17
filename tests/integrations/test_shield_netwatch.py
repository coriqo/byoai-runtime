"""The network watch: which programs are connected to AI services, with no proxy."""
from __future__ import annotations

import ipaddress
import json
import struct
import sys

import pytest

from byoai.integrations import shield
from byoai.integrations import shield_netwatch as nw
from byoai.integrations.shield_apps_view import apps_view
from byoai.integrations.shield_netwatch import Conn, Hit

ANTHROPIC, OPENAI, OTHER = "160.79.104.10", "162.159.140.245", "140.82.114.4"
ADDR = {ANTHROPIC: "api.anthropic.com", OPENAI: "api.openai.com"}


@pytest.mark.parametrize(("path", "want"), [
    ("/Users/a/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude", "claude_code"),
    ("/Users/a/.local/share/claude/versions/2.1.348", "claude_code"),
    (r"C:\Users\a\.local\bin\claude.exe", "claude_code"),
    ("/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "claude_desktop"),
    (r"C:\Users\a\AppData\Local\AnthropicClaude\app-1\claude.exe", "claude_desktop"),
    ("/opt/homebrew/bin/codex", "codex"),
    (r"C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe", "cursor"),
    ("/System/Library/PrivateFrameworks/X/CursorUIViewService", None),
    ("/Applications/Slack.app/Contents/MacOS/Slack", None),
])
def test_known_programs(path, want):
    got = nw.known_program(path)
    assert (got[0] if got else None) == want


def test_how_a_connection_is_matched():
    py = "/usr/local/bin/python3.12"
    assert nw.match(Conn(1, OTHER), "/opt/bin/codex", ADDR) == Hit("codex", "chatgpt.com", "program")
    assert nw.match(Conn(1, ANTHROPIC), py, ADDR) == Hit("python3.12", "api.anthropic.com", "address")
    assert nw.match(Conn(1, OPENAI), py, ADDR) == Hit("python3.12", "api.openai.com", "shared_address")
    assert nw.match(Conn(1, OTHER), py, ADDR) is None
    # An address Cloudflare fronts is shared, whatever the table says about the host.
    assert nw.match(Conn(1, "104.18.1.1"), py, {"104.18.1.1": "api.anthropic.com"}).match == "shared_address"


@pytest.mark.parametrize("path", [
    "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Library/Application Support/Coriqo Shield/byoai-shield/byoai-shield", ""])
def test_browsers_and_shield_itself_are_left_out(path):
    assert nw.match(Conn(1, ANTHROPIC), path, ADDR) is None


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "192.168.0.4", "fe80:1e::1", "junk"])
def test_local_connections_are_left_out(ip):
    assert nw.match(Conn(1, ip), "/opt/bin/codex", ADDR) is None


def test_lsof_output():
    text = f"p12\nn192.168.0.2:5->{ANTHROPIC}:443\np13\nn[fd00::1]:9->[2607:6bc0::10]:443\nn*:80\n"
    assert nw.parse_lsof(text) == [Conn(12, ANTHROPIC), Conn(13, "2607:6bc0::10")]


def test_macos_socket_records():
    def rec(ip, kind=2, state=4):
        raw = bytearray(792)
        a = ipaddress.ip_address(ip)
        struct.pack_into("<i", raw, 256, kind)
        struct.pack_into("<i", raw, 344, state)
        raw[288] = 1 if a.version == 4 else 2
        raw[312 - len(a.packed):312] = a.packed
        return bytes(raw)
    assert nw.parse_socket(rec(ANTHROPIC)) == ANTHROPIC
    assert nw.parse_socket(rec("2607:6bc0::10")) == "2607:6bc0::10"
    assert nw.parse_socket(rec(f"::ffff:{ANTHROPIC}")) == ANTHROPIC
    assert nw.parse_socket(rec(ANTHROPIC, state=1)) is None and nw.parse_socket(rec(ANTHROPIC, kind=1)) is None
    assert nw.parse_socket(b"") is None


def _dns_passes(tmp_path, answer, rand, seconds):
    """(second, name) of every lookup over ``seconds``, looking as often as the real loop does."""
    asked, clock = [], [0.0]

    def resolve(host):
        asked.append((clock[0], host))
        return answer(host)
    watch = nw.NetWatch(tmp_path / "c.jsonl", connections=lambda: [], paths=lambda _: {}, resolve=resolve,
                        now=lambda: clock[0], rand=rand)
    for t in range(0, seconds, nw.POLL_S):
        clock[0] = float(t)
        watch.look()
    return asked


def test_dns_is_asked_one_pass_per_half_hour_at_each_computers_own_moment(tmp_path):
    asked = _dns_passes(tmp_path, lambda h: [ANTHROPIC], lambda: 0.5, 6 * 3600)
    times = sorted({t for t, _ in asked})
    assert times[0] == 40.0  # half of the first minute, at the next look
    assert all(b - a >= nw.DNS_EVERY_S for a, b in zip(times, times[1:], strict=False))
    assert len(asked) == len(times) * len(nw.SERVICES)
    other = _dns_passes(tmp_path, lambda h: [ANTHROPIC], lambda: 0.9, 3600)
    assert other[0][0] != times[0]


def test_dns_down_backs_off_and_never_walks_the_whole_list(tmp_path):
    asked = _dns_passes(tmp_path, lambda h: [], lambda: 0.0, 6 * 3600)
    times = sorted({t for t, _ in asked})
    assert len(asked) == len(times) * nw.DNS_GIVE_UP_AFTER
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    assert gaps[:4] == [60, 120, 240, 480] and max(gaps) == nw.DNS_EVERY_S and gaps == sorted(gaps)


def test_a_network_that_blocks_some_names_is_still_asked_the_rest(tmp_path):
    names = list(nw.SERVICES)
    only_last = _dns_passes(tmp_path, lambda h: [OPENAI] if h == names[-1] else [], lambda: 0.0, 2 * 3600)
    assert names[-1] in {h for _, h in only_last}


def test_windows_tables():
    def v4(state, ip, pid):
        return struct.pack("<II4s", state, 0, b"\0" * 4) + ipaddress.ip_address(ip).packed + struct.pack("<II", 0, pid)

    def v6(state, ip, pid):
        return b"\0" * 24 + ipaddress.ip_address(ip).packed + struct.pack("<IIII", 0, 0, state, pid)
    raw = struct.pack("<I", 2) + v4(5, ANTHROPIC, 77) + v4(2, OPENAI, 78)
    assert nw.parse_tcp_table(raw, v6=False) == [Conn(77, ANTHROPIC)]
    assert nw.parse_tcp_table(struct.pack("<I", 1) + v6(5, "2607:6bc0::10", 9), v6=True) == [Conn(9, "2607:6bc0::10")]
    assert nw.parse_tcp_table(struct.pack("<I", 999) + raw[4:28], v6=False) == [Conn(77, ANTHROPIC)]  # a lying count
    assert nw.parse_tcp_table(b"", v6=False) == []


@pytest.mark.skipif(sys.platform not in ("win32", "darwin"), reason="the two systems Shield ships on")
def test_the_real_system_calls_find_this_process():
    """One real connection of our own, through the real API of the system the test runs on."""
    import os
    import socket
    with socket.create_server(("127.0.0.1", 0)) as srv, socket.create_connection(srv.getsockname()):
        assert Conn(os.getpid(), "127.0.0.1") in (nw.connections() or [])
    assert "python" in nw.program_paths([os.getpid()])[os.getpid()].lower()


def test_only_the_script_name_of_an_interpreter_is_read(monkeypatch):
    if sys.platform == "win32":
        pytest.skip("command lines are not read on Windows")
    monkeypatch.setattr(nw, "_ps", lambda pids, col: {} if not pids else (
        {1: "/usr/bin/node", 2: "/usr/bin/node"} if col == "comm=" else
        {1: "node /x/@google/gemini-cli/dist/index.js -p my secret", 2: "node app.js tell /bin/gemini"}))
    assert nw.program_paths([1, 2]) == {1: "/x/@google/gemini-cli/dist/index.js", 2: "/usr/bin/node"}


class _World:
    def __init__(self, tmp_path):
        self.ledger = tmp_path / "c.jsonl"
        self.conns = [Conn(1, ANTHROPIC), Conn(2, OPENAI), Conn(3, OTHER)]
        self.t, self.on, self.lookups = 1_797_000_000.0, True, 0

    def watch(self):
        def resolve(host):
            self.lookups += 1
            return [ip for ip, h in ADDR.items() if h == host]
        paths = {1: "/usr/bin/python3", 2: "/usr/bin/python3", 3: "/opt/bin/codex"}
        return nw.NetWatch(self.ledger, lambda: self.on, connections=lambda: self.conns,
                           paths=lambda pids: {p: paths[p] for p in pids}, resolve=resolve, now=lambda: self.t,
                           rand=lambda: 0.0)

    def rows(self):
        return [json.loads(x) for x in self.ledger.read_text().splitlines()]


def test_one_row_per_program_host_and_day_across_restarts(tmp_path):
    w = _World(tmp_path)
    watch = w.watch()
    assert len(watch.look()) == 3 and watch.look() == []
    assert w.watch().look() == []  # a restart the same day
    w.t += 86_400
    assert len(watch.look()) == 3
    assert set(w.rows()[0]) == {"wall_clock", "kind", "target", "program", "match"}


def test_a_closed_connection_leaves_the_live_list_but_stays_recorded(tmp_path):
    w = _World(tmp_path)
    watch = w.watch()
    watch.look()
    assert {c["label"] for c in watch.status()["current"]} == {"python3", "Codex"}
    w.conns, w.t = [], w.t + nw.CURRENT_S
    watch.look()
    assert watch.status()["current"] == [] and watch.status()["state"] == "watching"
    assert len(w.rows()) == 3


def test_policy_off_stops_looking_and_looking_up(tmp_path):
    w = _World(tmp_path)
    w.on = False
    watch = w.watch()
    assert watch.look() == [] and w.lookups == 0 and not w.ledger.exists()
    assert watch.status()["state"] == "off"


def test_no_way_to_list_connections_is_said_not_shown_as_quiet(tmp_path):
    watch = nw.NetWatch(tmp_path / "c.jsonl", connections=lambda: None)
    watch.look()
    assert watch.status()["state"] == "unsupported"


def test_applications_show_the_program_and_claim_no_more_than_a_connection(tmp_path):
    w = _World(tmp_path)
    w.watch().look()
    view = apps_view(w.ledger)
    apps = {p: a for a in [*view["apps"], *view["unclassified"]] for p in a["programs"]}
    assert set(apps) == {"python3", "python3 (possible)", "Codex"}
    for a in apps.values():
        assert a["evidence"] == "inferred" and a["collectors"] == ["network_watch"]
        assert a["messages"] == 0 and not a["coverage"]["covered"]
        assert a["policy"]["outcome"] == "insufficient_evidence"


def test_sync_names_known_programs_only_and_never_a_possible_match(tmp_path):
    from byoai.integrations.shield_sync import EVENT_FIELDS, build_event
    w = _World(tmp_path)
    w.watch().look()
    feed = shield.Feed(shield.ShieldConfig(ledger=w.ledger, seal_path=tmp_path / "s.json", key_dir=tmp_path / "k"))
    feed.scan_initial()
    events = [build_event(s, device_id="dev_1") for s in feed.sync_items()]
    assert {e["app"] for e in events} == {"codex", "api.anthropic.com"}
    assert all(set(e) == set(EVENT_FIELDS) and e["kind"] == "app_seen" and not e["covered"] for e in events)
    assert "python" not in json.dumps(events)


def test_a_malformed_row_is_ignored(tmp_path):
    for bad in ({"target": "x y"}, {"program": "../a/b"}, {"match": "certain"}):
        row = {"target": "api.anthropic.com", "program": "codex", "match": "program", **bad}
        assert nw.clean_row(row) is None

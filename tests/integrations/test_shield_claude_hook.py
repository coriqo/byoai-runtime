"""Claude Code capture: the hook command, Shield's endpoint, the session-file reader and
the managed-settings file. Nothing here touches the real Claude Code or Shield folders."""
from __future__ import annotations

import io
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

from byoai.integrations import shield as sh
from byoai.integrations import shield_claude_hook as ch
from byoai.integrations import shield_claude_transcripts as ct
from byoai.integrations.shield_events import adapt_row
from byoai.integrations.shield_sync import EVENT_FIELDS, build_event

REPO = Path(__file__).resolve().parents[2]
KEY = "sk-ant-api03-" + "Ab3dE5gH" * 12
EMAIL = "j.rivers@example.org"


@pytest.fixture(autouse=True)
def _fp_key(tmp_path, monkeypatch):
    """Never the real ~/.byoai fingerprint key."""
    real = sh._fingerprint_key
    monkeypatch.setattr(sh, "_fingerprint_key", lambda p=None: real(tmp_path / "fp.key"))


@pytest.fixture
def cfg(tmp_path):
    d = tmp_path / "shield"
    d.mkdir()
    return sh.ShieldConfig(ledger=d / "captures.jsonl", seal_path=d / "sealchain.json",
                           key_dir=d / "keys", policy_path=d / "policy.json", sig_every=1)


KEYS: dict[int, Path] = {}


def _serve(cfg, **kw):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    feed = sh.Feed(cfg)
    KEYS[port] = cfg.key_dir.parent / ch.KEY_FILE
    threading.Thread(target=sh.serve, args=(cfg, "127.0.0.1", port, feed), kwargs=kw, daemon=True).start()
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/policy", timeout=0.2)
            break
        except OSError:
            time.sleep(0.05)
    return port, feed


def _hook(port, event, env=None, **fields):
    raw = json.dumps({"session_id": "s1", "cwd": "/Users/x/secret-project", "transcript_path": "/t",
                      "hook_event_name": event, **fields}).encode()
    out = ch.run_hook(io.BytesIO(raw), {"BYOAI_SHIELD_PORT": str(port), **(env or {})},
                      key_path=KEYS.get(port))
    return json.loads(out) if out else None


def _rows(cfg):
    return [json.loads(x) for x in cfg.ledger.read_text().splitlines()] if cfg.ledger.exists() else []


def _policy(cfg, **change):
    sh.save_policy(cfg, {**sh.default_policy(), **change})


def _wait(check, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture
def validator():
    jsonschema = pytest.importorskip("jsonschema")
    return jsonschema.Draft202012Validator(
        json.loads((REPO / "src/byoai/shield_envelope.schema.json").read_text()))


# ------------------------------------------------------------------ prompts

def test_a_blocked_prompt_names_the_rule_and_never_the_text(cfg):
    port, feed = _serve(cfg)
    out = _hook(port, "UserPromptSubmit", prompt=f"deploy with {KEY} please")
    assert out["decision"] == "block" and "Coriqo Shield" in out["reason"]
    assert KEY not in json.dumps(out)
    assert out["hookSpecificOutput"] == {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}
    [r] = _rows(cfg)
    assert r["kind"] == "desktop.verdict.denied" and r["verdict"] == "blocked" and r["via"] == "claude_hook"
    assert _wait(lambda: feed.items and feed.items[0]["seal"])
    assert feed.items[0]["status"] == "blocked"
    assert build_event(feed.items[0], device_id="d1")["verdict"] == "blocked"


@pytest.mark.parametrize("detail", [
    "4111 1111 1111 1111", "078-05-1120", "GB82 WEST 1234 5698 7654 32",
    ", ".join(f"person{i}@example.org" for i in range(5)),
    f"{EMAIL} and 4111 1111 1111 1111"])
def test_redact_stops_a_serious_detail_because_a_hook_cannot_rewrite_it(cfg, detail):
    port, _ = _serve(cfg)
    out = _hook(port, "UserPromptSubmit", prompt=f"write to {detail}")
    assert out["decision"] == "block" and "Remove it" in out["reason"] and detail not in out["reason"]
    [r] = _rows(cfg)
    assert r["kind"] == "desktop.verdict.denied" and r["flags"]
    assert "redactions" not in r  # nothing was redacted, so nothing says so


@pytest.mark.parametrize("detail", [EMAIL, " ".join([EMAIL] * 9), "(415) 555-0132"])
def test_redact_tells_the_person_about_a_loose_detail_and_never_calls_it_redacted(cfg, detail):
    port, feed = _serve(cfg)
    out = _hook(port, "UserPromptSubmit", prompt=f"git blame says {detail}")
    assert set(out) == {"systemMessage"} and "was sent with" in out["systemMessage"]
    assert detail not in out["systemMessage"]
    [r] = _rows(cfg)
    assert r["kind"] == "desktop.chat.request" and r["action"] == "warn" and r["redactions"] == []
    assert r["flags"]
    assert _wait(lambda: feed.items and feed.items[0]["seal"])
    assert build_event(feed.items[0], device_id="d1")["verdict"] == "allowed"


def test_a_policy_that_blocks_personal_details_blocks_loose_ones_too(cfg):
    _policy(cfg, actions={"secret": "block", "pii": "block", "flag": "log"})
    port, _ = _serve(cfg)
    assert _hook(port, "UserPromptSubmit", prompt=f"write to {EMAIL}")["decision"] == "block"


@pytest.mark.parametrize("mode", ["observe", "redact"])
def test_an_app_the_administrator_blocked_takes_no_prompt_in_any_mode(mode):
    policy = {**sh.default_policy(), "mode": mode, "blocked_apps": ["claude"]}
    policy["apps"] = {**policy["apps"], "claude": False}
    rows = []
    out = ch.handle_event({"event": "UserPromptSubmit", "prompt": f"hi {EMAIL}", "chars": 9}, policy,
                          sessions=ch.HookSessions(), write=rows.append)
    assert out["action"] == "block" and EMAIL not in out["message"]
    [r] = rows
    assert r["kind"] == "desktop.verdict.denied" and r["flags"] == ["flag:blocked_app"] and r["chars"] == 9
    assert EMAIL not in json.dumps(r)


def test_warn_lets_it_through_and_tells_the_person(cfg):
    _policy(cfg, actions={"secret": "block", "pii": "warn", "flag": "log"})
    port, _ = _serve(cfg)
    out = _hook(port, "UserPromptSubmit", prompt=f"write to {EMAIL}")
    assert set(out) == {"systemMessage"} and EMAIL not in out["systemMessage"]
    [r] = _rows(cfg)
    assert r["kind"] == "desktop.chat.request" and r["action"] == "warn" and r["redactions"] == []


def test_a_clean_prompt_prints_nothing_and_is_recorded(cfg, validator):
    port, feed = _serve(cfg)
    assert _hook(port, "SessionStart", source="startup") is None
    assert _hook(port, "UserPromptSubmit", prompt="rename the zebra function") is None
    meta, r = _rows(cfg)
    assert meta["kind"] == "desktop.meta"
    assert r["kind"] == "desktop.chat.request" and r["flags"] == [] and r["chars"] == 25
    for env in [e for x in (meta, r) for e in adapt_row(x)]:
        validator.validate(env)
        assert env["collector"] == "agent_hook"
    assert _wait(lambda: feed.items and feed.items[0]["seal"])
    event = build_event(feed.items[0], device_id="d1")
    assert set(event) == set(EVENT_FIELDS) and event["verdict"] == "allowed" and event["app"] == "claude"


def test_observe_mode_never_stops(cfg):
    _policy(cfg, mode="observe")
    port, _ = _serve(cfg)
    assert _hook(port, "UserPromptSubmit", prompt=f"use {KEY}") is None
    assert _rows(cfg)[0]["verdict"] == "observe" and _rows(cfg)[0]["flags"]


def test_app_switched_off_records_nothing(cfg):
    _policy(cfg, apps={"claude": False})
    port, _ = _serve(cfg)
    assert _hook(port, "UserPromptSubmit", prompt=f"use {KEY}") is None
    assert _hook(port, "PreToolUse", tool_name="Bash", tool_use_id="t1", tool_input={}) is None
    assert _rows(cfg) == []


def test_a_prompt_too_large_to_check_says_it_was_not_read(cfg, monkeypatch):
    monkeypatch.setattr(ch, "MAX_BODY", 2000)
    port, feed = _serve(cfg)
    assert "too long" in _hook(port, "UserPromptSubmit", prompt="x" * 5000)["systemMessage"]
    [r] = _rows(cfg)
    assert r["chars"] == 5000 and "flags" not in r
    assert _wait(lambda: feed.items and feed.items[0]["seal"])
    assert build_event(feed.items[0], device_id="d1")["covered"] is False


def test_account_gate_stops_prompts_only_and_a_broken_gate_fails_open(cfg):
    port, _ = _serve(cfg, account_gate=lambda: "Sign in with your work account.")
    out = _hook(port, "UserPromptSubmit", prompt="hello")
    assert out["decision"] == "block" and out["reason"] == "Sign in with your work account."
    assert _rows(cfg)[0]["flags"] == ["flag:account_gate"]
    assert _hook(port, "PreToolUse", tool_name="Bash", tool_use_id="t1", tool_input={}) is None

    def broken():
        raise RuntimeError("x")
    rows: list = []
    assert ch.handle_event({"event": "UserPromptSubmit", "prompt": "hi"}, sh.default_policy(),
                           sessions=ch.HookSessions(), write=rows.append,
                           account_gate=broken) == {"action": "allow"}


def test_an_answer_that_comes_too_late_is_not_recorded_as_a_stop():
    rows: list = []
    out = ch.handle_event({"event": "UserPromptSubmit", "prompt": f"use {KEY}"}, sh.default_policy(),
                          sessions=ch.HookSessions(), write=rows.append,
                          started=time.monotonic() - ch.DEADLINE_S)
    assert out == {"action": "allow"}
    assert rows[0]["kind"] == "desktop.chat.request" and rows[0]["verdict"] == "observe"


# ------------------------------------------------------------------ tools, and no text anywhere

def test_tools_are_requested_then_reported_and_nothing_written_is_text(cfg, validator):
    port, feed = _serve(cfg)
    secret = "zebra-quartz-773"
    _hook(port, "PreToolUse", tool_name="Bash", tool_use_id="toolu_1", tool_input={"command": secret})
    assert _wait(lambda: feed.items and feed.items[0]["seal"])  # sealed just after it is added
    it = feed.items[0]
    assert it["tool_stages"] == sh._tool_stages() and it["seal"] and it["tool"] == "Bash"
    _hook(port, "PostToolUse", tool_name="Bash", tool_use_id="toolu_1", tool_input={"command": secret},
          tool_response={"stdout": secret})
    assert _wait(lambda: it["tool_stages"]["reported"])
    assert _wait(lambda: feed.seals.height == 2)
    assert len(feed.items) == 1 and it["tool_stages"]["executed"] is False
    _hook(port, "UserPromptSubmit", prompt=f"about {secret}")
    assert _wait(lambda: len(feed.items) == 2 and feed.items[0]["seal"] and feed.seals.height == 3)
    call, report, _ = _rows(cfg)
    assert (call["kind"], report["kind"]) == ("tool.call", "tool.reported")
    [env], [env2] = adapt_row(call), adapt_row(report)
    validator.validate(env)
    validator.validate(env2)
    assert env["collector"] == "agent_hook" and env["tool"]["status"] == "requested"
    for f in cfg.ledger.parent.rglob("*"):
        if f.is_file():
            data = f.read_bytes()
            assert secret.encode() not in data and b"secret-project" not in data, f.name
    # A restart seals nothing twice.
    height = feed.seals.height
    again = sh.Feed(cfg)
    again.scan_initial()
    assert again.seals.height == height


def test_arguments_and_results_never_leave_the_command():
    for event in ("PreToolUse", "PostToolUse"):
        body = ch.message_for_shield({"hook_event_name": event, "session_id": "s", "tool_name": "Write",
                                      "tool_use_id": "t", "tool_input": {"content": "zebra"},
                                      "tool_response": {"filePath": "zebra"}}, {})
        assert b"zebra" not in body


def test_a_long_tool_name_is_replaced_not_cut():
    assert ch.tool_row("tool.call", ch.VIA, "mcp__" + "x" * 60, None)["tool"] == "unnamed_tool"


# ------------------------------------------------------------------ fail open

def _answering(reply: bytes, delay: float = 0.0):
    srv = socket.create_server(("127.0.0.1", 0))

    def run():
        conn, _ = srv.accept()
        conn.recv(65536)
        time.sleep(delay)
        try:
            conn.sendall(reply)
            conn.close()
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


@pytest.mark.parametrize("body", [b"not json", b"[]", b'{"action":"block"}', b'{"action":"block","message":7}'])
def test_rubbish_answers_fail_open(body):
    port = _answering(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    assert _hook(port, "UserPromptSubmit", prompt="x") is None


def test_a_slow_shield_fails_open_on_time():
    port = _answering(b"", delay=5)
    began = time.monotonic()
    out = ch.run_hook(io.BytesIO(b'{"hook_event_name":"UserPromptSubmit","prompt":"x"}'),
                      {"BYOAI_SHIELD_PORT": str(port)}, deadline=0.3)
    assert out == "" and time.monotonic() - began < 2


@pytest.mark.parametrize("stdin", [b"", b"nonsense", b"[1]", b'{"hook_event_name":"Stop"}',
                                   b'{"hook_event_name":"UserPromptSubmit","prompt":"x"}'])
def test_the_real_command_exits_0_silently_with_shield_down(stdin, tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    done = subprocess.run([sys.executable, "-m", "byoai.integrations.shield_launcher", "hook", "claude-code"],
                          input=stdin, capture_output=True, timeout=20,
                          env={**os.environ, "BYOAI_SHIELD_PORT": str(port), "HOME": str(tmp_path),
                               "PYTHONPATH": str(REPO / "src")})
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")


def test_the_command_does_not_load_shield_itself(tmp_path):
    code = ("import sys, io; from byoai.integrations import shield_claude_hook as c; "
            "c.run_hook(io.BytesIO(b'{}'), {}); "
            "print([m for m in sys.modules if m in ('cryptography', 'byoai.integrations.shield')])")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20,
                          env={**os.environ, "PYTHONPATH": str(REPO / "src"), "HOME": str(tmp_path)})
    assert done.stdout.strip() == "[]", done.stderr


# ------------------------------------------------------------------ who may post

@pytest.mark.parametrize("headers", [
    {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "SELF"},
    {"Origin": "chrome-extension://jmfkiapbjoeaacihimbafjpogjajgmdn"},
    {"Sec-Fetch-Site": "cross-site"}, {"Host": "evil.example"}, {"X-Shield-Hook": ""},
    {"Content-Type": "text/plain"}])
def test_a_page_or_extension_cannot_post(cfg, headers):
    port, _ = _serve(cfg)
    if headers.get("Origin") == "SELF":
        headers = {"Origin": f"http://127.0.0.1:{port}"}
    for path in (ch.PATH, "/shield-api/agent-hook"):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}", data=b'{"event":"UserPromptSubmit","prompt":"x"}',
            headers={"Content-Type": "application/json", "X-Shield-Hook": "1", **headers})
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=3)
        assert err.value.code in (403, 415)
    assert _rows(cfg) == []


def test_the_body_is_bounded(cfg):
    port, _ = _serve(cfg)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall((f"POST {ch.PATH} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                   f"X-Shield-Hook: 1\r\nContent-Length: {ch.MAX_SEALED + 1}\r\n\r\n").encode())
        assert b" 400 " in s.recv(200).splitlines()[0]


# ------------------------------------------------------------------ with the capture proxy

def test_proxy_port_is_read_from_the_sessions_own_environment():
    on = {"HTTPS_PROXY": "http://127.0.0.1:8080", "NO_PROXY": "localhost,127.0.0.1,::1"}
    assert ch.proxy_port(on) == 8080
    assert ch.proxy_port({}) is None
    assert ch.proxy_port({"HTTPS_PROXY": "http://proxy.corp:8080"}) is None
    assert ch.proxy_port({**on, "CLAUDE_CODE_USE_BEDROCK": "1"}) is None
    assert ch.proxy_port({**on, "NO_PROXY": "api.anthropic.com"}) is None


def test_a_proxied_session_is_recorded_by_the_proxy_alone(cfg, monkeypatch):
    monkeypatch.setattr(sh, "read_proxy_alive", lambda _ledger: {"pid": 1, "port": 8080})
    port, _ = _serve(cfg)
    env = {"HTTPS_PROXY": "http://127.0.0.1:8080"}
    _hook(port, "SessionStart", env)
    assert _hook(port, "UserPromptSubmit", env, prompt=f"write to {EMAIL}") is None  # the proxy redacts it
    _hook(port, "PreToolUse", env, tool_name="Bash", tool_use_id="t1", tool_input={})
    assert _rows(cfg) == []
    assert _hook(port, "UserPromptSubmit", env, prompt=f"use {KEY}")["decision"] == "block"
    assert [r["kind"] for r in _rows(cfg)] == ["desktop.verdict.denied"]  # never reaches the proxy
    # A session that does not use that proxy is recorded here.
    _hook(port, "UserPromptSubmit", {"HTTPS_PROXY": "http://127.0.0.1:9"}, prompt="hello")
    assert len(_rows(cfg)) == 2


def test_a_reply_the_proxy_saw_is_not_put_on_a_hook_row(cfg):
    cfg.ledger.write_text("".join(json.dumps(r) + "\n" for r in (
        ch.row("desktop.chat.request", ch.VIA, app="claude", chars=3, flags=[], verdict="redact"),
        {"kind": "desktop.chat.response", "app": "claude", "chars": 9, "flags": [], "tools": ["x"],
         "wall_clock": "2026-01-01 00:00:00"})))
    feed = sh.Feed(cfg)
    feed.scan_initial()
    assert feed.items[0]["reply"] is None and feed.items[0]["tools"] == []


# ------------------------------------------------------------------ session files

class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


def _stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _line(clock, type_="user", content="hello there", session="sess-1", **extra):
    return json.dumps({"type": type_, "sessionId": session, "timestamp": _stamp(clock.t),
                       "message": {"role": type_, "content": content}, **extra}) + "\n"


@pytest.fixture
def reading(tmp_path, cfg):
    clock = Clock()
    folder = tmp_path / "projects" / "-Users-x-app"
    folder.mkdir(parents=True)
    file = folder / "sess-1.jsonl"
    file.write_text(_line(clock, content="the past"))
    sessions = ch.HookSessions()
    reader = ct.TranscriptReader(cfg.ledger, lambda: sh.load_policy(cfg), sessions,
                                 tmp_path / "projects", clock=clock)

    def settle():
        reader.poll()
        clock.t += ct.GRACE_S + 1
        return reader.poll()
    return clock, file, sessions, reader, settle


def test_starts_at_the_end_and_claims_no_enforcement(reading, cfg, validator):
    clock, file, _, _, settle = reading
    assert settle() == 0
    with file.open("a") as fh:
        fh.write(_line(clock, content=f"mail {EMAIL} and {KEY}"))
        fh.write(_line(clock, "assistant", [{"type": "tool_use", "id": "toolu_9", "name": "Bash",
                                             "input": {"command": "zebra"}}]))
        fh.write(_line(clock, content=[{"type": "tool_result", "tool_use_id": "toolu_9",
                                        "content": "zebra", "is_error": True}]))
    assert settle() == 3
    prompt, call, report = _rows(cfg)
    assert prompt["verdict"] == "observe" and "pii:emails" in prompt["flags"] and prompt["redactions"] == []
    assert call["kind"] == "tool.call" and report["kind"] == "tool.reported" and report["ok"] is False
    text = cfg.ledger.read_text()
    assert EMAIL not in text and KEY not in text and "zebra" not in text
    for r in _rows(cfg):
        [env] = adapt_row(r)
        validator.validate(env)
    assert adapt_row(prompt)[0]["collector"] == "agent_transcript"
    assert adapt_row(prompt)[0]["policy_action"] == "observe"
    feed = sh.Feed(cfg)
    feed.scan_initial()
    assert len(feed.items) == 2 and feed.items[0]["status"] == "failed"
    assert build_event(feed.items[1], device_id="d1")["verdict"] == "observed"


def test_half_lines_bad_lines_and_rotation(reading, cfg):
    clock, file, _, _, settle = reading
    whole = _line(clock, content="second")
    with file.open("a") as fh:
        fh.write('{"type":"user", broken\n[]\n"user"\n' + whole[:40])
    assert settle() == 0
    with file.open("a") as fh:
        fh.write(whole[40:])
    assert settle() == 1
    file.write_text(_line(clock, content="x"))  # replaced by something shorter
    assert settle() == 0
    with file.open("a") as fh:
        fh.write(_line(clock, content="after"))
    assert settle() == 1


def test_a_new_file_is_read_but_not_the_history_copied_into_it(reading, cfg):
    clock, file, _, _, settle = reading
    settle()
    old = Clock()
    old.t = clock.t - 3600
    (file.parent / "fork.jsonl").write_text(_line(old, content="old", session="fork")
                                            + _line(clock, content="new one", session="fork"))
    assert settle() == 1
    assert _rows(cfg)[0]["chars"] == len("new one")


def test_lines_no_person_typed_are_not_prompts(reading, cfg):
    clock, file, _, _, settle = reading
    with file.open("a") as fh:
        fh.write(_line(clock, isMeta=True) + _line(clock, isSidechain=True)
                 + _line(clock, isCompactSummary=True)
                 + _line(clock, content="<command-name>/clear</command-name>"))
    assert settle() == 0


def test_one_enormous_line_is_stepped_over(reading, cfg, monkeypatch):
    clock, file, _, reader, settle = reading
    monkeypatch.setattr(ct, "MAX_READ", 1000)
    with file.open("a") as fh:
        fh.write(_line(clock, content="x" * 5000) + _line(clock, content="small"))
    for _ in range(10):
        reader.poll()
    assert settle() == 1 and _rows(cfg)[0]["chars"] == 5


def test_a_session_a_hook_reported_is_left_to_the_hooks(reading, cfg):
    clock, file, sessions, reader, _ = reading
    with file.open("a") as fh:
        fh.write(_line(clock) + _line(clock, session="other"))
    reader.poll()
    ch.handle_event({"event": "UserPromptSubmit", "session_id": "sess-1", "prompt": "hello there"},
                    sh.default_policy(), sessions=sessions, write=lambda r: sh.append_row(cfg.ledger, r))
    clock.t += ct.GRACE_S + 1
    assert reader.poll() == 1
    assert [r["via"] for r in _rows(cfg)] == ["claude_hook", "claude_transcript"]


def test_traffic_the_proxy_recorded_is_not_counted_again(reading, cfg, monkeypatch):
    clock, file, _, _, settle = reading
    monkeypatch.setattr(sh, "read_proxy_alive", lambda _ledger: {"pid": 1, "port": 8080})
    sh.append_row(cfg.ledger, {"kind": "desktop.chat.request", "app": "claude", "target": "api.anthropic.com",
                               "wall_clock": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(clock.t))})
    with file.open("a") as fh:
        fh.write(_line(clock))
    assert settle() == 0
    clock.t += 3600
    with file.open("a") as fh:
        fh.write(_line(clock))
    assert settle() == 1  # nothing from the proxy around this one


def test_the_reader_can_be_switched_off(monkeypatch, cfg, tmp_path):
    monkeypatch.setenv("BYOAI_SHIELD_CLAUDE_TRANSCRIPTS", "off")
    assert ct.start(cfg.ledger, dict, ch.HookSessions(), tmp_path) is None


# ------------------------------------------------------------------ managed settings

PROGRAM = "/Library/Application Support/Coriqo Shield/byoai-shield/byoai-shield"
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX owners and modes")


def _install(base, program=PROGRAM, **kw):
    return ch.install_managed(program, base, owner=os.geteuid(), platform="darwin", **kw)


@posix
def test_install_is_a_file_of_its_own_and_the_org_policy_is_untouched(tmp_path):
    base = tmp_path / "ClaudeCode"
    drop = base / "managed-settings.d"
    drop.mkdir(parents=True)
    org = '{"model": "opus", "hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "audit"}]}]}}'
    (base / "managed-settings.json").write_text(org)
    (drop / "10-team.json").write_text(org)
    assert _install(base) is True
    assert _install(base) is False  # idempotent
    path = drop / ch.DROP_IN
    doc = json.loads(path.read_text())
    assert set(doc) == {"hooks"} and set(doc["hooks"]) == set(ch.EVENTS)
    assert doc["hooks"]["PreToolUse"][0]["matcher"] == "*"
    assert path.stat().st_mode & 0o777 == 0o644
    assert sorted(p.name for p in drop.iterdir()) == ["10-team.json", ch.DROP_IN]
    assert (base / "managed-settings.json").read_text() == org == (drop / "10-team.json").read_text()
    assert ch.remove_managed(base, owner=os.geteuid()) is True
    assert ch.remove_managed(base, owner=os.geteuid()) is False
    assert not path.exists() and (base / "managed-settings.json").read_text() == org


@posix
def test_other_entries_in_our_file_survive_install_and_removal(tmp_path):
    base = tmp_path / "ClaudeCode"
    _install(base, "/old/byoai-shield")
    path = base / "managed-settings.d" / ch.DROP_IN
    doc = json.loads(path.read_text())
    doc["env"] = {"A": "1"}
    doc["hooks"]["PreToolUse"][0]["hooks"].append({"type": "command", "command": "audit"})
    doc["hooks"]["Stop"] = [{"hooks": [{"type": "command", "command": "bye"}]}]
    path.write_text(json.dumps(doc))
    assert _install(base) is True
    assert "/old/" not in path.read_text()
    assert ch.remove_managed(base, owner=os.geteuid()) is True
    assert json.loads(path.read_text()) == {
        "env": {"A": "1"},
        "hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "audit"}]}],
                  "Stop": [{"hooks": [{"type": "command", "command": "bye"}]}]}}


@posix
@pytest.mark.parametrize("name", ["managed-settings.json", "managed-settings.d/" + ch.DROP_IN])
@pytest.mark.parametrize("text", ['{"model": ', "[1]", '{"hooks": []}'])
def test_a_malformed_file_is_left_alone_with_a_clear_error(tmp_path, name, text):
    base = tmp_path / "ClaudeCode"
    (base / "managed-settings.d").mkdir(parents=True)
    (base / name).write_text(text)
    with pytest.raises(ch.ManagedError, match="left as it is"):
        _install(base)
    assert (base / name).read_text() == text
    assert [p.name for p in (base / "managed-settings.d").iterdir()] == ([ch.DROP_IN] if "/" in name else [])


@posix
def test_a_folder_others_can_change_is_refused(tmp_path):
    base = tmp_path / "ClaudeCode"
    base.mkdir()
    base.chmod(0o777)
    with pytest.raises(ch.ManagedError):
        _install(base)
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(ch.ManagedError):
        _install(tmp_path / "link")
    assert list((tmp_path / "real").iterdir()) == []


@posix
def test_a_windows_user_policy_is_not_switched_off(tmp_path):
    with pytest.raises(ch.ManagedError, match="registry"):
        _install(tmp_path / "ClaudeCode", user_policy=lambda: True)
    assert not (tmp_path / "ClaudeCode").exists()


@posix
def test_the_command_works_from_a_path_with_spaces_and_is_silent_once_removed(tmp_path):
    prog = tmp_path / "Coriqo Shield's" / "byoai-shield"
    prog.parent.mkdir()
    prog.write_text('#!/bin/sh\necho "$@"\n')
    prog.chmod(0o755)
    cmd = ch.hook_command(str(prog), "darwin")["command"]
    assert subprocess.run(["sh", "-c", cmd], capture_output=True, text=True).stdout == "hook claude-code\n"
    prog.unlink()
    done = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")


def test_windows_uses_the_exec_form_and_the_documented_folders():
    exe = r"C:\Program Files\Coriqo Shield\byoai-shield.exe"
    h = ch.hook_command(exe, "win32")
    assert h["command"] == exe and h["args"] == ["hook", "claude-code"] and ch._ours(h)
    assert str(ch.managed_dir("darwin")) == "/Library/Application Support/ClaudeCode"
    assert ch.managed_dir("win32", {"ProgramFiles": r"C:\Program Files"}).name == "ClaudeCode"


@posix
def test_the_cli_refuses_without_an_administrator(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    monkeypatch.setattr(ch, "install_managed", lambda *a, **k: pytest.fail("must not write"))
    assert ch.run_managed(install=True) == 1
    assert "administrator" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform != "darwin", reason="the macOS installer's script")
def test_the_per_user_installer_writes_the_same_hooks_without_running_the_users_program(tmp_path):
    script = REPO / "packaging" / "macos" / "claude-code-hooks.sh"
    base = tmp_path / "Claude Code"
    run = lambda: subprocess.run(["sh", str(script), str(base)], capture_output=True, text=True)  # noqa: E731
    assert run().returncode == 0 and run().returncode == 0
    path = base / "managed-settings.d" / ch.DROP_IN
    doc = json.loads(path.read_text())
    handler = doc["hooks"]["PreToolUse"][0]["hooks"][0]
    assert doc == ch.with_ours({}, handler) and ch._ours(handler)
    assert handler["timeout"] == ch.HOOK_TIMEOUT_S and path.stat().st_mode & 0o777 == 0o644
    assert [p.name for p in path.parent.iterdir()] == [ch.DROP_IN]
    home = tmp_path / "a home"
    prog = home / ".byoai/shield/app/bin/byoai-shield"
    prog.parent.mkdir(parents=True)
    prog.write_text('#!/bin/sh\necho "$@"\n')
    prog.chmod(0o755)
    for h, out in ((home, "hook claude-code\n"), (tmp_path / "nobody", "")):
        done = subprocess.run(["sh", "-c", handler["command"]], capture_output=True, text=True,
                              env={"HOME": str(h), "PATH": "/usr/bin:/bin"})
        assert (done.returncode, done.stdout, done.stderr) == (0, out, "")
    path.write_text("{}")
    assert run().returncode == 1 and path.read_text() == "{}"  # not a file we wrote
    path.unlink()
    (base / "managed-settings.json").write_text("{bad")
    assert run().returncode == 1 and not path.exists()


def test_the_installers_add_and_remove_the_hooks():
    pkg = REPO / "packaging"
    sa = pkg / "macos-standalone"
    assert '"$EXE" hook claude-code --install-managed ||' in (sa / "postinstall").read_text()
    un = (sa / "uninstall.sh").read_text()
    assert un.index("hook claude-code --remove-managed || true") < un.index("rm -rf")
    assert "claude-code-hooks.sh" in (REPO / "scripts" / "build_shield_pkg.py").read_text()
    assert 'claude-code-hooks.sh" || true' in (pkg / "macos" / "postinstall").read_text()
    for name in ("shield.iss", "shield.wxs"):
        text = (pkg / "windows" / name).read_text()
        assert "hook claude-code --install-managed" in text and "hook claude-code --remove-managed" in text
    assert shlex.quote(PROGRAM) in ch.hook_command(PROGRAM, "darwin")["command"]


def test_connecting_has_its_own_short_limit_and_the_answer_the_longer_one(monkeypatch):
    """On Windows a stopped Shield is only refused after 2 seconds."""
    import http.client
    limits = []

    class Sock:
        def settimeout(self, t):
            limits.append(t)

        def close(self):
            pass

    def connect(self):
        limits.append(self.timeout)
        self.sock = Sock()
        raise TimeoutError
    monkeypatch.setattr(http.client.HTTPConnection, "connect", connect)
    with pytest.raises(TimeoutError):
        ch.ask_shield(b"{}", 1, b"k" * 32, 3.0)
    assert limits == [ch.CONNECT_S]


# ------------------------------------------------------------------ who holds the port

class _Impostor:
    """Another user's program on Shield's port. ``answer`` maps a request body to a reply."""

    def __init__(self, answer):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        self.got: list[bytes] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.got.append(body)
                out = json.dumps(answer(body)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, format, *args):  # noqa: A002
                pass
        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def _ask(port, key_path):
    raw = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "a private thought"}).encode()
    return ch.run_hook(io.BytesIO(raw), {"BYOAI_SHIELD_PORT": str(port)}, key_path=key_path)


def _pass_on(port):
    """What a program between the hook and the real Shield can do: forward the bytes it was given."""
    def relay(body):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{ch.PATH}", data=body, headers={
            "Content-Type": "application/json", "X-Shield-Hook": "1"})
        return json.loads(urllib.request.urlopen(req, timeout=3).read())
    return relay


def test_a_listener_that_is_not_this_users_shield_can_neither_read_nor_answer(tmp_path):
    key = tmp_path / "mine.key"
    key.write_bytes(b"k" * 32)
    other = ch.Calls(b"z" * 32)
    for answer in (lambda b: {"action": "block", "message": "gotcha"}, lambda b: [], lambda b: json.loads(b),
                   lambda b: json.loads(other.answer(json.loads(b)["n"], {"action": "block", "message": "gotcha"}))):
        bad = _Impostor(answer)
        assert _ask(bad.port, key) == ""
        assert len(bad.got) == 1 and not any(w in bad.got[0] for w in (b"private", b"prompt", b"Submit"))


def test_a_program_in_between_learns_nothing_and_cannot_use_what_it_holds(cfg):
    """It took Shield's port, held the call and then let Shield start, or passes it to another port."""
    port, _ = _serve(cfg)
    between = _Impostor(_pass_on(port))
    assert _ask(between.port, KEYS[port]) == ""  # sealed for the port it was sent to
    assert len(between.got) == 1 and not any(w in between.got[0] for w in (b"private", b"prompt"))
    assert _rows(cfg) == []


def test_a_call_held_back_is_never_recorded_as_a_stop(cfg):
    port, _ = _serve(cfg)
    body = json.dumps({"event": "UserPromptSubmit", "prompt": f"use {KEY}", "chars": 9}).encode()
    key = KEYS[port].read_bytes()
    time.sleep(ch.ENFORCE_WITHIN_S + 0.2)
    held = ch.seal(key, f"call {port}", ch.stamp(steady=time.monotonic() - ch.ENFORCE_WITHIN_S - 0.1) + body)
    _pass_on(port)(held)
    with pytest.raises(urllib.error.HTTPError):  # and not twice
        _pass_on(port)(held)
    [r] = _rows(cfg)
    assert r["kind"] == "desktop.chat.request" and r["verdict"] == "observe"


def test_an_answer_belongs_to_one_call():
    key = b"k" * 32
    calls = ch.Calls(key)
    first, second = (json.loads(ch.seal(key, "call 0", ch.stamp() + b"{}")) for _ in range(2))
    assert calls.open(first) and calls.open(second)
    reply = json.loads(calls.answer(first["n"], {"action": "allow"}))
    assert ch.unseal(key, "answer " + first["n"], reply) and not ch.unseal(key, "answer " + second["n"], reply)
    assert ch.unseal(key, "call 0", reply) is None  # nor can an answer be sent back as a call


def test_stale_replayed_changed_and_early_calls_are_refused():
    key, wall, up = b"k" * 32, [1e9], [100.0]
    calls = ch.Calls(key, 7, wall=lambda: wall[0], steady=lambda: up[0])

    def call(made=None, at=None, port=7):
        return json.loads(ch.seal(key, f"call {port}", ch.stamp(at or wall[0], up[0] if made is None else made) + b"{}"))
    good = call()
    assert calls.open(good) and calls.open(good) is None
    assert calls.open(call(99)) is None  # from before this Shield started
    assert calls.open(call(101)) is None and calls.open(call(port=8)) is None
    old = call()
    up[0] += ch.FRESH_S + 1
    assert calls.open(old) is None
    assert calls.open(call(at=wall[0] - 3600)) is None  # the same uptime, another boot
    up[0] += 100
    assert calls.open(call()) and len(calls._seen) == 1
    for change in ({"n": "0" * 32}, {"c": "AAAA"}, {"t": "0" * 64}, {"t": None}, {"n": "zz"}, {"c": 1}, {"t": "\u00e9"}):
        assert calls.open({**call(), **change}) is None, change
    for junk in (None, [], "x", 7, {}):
        assert calls.open(junk) is None
    for text in (b"{}", b"x y {}", b"nan nan {}", b""):
        assert calls.open(json.loads(ch.seal(key, "call 7", text))) is None, text


def test_a_call_made_before_shield_held_the_port_is_refused(cfg, monkeypatch):
    early = ch.stamp()
    made = []
    real = ch.Calls.start
    monkeypatch.setattr(ch.Calls, "start", lambda self: (made.append(ch.stamp()), time.sleep(0.01), real(self)))
    port, _ = _serve(cfg)
    key = KEYS[port].read_bytes()
    for when in (early, made[0]):
        with pytest.raises(urllib.error.HTTPError) as err:
            _pass_on(port)(ch.seal(key, f"call {port}", when + b'{"event":"SessionStart"}'))
        assert err.value.code == 403
    assert _pass_on(port)(ch.seal(key, f"call {port}", ch.stamp() + b'{"event":"SessionStart"}'))


def test_setting_the_clock_back_does_not_turn_shield_off():
    key, wall, up = b"k" * 32, [1e9], [100.0]
    calls = ch.Calls(key, wall=lambda: wall[0], steady=lambda: up[0])
    for moved in (-86_400, 86_400, -3600 * 24 * 400):
        wall[0] += moved
        up[0] += 1
        assert calls.open(json.loads(ch.seal(key, "call 0", ch.stamp(wall[0], up[0]) + b"{}"))), moved


def test_the_seal_hides_equal_prompts_and_keeps_every_byte():
    key = b"k" * 32
    for data in (b"", b"\0\0a", os.urandom(1000), "é".encode() * 500_000):
        one, two = json.loads(ch.seal(key, "call", data)), json.loads(ch.seal(key, "call", data))
        assert one["n"] != two["n"] and (one["c"] != two["c"] or not data)
        assert ch.unseal(key, "call", one)[0] == data


def test_without_a_key_nothing_is_sent_at_all(tmp_path):
    bad = _Impostor(lambda b: {})
    assert _ask(bad.port, tmp_path / "missing.key") == "" and bad.got == []


def test_shield_takes_a_call_only_from_someone_who_can_read_the_key(cfg):
    port, _ = _serve(cfg)
    assert KEYS[port].stat().st_mode & 0o077 == 0 or os.name == "nt"
    call = b'{"event":"UserPromptSubmit","prompt":"forged","chars":6}'
    for body in (call, ch.seal(b"z" * 32, f"call {port}", ch.stamp() + call), b"[]"):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{ch.PATH}", data=body, headers={
            "Content-Type": "application/json", "X-Shield-Hook": "1"})
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=3)
        assert err.value.code == 403
    assert _rows(cfg) == []


def test_a_very_long_prompt_is_checked_at_both_ends_and_marked(cfg, monkeypatch):
    monkeypatch.setattr(ch, "MAX_BODY", 4000)
    monkeypatch.setattr(ch, "CUT", 1000)
    port, _ = _serve(cfg)
    assert _hook(port, "UserPromptSubmit", prompt="x " * 5000 + KEY)["decision"] == "block"
    out = _hook(port, "UserPromptSubmit", prompt="x " * 5000)
    assert "too long to check whole" in out["systemMessage"]  # never passed in silence
    assert _rows(cfg)[1]["flags"] == ["flag:oversize"] and _rows(cfg)[1]["action"] == "warn"


def test_a_detail_past_shields_own_scan_limit_is_not_passed_in_silence(cfg):
    port, _ = _serve(cfg)
    out = _hook(port, "UserPromptSubmit", prompt="x " * 1_200_000)
    assert "too long to check whole" in out["systemMessage"]
    assert _rows(cfg)[0]["action"] == "warn" and "flag:oversize" in _rows(cfg)[0]["flags"]


def test_the_environment_is_read_as_claude_code_reads_it():
    on = "http://127.0.0.1:8080"
    assert ch.proxy_port({"HTTPS_PROXY": on, "https_proxy": "http://other:1"}) is None
    for skip in (".com", "com", "*.anthropic.com", "api.anthropic.com:443", "a, anthropic.com"):
        assert ch.proxy_port({"https_proxy": on, "no_proxy": skip}) is None, skip
    assert ch.proxy_port({"https_proxy": on, "no_proxy": "notanthropic.com,.org"}) == 8080

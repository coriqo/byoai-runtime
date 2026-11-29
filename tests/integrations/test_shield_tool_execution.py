"""Execution is observable only where Shield sees it: the interposer's tool.answered
row (the child answered) raises ``executed``/``result``; an app report is its own,
weaker row; nothing a page, a reply row or a wire field carries can fake either."""
from __future__ import annotations

import json
import os
import stat
import uuid

import pytest

from byoai.integrations import shield_events
from byoai.integrations.coriqo_mcp import Interposer, _StdioSession
from byoai.integrations.coriqo_mcp_receipts import ReceiptSink
from byoai.integrations.shield import Feed, ShieldConfig, feed_page
from byoai.integrations.shield_instrument import report_tool_executed
from byoai.recorder.keys import load_or_create_device_key
from byoai.recorder.ledger import Ledger
from byoai.recorder.verdicts import VerdictRecorder, use_verdict_recorder

from .test_coriqo_mcp import ENFORCE, call, file_gate

NO_RUN = {"requested": True, "allowed": True, "executed": False, "result": False,
          "reported": False}
RAN = {**NO_RUN, "executed": True, "result": True}
SECRET_ARGS = "ARG-SECRET-9f3"
SECRET_OUT = "RESULT-SECRET-77c"


@pytest.fixture
def rig(tmp_path):
    key_dir = tmp_path / "rec"
    load_or_create_device_key(key_dir)
    ledger = Ledger(key_dir / "ledger.db", "device-test")
    verdicts = VerdictRecorder(ledger=ledger, session_id="coriqo-mcp")
    interposer = Interposer(file_gate(ENFORCE), run_id=f"mcp-run-{uuid.uuid4().hex[:8]}")
    sink = ReceiptSink(verdicts, shield_dir=tmp_path / "shield", key_dir=key_dir)
    interposer.receipts = sink
    sent = []
    session = _StdioSession(interposer, sent.append)
    with use_verdict_recorder(verdicts):
        yield session, sink, tmp_path
    ledger.close()


def _send(session, name="search", rid=1, **args):
    msg = call(name, **args)
    msg["id"] = rid
    session.from_host((json.dumps(msg) + "\n").encode())


def _answer(session, rid=1, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result if result is not None else {
            "content": [{"type": "text", "text": SECRET_OUT}]}
    session.from_server((json.dumps(msg) + "\n").encode())


def _feed(sink):
    sink.feed.resync()
    return sink.feed


def _rows(sink):
    return [json.loads(x) for x in sink.feed.cfg.ledger.read_text().splitlines()]


def test_child_answers_so_the_call_ran_and_has_a_result(rig):
    session, sink, _ = rig
    _send(session, q=SECRET_ARGS)
    _answer(session)
    it = _feed(sink).items[0]
    assert it["tool_stages"] == RAN and it["child_status"] == "ok"
    s = feed_page(sink.feed, {"summary_since": ["2000-01-01"]})["summary"]
    assert (s["tool_executed"], s["tool_result"], s["tool_reported"]) == (1, 1, 0)
    answered = [r for r in _rows(sink) if r["kind"] == "tool.answered"]
    assert len(answered) == 1 and answered[0]["tool"] == "search"
    assert answered[0]["response_chars"] > 0 and len(answered[0]["response_sha256"]) == 64


def test_no_arguments_or_result_text_in_any_row_or_item(rig):
    session, sink, _ = rig
    _send(session, q=SECRET_ARGS)
    _answer(session)
    blob = sink.feed.cfg.ledger.read_text() + json.dumps(_feed(sink).items[0], default=str)
    assert SECRET_ARGS not in blob and SECRET_OUT not in blob


def test_child_never_answers_stays_allowed_no_result(rig):
    session, sink, _ = rig
    _send(session)
    it = _feed(sink).items[0]
    assert it["tool_stages"] == {**NO_RUN} and it["child_status"] is None
    s = feed_page(sink.feed, {"summary_since": ["2000-01-01"]})["summary"]
    assert (s["tool_executed"], s["tool_result"], s["tool_no_result"]) == (0, 0, 1)


def test_child_that_dies_is_recorded_as_no_answer_not_ran(rig):
    session, sink, _ = rig
    _send(session)
    session.close()  # the connection ends with the call still open
    it = _feed(sink).items[0]
    assert it["child_status"] == "no_answer" and it["status"] == "failed"
    assert it["tool_stages"] == NO_RUN


def test_child_error_is_visibly_an_error_and_not_ran(rig):
    session, sink, _ = rig
    _send(session)
    _answer(session, error={"code": -32602, "message": SECRET_OUT})
    it = _feed(sink).items[0]
    assert it["child_status"] == "rpc_error" and it["status"] == "failed"
    assert it["tool_stages"] == NO_RUN
    assert SECRET_OUT not in sink.feed.cfg.ledger.read_text()


def test_tool_reporting_its_own_failure_ran_but_failed(rig):
    session, sink, _ = rig
    _send(session)
    _answer(session, result={"isError": True, "content": [{"type": "text", "text": "x"}]})
    it = _feed(sink).items[0]
    assert it["child_status"] == "tool_error" and it["status"] == "failed"
    assert it["tool_stages"] == RAN


def test_a_refused_call_never_reaches_the_child_or_an_answer_row(rig):
    session, sink, _ = rig
    _send(session, name="delete_account", account="A-1")
    _answer(session)  # a stray reply with that id: nothing is tracked for it
    assert not [r for r in _rows(sink) if r["kind"] == "tool.answered"]
    assert _feed(sink).items[0]["tool_stages"] == {**NO_RUN, "allowed": False}


def test_a_bare_or_unmatched_response_is_not_an_answer(rig):
    session, sink, _ = rig
    _send(session, rid=7)
    session.from_server(b'{"jsonrpc":"2.0","id":7}\n')            # says nothing
    session.from_server(b'{"jsonrpc":"2.0","id":8,"result":{}}\n')  # another id
    session.from_server(b'{"jsonrpc":"2.0","id":7,"method":"x","result":{}}\n')  # a request
    assert not [r for r in _rows(sink) if r["kind"] == "tool.answered"]


def test_a_second_answer_changes_nothing(rig):
    session, sink, _ = rig
    _send(session)
    _answer(session)
    _answer(session)
    assert len([r for r in _rows(sink) if r["kind"] == "tool.answered"]) == 1


# ---- forged claims: the feed, the schema, the allowlist -------------------

def _feed_of(tmp_path, rows):
    ledger = tmp_path / "captures.jsonl"
    ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    feed = Feed(ShieldConfig(ledger=ledger, seal_path=tmp_path / "s.json",
                             key_dir=tmp_path / "keys", policy_path=tmp_path / "p.json",
                             managed_policy_path=tmp_path / "m.json", sig_every=4,
                             max_interactions=100))
    feed.scan_initial()
    return feed


CALL = {"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call", "tool": "send_email",
        "call_id": "c1", "mandate_verdict": "allowed"}
OKRES = {"wall_clock": "2026-11-01 09:00:01", "kind": "tool.result", "tool": "send_email",
         "call_id": "c1"}
ANS = {"wall_clock": "2026-11-01 09:00:02", "kind": "tool.answered", "tool": "send_email",
       "call_id": "c1", "child_status": "ok", "response_chars": 12,
       "response_sha256": "ab" * 32}


def test_answer_row_raises_executed_in_the_feed(tmp_path):
    assert _feed_of(tmp_path, [CALL, OKRES, ANS]).items[0]["tool_stages"] == RAN


@pytest.mark.parametrize("bad", [
    {"call_id": "other"},                      # an unknown call
    {"tool": "wire_money"},                    # names another tool than the call
    {"child_status": "yes"}, {"response_chars": -1}, {"response_chars": True},
    {"response_sha256": "zz"}, {"response_sha256": None},
])
def test_malformed_or_misdirected_answer_rows_change_nothing(tmp_path, bad):
    feed = _feed_of(tmp_path, [CALL, OKRES, {**ANS, **bad}])
    assert feed.items[0]["tool_stages"] == NO_RUN


def test_answer_for_a_call_that_was_never_allowed_changes_nothing(tmp_path):
    refused = [{**CALL, "mandate_verdict": "blocked"},
               {**OKRES, "kind": "tool.error", "error_type": "mandate_blocked"}, ANS]
    assert _feed_of(tmp_path, refused).items[0]["tool_stages"]["executed"] is False
    (tmp_path / "b").mkdir()
    assert _feed_of(tmp_path / "b", [CALL, ANS]).items[0]["tool_stages"]["executed"] is False


def test_forged_executed_from_a_browser_reply_and_a_page_row(tmp_path):
    send = {"wall_clock": "2026-11-01 09:00:00", "kind": "browser.chat.request", "app": "claude",
            "chars": 5, "send_id": "abcdef123456"}
    forged = {"wall_clock": "2026-11-01 09:00:03", "kind": "browser.chat.reply", "app": "claude",
              "send_id": "abcdef123456", "tools": ["send_email"], "child_status": "ok",
              "response_chars": 5, "response_sha256": "ab" * 32, "reported_by": "app",
              "call_id": "c1", "tool_stages": RAN, "executed": True, "kind_": "tool.answered"}
    feed = _feed_of(tmp_path, [send, forged])
    it = next(i for i in feed.items if i["tools"])
    assert it["tool_stages"]["executed"] is False and it["tool_stages"]["reported"] is False
    assert it["child_status"] is None


def test_a_page_cannot_pose_as_an_answer_via_the_browser_endpoint_allowlist():
    from byoai.integrations.shield import clean_browser_row
    out = clean_browser_row({"kind": "tool.answered", "app": "claude", "tool": "x",
                             "call_id": "c1", "child_status": "ok", "response_chars": 3,
                             "response_sha256": "ab" * 32, "reported_by": "app"})
    assert out is None or out.get("kind") != "tool.answered"
    if out:
        for k in ("child_status", "response_chars", "response_sha256", "reported_by", "call_id"):
            assert k not in out


# ---- instrumentation hook ---------------------------------------------------

def _private_dir(tmp_path):
    d = tmp_path / "shield"
    d.mkdir(mode=0o700)
    return d, d / "captures.jsonl"


def test_hook_writes_a_reported_row_never_confirmed(tmp_path):
    d, led = _private_dir(tmp_path)
    cid = report_tool_executed("lookup_order", app="my-agent", ledger=led)
    row = json.loads(led.read_text())
    assert row["kind"] == "tool.reported" and row["reported_by"] == "app" and row["call_id"] == cid
    assert set(row) <= {"kind", "wall_clock", "tool", "call_id", "reported_by", "ok", "identity"}
    (tmp_path / "f").mkdir()
    feed = _feed_of(tmp_path / "f", [row])
    it = feed.items[0]
    assert it["tool_stages"] == {"requested": True, "allowed": False, "executed": False,
                                 "result": False, "reported": True}
    s = feed_page(feed, {"summary_since": ["2000-01-01"]})["summary"]
    assert (s["tool_executed"], s["tool_reported"], s["tool_no_result"]) == (0, 1, 0)


def test_hook_never_upgrades_an_interposer_call_and_replays_do_nothing(tmp_path):
    rep = {"wall_clock": "2026-11-01 09:00:05", "kind": "tool.reported", "tool": "send_email",
           "call_id": "c1", "reported_by": "app", "ok": True}
    feed = _feed_of(tmp_path, [CALL, OKRES, rep, rep])
    assert len(feed.items) == 1  # the id belongs to the interposer's call
    assert feed.items[0]["tool_stages"] == NO_RUN


def test_hook_rejects_anything_beyond_a_name_and_an_outcome(tmp_path):
    d, led = _private_dir(tmp_path)
    for bad in ("", "a b", "x" * 49, "t\n{}", 5):
        with pytest.raises(ValueError):
            report_tool_executed(bad, ledger=led)
    with pytest.raises(ValueError):
        report_tool_executed("t", call_id="bad id", ledger=led)
    with pytest.raises(TypeError):
        report_tool_executed("t", result="secret", ledger=led)  # type: ignore[call-arg]
    assert not led.exists()


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX permissions")
def test_hook_refuses_a_ledger_others_can_write_or_a_symlink(tmp_path):
    d, led = _private_dir(tmp_path)
    d.chmod(0o770)
    with pytest.raises(PermissionError):
        report_tool_executed("t", ledger=led)
    d.chmod(0o700)
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("")
    led.symlink_to(target)
    with pytest.raises(PermissionError):
        report_tool_executed("t", ledger=led)
    assert target.read_text() == ""
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    with pytest.raises(PermissionError):
        report_tool_executed("t", ledger=tmp_path / "nodir" / "x.jsonl")


# ---- envelope ---------------------------------------------------------------

def test_envelope_rows_validate_and_only_answers_are_verified():
    jsonschema = pytest.importorskip("jsonschema")
    from pathlib import Path
    schema = json.loads((Path(shield_events.__file__).parents[1] / "shield_envelope.schema.json").read_text())
    v = jsonschema.Draft202012Validator(schema)
    ok = shield_events.adapt_row(ANS)[0]
    assert ok["ai_event_type"] == "ai.tool.executed" and ok["evidence_level"] == "verified"
    rep = shield_events.adapt_row({"kind": "tool.reported", "tool": "t", "call_id": "r1",
                                   "reported_by": "app", "ok": True})[0]
    assert rep["evidence_level"] == "observed"
    assert rep["tool"]["execution_source"] == "instrumented_telemetry"
    err = shield_events.adapt_row({**ANS, "child_status": "rpc_error"})[0]
    assert err["ai_event_type"] == "ai.tool.result" and err["tool"]["status"] == "result"
    for env in (ok, rep, err):
        v.validate(env)
    # An answer without a hash or call id is not evidence; the adapter emits nothing.
    assert shield_events.adapt_row({k: x for k, x in ANS.items() if k != "response_sha256"}) == []
    assert shield_events.adapt_row({k: x for k, x in ANS.items() if k != "call_id"}) == []
    # the new fields are not carried by other kinds
    other = shield_events.adapt_row({**OKRES, "child_status": "ok", "response_chars": 1})[0]
    assert "child_status" not in other and "response_chars" not in other


# ---- the same on the HTTP transport -----------------------------------------

async def _http_rig(tmp_path, mode, *, broken=False):
    import httpx

    from byoai.integrations.coriqo_mcp import HttpInterposer

    from .test_coriqo_mcp import Upstream
    key_dir = tmp_path / "rec"
    load_or_create_device_key(key_dir)
    ledger = Ledger(key_dir / "ledger.db", "device-test")
    verdicts = VerdictRecorder(ledger=ledger, session_id="coriqo-mcp")
    interposer = Interposer(file_gate(ENFORCE), run_id=f"mcp-run-{uuid.uuid4().hex[:8]}")
    sink = ReceiptSink(verdicts, shield_dir=tmp_path / "shield", key_dir=key_dir)
    interposer.receipts = sink
    if broken:
        def boom(request):
            raise httpx.ConnectError("down")
        transport = httpx.MockTransport(boom)
    else:
        transport = httpx.ASGITransport(app=Upstream(mode))
    app = HttpInterposer(interposer, "http://upstream.test",
                         client=httpx.AsyncClient(transport=transport))
    front = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://front")
    return sink, front, ledger, verdicts


@pytest.mark.parametrize("mode", ["json", "sse"])
async def test_http_upstream_answer_marks_the_call_ran(tmp_path, mode):
    sink, front, ledger, verdicts = await _http_rig(tmp_path, mode)
    with use_verdict_recorder(verdicts):
        async with front:
            r = await front.post("/mcp", json=call("search", 5, q=SECRET_ARGS),
                                 headers={"accept": "application/json, text/event-stream"})
    ledger.close()
    assert r.status_code == 200
    it = _feed(sink).items[0]
    assert it["tool_stages"] == RAN
    assert SECRET_ARGS not in sink.feed.cfg.ledger.read_text()


async def test_http_unreachable_upstream_is_no_answer_not_ran(tmp_path):
    sink, front, ledger, verdicts = await _http_rig(tmp_path, "json", broken=True)
    with use_verdict_recorder(verdicts):
        async with front:
            r = await front.post("/mcp", json=call("search", 5, q="x"))
    ledger.close()
    assert r.status_code == 502
    it = _feed(sink).items[0]
    assert it["child_status"] == "no_answer" and it["tool_stages"] == NO_RUN


# ---- review finding: an answer to another request that reuses the id --------

def test_a_ping_reusing_the_calls_id_cannot_pose_as_its_answer(rig):
    session, sink, _ = rig
    _send(session, rid=1)
    session.from_host(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    _answer(session, rid=1, result={})
    _answer(session, rid=1, result={})
    assert not [r for r in _rows(sink) if r["kind"] == "tool.answered"]
    assert _feed(sink).items[0]["tool_stages"] == NO_RUN


def test_a_ping_sent_first_with_the_same_id_also_blocks_it(rig):
    session, sink, _ = rig
    session.from_host(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
    _send(session, rid=2)
    _answer(session, rid=2, result={})
    assert not [r for r in _rows(sink) if r["kind"] == "tool.answered"]


def test_an_id_free_to_reuse_after_its_answer_works_again(rig):
    session, sink, _ = rig
    session.from_host(b'{"jsonrpc":"2.0","id":3,"method":"ping"}\n')
    _answer(session, rid=3, result={})          # the ping's answer settles its id
    _send(session, rid=3)
    _answer(session, rid=3)
    assert len([r for r in _rows(sink) if r["kind"] == "tool.answered"]) == 1


async def test_http_batch_with_a_colliding_id_is_not_confirmed(tmp_path):
    sink, front, ledger, verdicts = await _http_rig(tmp_path, "json")
    batch = [call("search", 1, q="x"), {"jsonrpc": "2.0", "id": 1, "method": "ping"}]
    with use_verdict_recorder(verdicts):
        async with front:
            await front.post("/mcp", json=batch)
    ledger.close()
    assert not [r for r in _rows(sink) if r["kind"] == "tool.answered"
                and r["child_status"] != "no_answer"]
    assert _feed(sink).items[0]["tool_stages"]["executed"] is False

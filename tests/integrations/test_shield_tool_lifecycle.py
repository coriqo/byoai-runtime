"""The tool lifecycle in the feed: requested is not executed is not result.

Rows come from real request/response shapes (no live calls). Only an interposer
row (tool.result) may raise ``executed``/``result``; nothing a page, a reply
row or the wire says can."""
import json

from byoai.integrations.shield import Feed, ShieldConfig, clean_browser_row, feed_page

NO_RUN = {"requested": True, "allowed": False, "executed": False, "result": False,
          "reported": False}


def feed_of(tmp_path, rows):
    ledger = tmp_path / "captures.jsonl"
    ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    cfg = ShieldConfig(
        ledger=ledger, seal_path=tmp_path / "sealchain.json", key_dir=tmp_path / "keys",
        policy_path=tmp_path / "policy.json", managed_policy_path=tmp_path / "m.json",
        sig_every=4, max_interactions=100)
    feed = Feed(cfg)
    feed.scan_initial()
    return feed


def _req(app, t="09:00:00"):
    return {"wall_clock": f"2026-11-01 {t}", "kind": "desktop.chat.request",
            "target": f"{app}.example", "app": app, "chars": 12}


def _reply(app, tools, **extra):
    return {"wall_clock": "2026-11-01 09:00:05", "kind": "desktop.chat.response",
            "target": f"{app}.example", "app": app, "tools": tools, **extra}


def test_model_reply_tools_are_requested_only_for_each_ecosystem(tmp_path):
    # Anthropic tool_use, OpenAI tool_calls, Gemini functionCall all reach the
    # ledger as a reply row's tools[]: names, never arguments.
    rows = []
    for app, name in (("claude", "get_weather"), ("chatgpt", "lookup_order"), ("gemini", "search_docs")):
        rows += [_req(app), _reply(app, [name])]
    feed = feed_of(tmp_path, rows)
    with_tools = [it for it in feed.items if it["tools"]]
    assert len(with_tools) == 3
    assert all(it["tool_stages"] == NO_RUN for it in with_tools)


def test_mcp_tools_call_on_the_wire_is_requested_with_its_real_name(tmp_path):
    feed = feed_of(tmp_path, [_reply("claude", ["read_file"], mcp=True)])
    it = feed.items[0]
    assert it["source"] == "mcp" and it["tool"] == "read_file"
    assert it["verb"] == "Tool requested: read_file"
    assert it["tool_stages"] == NO_RUN


def test_interposer_result_row_means_allowed_not_executed(tmp_path):
    rows = [
        {"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call", "tool": "send_email",
         "call_id": "c1", "mandate_verdict": "allowed"},
        {"wall_clock": "2026-11-01 09:00:01", "kind": "tool.result", "tool": "send_email",
         "call_id": "c1"},
    ]
    (tmp_path / "b").mkdir()
    it = feed_of(tmp_path, rows).items[0]
    assert it["tool"] == "send_email" and "send_email" in it["verb"]
    assert it["tool_stages"] == {**NO_RUN, "allowed": True}
    s = feed_page(feed_of(tmp_path / "b", rows), {"summary_since": ["2026-11-01"]})["summary"]
    assert s["tool_executed"] == 0 and s["tool_result"] == 0


def test_replayed_call_row_is_not_a_second_call(tmp_path):
    call = {"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call", "tool": "t", "call_id": "c9"}
    assert len(feed_of(tmp_path, [call, call]).items) == 1


def test_request_with_no_result_stays_visible(tmp_path):
    feed = feed_of(tmp_path, [{"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call",
                               "tool": "send_email", "call_id": "c2"}])
    it = feed.items[0]
    assert it["tool_stages"] == NO_RUN and it["status"] == "running"
    s = feed_page(feed, {"summary_since": ["2026-11-01"]})["summary"]
    assert (s["tool_requested"], s["tool_executed"], s["tool_result"], s["tool_no_result"]) == (1, 0, 0, 1)


def test_refused_call_is_never_executed(tmp_path):
    rows = [
        {"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call", "tool": "wire_money",
         "call_id": "c3", "mandate_verdict": "blocked"},
        {"wall_clock": "2026-11-01 09:00:01", "kind": "tool.error", "tool": "wire_money",
         "call_id": "c3", "error_type": "mandate_blocked"},
    ]
    it = feed_of(tmp_path, rows).items[0]
    assert it["status"] == "failed" and it["tool_stages"] == NO_RUN


def test_unnamed_tool_is_not_called_execute(tmp_path):
    it = feed_of(tmp_path, [{"wall_clock": "2026-11-01 09:00:00", "kind": "tool.call"}]).items[0]
    assert it["tool"] == "unnamed tool"


def test_tools_filter_and_counts(tmp_path):
    feed = feed_of(tmp_path, [_req("claude"), _reply("claude", ["x"]), _req("chatgpt", "09:05:00")])
    out = feed_page(feed, {"need": ["tools"], "summary_since": ["2026-11-01"]})
    assert out["total"] >= 1 and all(it["tool_stages"] for it in out["items"])
    assert out["summary"]["tool_requested"] == 1


# ---- a forged "executed" claim is rejected -------------------------------

FORGED = {"status": "executed", "tool_status": "executed", "executed": True, "result": "ok",
          "tool_stages": {"requested": True, "executed": True, "result": True},
          "arguments": {"to": "a@b.c"}, "output": "secret", "evidence_level": "verified",
          "tools": ["web.run"], "kind": "browser.chat.reply", "app": "claude"}


def test_page_claim_of_execution_is_dropped_by_the_allowlist():
    out = clean_browser_row(FORGED)
    assert out is not None
    for k in ("executed", "result", "tool_stages", "tool_status", "arguments", "output"):
        assert k not in out
    assert "status" not in out          # only an int HTTP status survives, never a word
    assert out.get("evidence_level") != "verified"
    assert out["tools"] == ["web.run"]


def test_forged_reply_row_still_shows_requested_only(tmp_path):
    send = {"wall_clock": "2026-11-01 09:00:00", "kind": "browser.chat.request", "app": "claude",
            "chars": 5, "send_id": "abcdef123456"}
    reply = {"wall_clock": "2026-11-01 09:00:03", "send_id": "abcdef123456", **FORGED}
    feed = feed_of(tmp_path, [send, {**reply, "tool_stages": FORGED["tool_stages"]}])
    it = next(i for i in feed.items if i["tools"])
    assert it["tool_stages"] == NO_RUN
    assert "arguments" not in json.dumps(it) and "secret" not in json.dumps(it)


def test_forged_stages_on_a_proxy_reply_row_are_ignored(tmp_path):
    feed = feed_of(tmp_path, [_req("claude"),
                              _reply("claude", ["x"], tool_stages=FORGED["tool_stages"],
                                     status="executed", executed=True)])
    it = next(i for i in feed.items if i["tools"])
    assert it["tool_stages"] == NO_RUN


def test_a_desktop_reply_never_attaches_tools_to_a_browser_message(tmp_path):
    browser = {"wall_clock": "2026-11-01 09:00:00", "kind": "browser.chat.request",
               "app": "claude", "chars": 5, "send_id": "abcdef123456"}
    feed = feed_of(tmp_path, [browser, _reply("claude", ["x"])])
    assert all(not it["tools"] for it in feed.items)

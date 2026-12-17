"""The capture proxy addon, driven with stand-in flows (no network)."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("mitmproxy")

from byoai.integrations.shield_proxy import ShieldProxy, reply_text  # noqa: E402

SECRET = "email j.rivers@gmail.com card 4242424242424242"


class _Req:
    def __init__(self, host, path, body):
        self.pretty_host = host
        self.path = path
        self.path_components = tuple(p for p in path.split("?")[0].split("/") if p)  # no query, as mitmproxy
        self.pretty_url = f"https://{host}{path}"
        self._body = body

    def get_text(self, strict=False):
        return self._body

    def set_text(self, text):
        self._body = text


class _Resp:
    def __init__(self, text, status=200):
        self._text = text
        self.status_code = status

    def get_text(self, strict=False):
        return self._text


class _Flow:
    def __init__(self, host, path, body):
        self.request = _Req(host, path, body)
        self.response = None
        self.metadata: dict = {}


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    import byoai.integrations.shield as sh
    real = sh._fingerprint_key
    monkeypatch.setattr(sh, "_fingerprint_key",
                        lambda p=None: real(tmp_path / "fp.key"))
    return ShieldProxy(ledger=tmp_path / "captures.jsonl",
                       policy_path=tmp_path / "policy.json")


def _rows(proxy):
    return [json.loads(x) for x in proxy.ledger.read_text().splitlines()]


def _chat(body):
    return _Flow("claude.ai", "/api/organizations/o1/chat_conversations/c1/completion",
                 json.dumps(body))


def test_default_redacts_before_send_and_logs_no_text(proxy):
    flow = _chat({"prompt": SECRET, "timezone": "America/Chicago"})
    proxy.request(flow)
    sent = json.loads(flow.request.get_text())
    assert sent["prompt"] == "email [EMAIL_1] card [CARD_1]"
    (row,) = _rows(proxy)
    assert row["kind"] == "desktop.chat.request"
    assert row["verdict"] == "redacted(2)"
    assert "j.rivers" not in json.dumps(row) and "4242" not in json.dumps(row)
    assert "prompt" not in row and "preview" not in row
    assert row["chars"] == len(SECRET)


def test_observe_sends_unchanged_but_still_logs_no_text(proxy):
    proxy.policy_path.write_text(json.dumps({"policy_version": 2, "mode": "observe"}))
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    assert json.loads(flow.request.get_text())["prompt"] == SECRET
    assert "j.rivers" not in proxy.ledger.read_text()


def test_block_stops_credentials_locally(proxy):
    proxy.policy_path.write_text(json.dumps({"mode": "block"}))
    flow = _chat({"prompt": "use AKIAIOSFODNN7EXAMPLE now"})
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    (row,) = _rows(proxy)
    assert row["kind"] == "desktop.verdict.denied"
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(row)


def test_app_turned_off_is_pure_pass_through(proxy):
    proxy.policy_path.write_text(json.dumps({"apps": {"claude": False}}))
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    assert json.loads(flow.request.get_text())["prompt"] == SECRET
    assert not proxy.ledger.exists()


def test_reply_flags_without_reply_text(proxy):
    flow = _chat({"prompt": "hi"})
    proxy.request(flow)
    sse = "\n".join([
        'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"sent to "}}',
        'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"j.rivers@gmail.com"}}',
    ])
    flow.response = _Resp(sse)
    proxy.response(flow)
    reply = _rows(proxy)[-1]
    assert reply["kind"] == "desktop.chat.response"
    assert reply["flags"] == ["pii:reply_pii_echo"]
    assert "j.rivers" not in json.dumps(reply)


def test_reply_text_reads_sse_and_json():
    assert reply_text('data: {"completion":"a"}\ndata: {"completion":"b"}') == "ab"
    assert reply_text(json.dumps({"content": [{"type": "text", "text": "x"}]})) == "x"


def test_chatgpt_is_governed_by_default_and_left_alone_once_turned_off(proxy):
    body = {"messages": [{"content": {"content_type": "text", "parts": [SECRET]}}]}
    proxy.policy_path.write_text(json.dumps({"apps": {"chatgpt": False}}))
    flow = _Flow("chatgpt.com", "/backend-api/conversation", json.dumps(body))
    proxy.request(flow)                       # turned off: untouched
    assert not proxy.ledger.exists()
    proxy.policy_path.unlink()                # the default policy: on
    proxy._policy = None
    flow = _Flow("chatgpt.com", "/backend-api/conversation", json.dumps(body))
    proxy.request(flow)
    sent = json.loads(flow.request.get_text())
    assert "j.rivers" not in json.dumps(sent)
    (row,) = _rows(proxy)
    assert row["app"] == "chatgpt" and "j.rivers" not in json.dumps(row)


def test_uncovered_app_is_never_inspected_even_if_toggled(proxy):
    proxy.policy_path.write_text(json.dumps({"apps": {"gemini": True}}))
    flow = _Flow("gemini.google.com", "/v1/messages", json.dumps({"prompt": SECRET}))
    proxy.request(flow)
    assert not proxy.ledger.exists()


def test_reply_text_reads_openai_streams():
    chat = 'data: {"choices":[{"delta":{"content":"hi "}}]}\ndata: {"choices":[{"delta":{"content":"there"}}]}'
    assert reply_text(chat) == "hi there"
    resp = 'data: {"type":"response.output_text.delta","delta":"ok"}'
    assert reply_text(resp) == "ok"


def test_register_block_stops_a_registered_app_from_the_signed_policy(proxy, tmp_path):
    # FINRA P-4b: the block comes from the locked, signed managed policy; the row names the app, never the text.
    managed = tmp_path / "managed.json"
    managed.write_text(json.dumps({"envelope": {"document": {
        "policy": {"mode": "redact", "register_apps": {"Claude": {"action": "block", "reason": "No.", "decided_by": "Dana"}}},
        "locked": ["register_apps"]}}}))
    proxy.managed_policy_path = managed
    flow = _chat({"prompt": "an ordinary question"})
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    (row,) = _rows(proxy)
    assert row["kind"] == "desktop.verdict.denied" and "flag:register_app" in row["flags"]
    assert "ordinary question" not in json.dumps(row)


def _managed(tmp_path, policy, locked):
    f = tmp_path / "managed.json"
    f.write_text(json.dumps({"envelope": {"document": {"policy": policy, "locked": locked}}}))
    return f


def test_locked_apps_and_register_apply_over_a_local_file_that_skips_the_app(proxy, tmp_path):
    # The local file turns claude off; the signed policy locks apps and register_apps, so the proxy follows it.
    proxy.policy_path.write_text(json.dumps({"apps": {"claude": False}}))
    proxy.managed_policy_path = _managed(tmp_path, {
        "mode": "redact", "apps": {"claude": True},
        "register_apps": {"Claude": {"action": "block", "reason": "No.", "decided_by": "Dana"}}}, ["apps", "register_apps"])
    flow = _chat({"prompt": "an ordinary question"})
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403


def test_register_stops_a_file_upload_to_a_registered_app(proxy, tmp_path):
    proxy.managed_policy_path = _managed(tmp_path, {
        "register_apps": {"Claude": {"action": "block", "reason": "No.", "decided_by": "Dana"}}}, ["register_apps"])
    body = (b'--B\r\nContent-Disposition: form-data; name="file"; filename="a.pdf"\r\n'
            b'Content-Type: application/pdf\r\n\r\n%PDF\r\n--B--\r\n')
    flow = _Flow("claude.ai", "/backend-api/files", "")
    flow.request.method = "POST"
    flow.request.headers = {"content-type": "multipart/form-data; boundary=B"}
    flow.request.get_content = lambda strict=False: body
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    (row,) = _rows(proxy)
    assert row["verdict"] == "blocked" and "flag:register_app" in row["flags"] and "a.pdf" not in json.dumps(row)


def test_a_records_decision_sets_what_a_row_keeps_for_its_app(proxy, tmp_path):
    # FINRA P-6: the signed policy keeps text for Claude only; the row stores the values it was made under.
    proxy.managed_policy_path = _managed(tmp_path, {
        "mode": "redact", "scope_records": {"Claude": {"keep_text": True, "retention_days": 90, "set_by": "Dana Okafor"}}},
        ["scope_records"])
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    (row,) = _rows(proxy)
    assert row["records"] == {"keep_text": True, "retention_days": 90, "scope": "Claude", "set_by": "Dana Okafor"}
    assert row["preview"] and "j.rivers" not in row["preview"] and "4242" not in row["preview"]  # kept, redacted
    other = _Flow("chatgpt.com", "/backend-api/conversation",
                  json.dumps({"messages": [{"content": {"content_type": "text", "parts": [SECRET]}}]}))
    proxy.request(other)
    last = _rows(proxy)[-1]  # an app with no decision keeps no text, and says what it was made under
    assert last["app"] == "chatgpt" and "preview" not in last and last["records"] == {"keep_text": False, "retention_days": 30}


def test_a_local_file_cannot_turn_text_keeping_on_for_a_scoped_app(proxy, tmp_path):
    proxy.policy_path.write_text(json.dumps({"keep_text": True, "retention_days": 365,
                                             "scope_records": {"Claude": {"keep_text": True, "retention_days": 365}}}))
    proxy.managed_policy_path = _managed(tmp_path, {
        "mode": "redact", "scope_records": {"Claude": {"keep_text": False, "retention_days": 7, "set_by": "Dana"}}},
        ["scope_records"])
    proxy.request(_chat({"prompt": SECRET}))
    (row,) = _rows(proxy)
    assert "preview" not in row and row["records"]["retention_days"] == 7 and row["records"]["keep_text"] is False


def test_a_host_header_naming_another_site_does_not_skip_the_check(proxy):
    flow = _chat({"prompt": "my key is AKIAQWERTYUIOPASDFGH"})
    flow.request.host, flow.request.pretty_host = "claude.ai", "example.org"
    proxy.request(flow)
    assert flow.response is not None and _rows(proxy)[0]["verdict"] == "blocked"


def test_a_body_nested_too_deep_to_read_is_not_sent(proxy):
    flow = _Flow("claude.ai", "/api/organizations/o1/chat_conversations/c1/completion",
                 '{"prompt":' + "[" * 200_000 + '"AKIAQWERTYUIOPASDFGH"' + "]" * 200_000 + "}")
    proxy.request(flow)
    assert flow.response is not None
    assert _rows(proxy)[-1]["flags"] == ["flag:unreadable"]


def test_a_destination_and_a_host_header_for_two_different_apps_are_refused(proxy):
    flow = _chat({"prompt": "hello"})
    flow.request.host, flow.request.pretty_host = "claude.ai", "chatgpt.com"
    proxy.request(flow)
    assert flow.response is not None and _rows(proxy)[-1]["flags"] == ["flag:unreadable"]


def test_an_uncovered_destination_with_a_covered_host_header_is_still_checked(proxy):
    flow = _chat({"prompt": "my key is AKIAQWERTYUIOPASDFGH"})
    for real in ("10.0.0.9", "api2.cursor.sh", "example.org"):
        flow.request.host, flow.response = real, None
        proxy.request(flow)
        assert flow.response is not None, real


@pytest.mark.parametrize("depth", [300, 600, 900, 2000, 20_000])
def test_no_depth_lets_a_detail_through_unredacted(proxy, depth):
    raw = '{"prompt":"write to j.rivers@example.org","x":' + "[" * depth + "]" * depth + "}"
    flow = _Flow("claude.ai", "/api/organizations/o1/chat_conversations/c1/completion", raw)
    proxy.request(flow)
    assert flow.response is not None or "j.rivers" not in flow.request.get_text()


def test_observe_mode_still_stops_nothing(proxy):
    proxy.policy_path.write_text(json.dumps({"policy_version": 2, "mode": "observe"}))
    flow = _Flow("claude.ai", "/api/organizations/o1/chat_conversations/c1/completion",
                 '{"prompt":"x","y":' + "[" * 200_000 + "]" * 200_000 + "}")
    proxy.request(flow)
    assert flow.response is None
    (row,) = _rows(proxy)  # and the record says one went out unread
    assert row["kind"] == "desktop.chat.request" and row["flags"] == ["flag:unreadable"]


def test_a_record_that_cannot_be_written_never_lets_a_stopped_message_out(proxy, monkeypatch):
    from byoai.integrations import shield_proxy as sp

    def full(*_):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(sp, "append_row", full)
    deep = _chat({})
    deep.request.set_text('{"prompt":' + "[" * 200_000 + "]" * 200_000 + "}")
    for flow in (_chat({"prompt": "my key is AKIAQWERTYUIOPASDFGH"}), deep):
        proxy.request(flow)
        assert flow.response is not None
    proxy._policy = {**proxy.policy(), "blocked_apps": ["claude"]}
    flow = _chat({"prompt": "hello"})
    proxy.request(flow)
    assert flow.response is not None
    proxy._policy = {**proxy._policy, "blocked_apps": None}
    flow = _chat({"prompt": SECRET})  # redaction still happens
    proxy.request(flow)
    assert "j.rivers" not in flow.request.get_text()


@pytest.mark.parametrize("broken", ["append_row", "evaluate", "inspect_text", "all_message_text", "redact_json_body",
                                    "records_for", "apply_register"])
def test_any_error_while_checking_means_not_sent(proxy, monkeypatch, broken):
    from byoai.integrations import shield_proxy as sp

    def fail(*_, **__):
        raise RuntimeError("broken") if broken != "append_row" else OSError(28, "full")
    monkeypatch.setattr(sp, broken, fail)
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    assert flow.response is not None or "j.rivers" not in flow.request.get_text()
    flow = _chat({"prompt": "my key is AKIAQWERTYUIOPASDFGH"})
    proxy.request(flow)
    assert flow.response is not None
    proxy._policy = {**proxy.policy(), "mode": "observe"}  # record-only stops nothing, whatever breaks
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    assert flow.response is None


def test_an_upload_whose_check_fails_is_not_sent(proxy, monkeypatch):
    from byoai.integrations import shield_proxy as sp

    def fail(*_, **__):
        raise OSError(28, "full")
    monkeypatch.setattr(sp, "inspect_file", fail)
    flow = _Flow("claude.ai", "/api/organizations/o1/upload", "")
    body = b'--b\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\nhi\r\n--b--\r\n'
    flow.request.headers = {"content-type": "multipart/form-data; boundary=b"}
    flow.request.get_content = lambda strict=False: body
    flow.request.method = "POST"
    proxy.request(flow)
    assert flow.response is not None


def test_an_error_on_a_site_that_is_not_an_ai_app_stops_nothing(proxy, monkeypatch):
    from byoai.integrations import shield_proxy as sp
    monkeypatch.setattr(sp, "not_covered_reason", lambda *_: 1 / 0)
    flow = _Flow("bank.example", "/pay", "{}")
    with __import__("contextlib").suppress(ZeroDivisionError):
        proxy.request(flow)
    assert flow.response is None


def test_a_full_disk_that_takes_the_log_with_it_stops_no_refusal(proxy, monkeypatch):
    """Without a console, stderr is a file on the same disk as the ledger."""
    import sys

    from byoai.integrations import shield_proxy as sp

    class Full:
        def write(self, _):
            raise OSError(28, "full")

        def flush(self):
            raise OSError(28, "full")

    def full(*_):
        raise OSError(28, "full")
    monkeypatch.setattr(sp, "append_row", full)
    monkeypatch.setattr(sys, "stderr", Full())
    for policy in ({"blocked_apps": ["claude"]}, {"blocked_apps": ["claude"], "mode": "observe"}, {}):
        proxy._policy = {**proxy.policy(), "blocked_apps": None, "mode": "redact", **policy}
        flow = _chat({"prompt": "my key is AKIAQWERTYUIOPASDFGH"})
        proxy.request(flow)
        assert flow.response is not None, policy


def test_a_policy_that_stops_loading_leaves_the_last_one_in_force(proxy, monkeypatch):
    from byoai.integrations import shield_proxy as sp

    def fail(*_):
        raise PermissionError("no")
    proxy.policy()
    monkeypatch.setattr(sp, "load_effective_policy", fail)
    proxy._policy_at = 0
    flow = _chat({"prompt": SECRET})
    proxy.request(flow)
    assert flow.response is None and "j.rivers" not in flow.request.get_text()  # redacted as before
    proxy._policy = None  # never loaded at all
    flow = _chat({"prompt": "hello"})
    proxy.request(flow)
    assert flow.response is not None
    other = _Flow("example.org", "/x", "{}")
    proxy.request(other)
    assert other.response is None

"""``blocked_apps`` on the Mac (ESP-5): the signed list is read defensively and the capture proxy refuses the send.

Needs no mitmproxy: where it is missing, a stand-in for ``http.Response.make`` is installed for the refusal.
"""
from __future__ import annotations

import json
import sys
import types

import pytest

from byoai.integrations import shield_blocked_apps as blocked
from byoai.integrations.shield import ShieldConfig, load_policy, read_policy
from byoai.integrations.shield_proxy import BLOCKED_APP_MESSAGE, ShieldProxy

APPS = {"chatgpt": True, "claude": True, "mistral": False}


def test_clean_blocked_apps_is_defensive():
    assert blocked.clean_blocked_apps(["mistral", "claude", "claude"], APPS) == ["claude", "mistral"]
    assert blocked.clean_blocked_apps(None, APPS) is None
    assert blocked.clean_blocked_apps([], APPS) is None               # empty is no block
    assert blocked.clean_blocked_apps("claude", APPS) is None         # not a list
    assert blocked.clean_blocked_apps({"claude": True}, APPS) is None
    assert blocked.clean_blocked_apps(["claude"], None) is None       # no apps to check the name against
    assert blocked.clean_blocked_apps(["nope", 3, None, "", "x" * 65, "claude"], APPS) == ["claude"]
    many = {f"a{i}": True for i in range(80)}
    assert len(blocked.clean_blocked_apps(list(many), many)) == blocked.MAX_NAMES


def test_enforced_names_needs_the_key_locked_and_a_policy():
    pol = {"apps": APPS, "blocked_apps": ["claude"]}
    assert blocked.enforced_names({"policy": pol, "locked": ["blocked_apps"]}) == ["claude"]
    assert blocked.enforced_names({"policy": pol, "locked": ["mode"]}) is None
    assert blocked.enforced_names({"policy": None, "locked": ["blocked_apps"]}) is None
    assert blocked.enforced_names({"policy": {"apps": APPS}, "locked": ["blocked_apps"]}) is None
    assert blocked.enforced_names("garbage") is None


def _managed(tmp_path, policy, locked):
    f = tmp_path / "managed.json"
    f.write_text(json.dumps({"envelope": {"document": {"policy": policy, "locked": locked}}}))
    return f


def test_load_policy_reads_the_signed_list_and_a_newer_version_without_it_lifts_the_block(tmp_path):
    cfg = ShieldConfig(ledger=tmp_path / "l", seal_path=tmp_path / "s", key_dir=tmp_path,
                       policy_path=tmp_path / "policy.json",
                       managed_policy_path=_managed(tmp_path, {"apps": APPS, "blocked_apps": ["mistral", "claude"]},
                                                    ["apps", "blocked_apps"]))
    assert load_policy(cfg)["blocked_apps"] == ["claude", "mistral"]
    assert load_policy(cfg)["apps"]["mistral"] is False               # false still means "not checked"
    _managed(tmp_path, {"apps": APPS}, ["apps"])                      # the next version: no field, no lock
    assert "blocked_apps" not in load_policy(cfg)


def test_a_local_file_can_never_set_a_block(tmp_path):
    (tmp_path / "policy.json").write_text(json.dumps({"apps": APPS, "blocked_apps": ["claude"]}))
    assert "blocked_apps" not in read_policy(tmp_path / "policy.json")


# --------------------------------------------------------------- the proxy
class _Req:
    def __init__(self, host, path, body):
        self.pretty_host, self.path, self._body = host, path, body
        self.path_components = tuple(p for p in path.split("?")[0].split("/") if p)
        self.pretty_url = f"https://{host}{path}"

    def get_text(self, strict=False):
        return self._body

    def set_text(self, text):
        self._body = text


class _Flow:
    def __init__(self, host, path, body):
        self.request, self.response, self.metadata = _Req(host, path, body), None, {}


@pytest.fixture(autouse=True)
def _http_stand_in(monkeypatch):
    try:
        import mitmproxy.http  # noqa: F401  # pyright: ignore[reportMissingImports]  # optional dependency, not installed in CI
        return
    except ImportError:
        pass

    class Response:
        def __init__(self, status, content, headers):
            self.status_code, self.content, self.headers = status, content, headers

        @staticmethod
        def make(status, content, headers):
            return Response(status, content, headers)

    pkg, http = types.ModuleType("mitmproxy"), types.ModuleType("mitmproxy.http")
    http.Response, pkg.http = Response, http
    monkeypatch.setitem(sys.modules, "mitmproxy", pkg)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", http)


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    import byoai.integrations.shield as sh
    real = sh._fingerprint_key
    monkeypatch.setattr(sh, "_fingerprint_key", lambda p=None: real(tmp_path / "fp.key"))
    return ShieldProxy(ledger=tmp_path / "captures.jsonl", policy_path=tmp_path / "policy.json")


def _rows(proxy):
    return [json.loads(x) for x in proxy.ledger.read_text().splitlines()] if proxy.ledger.exists() else []


def _chat(host="claude.ai", path="/api/organizations/o1/chat_conversations/c1/completion"):
    return _Flow(host, path, json.dumps({"prompt": "an ordinary question"}))


def _block(proxy, tmp_path, names, apps=None, locked=("apps", "blocked_apps"), mode="observe"):
    pol = {"mode": mode, "apps": apps or APPS}
    if names is not None:
        pol["blocked_apps"] = names
    proxy.managed_policy_path = _managed(tmp_path, pol, list(locked))
    proxy._policy = None


def test_a_blocked_app_is_refused_with_the_administrators_reason_and_no_text_is_logged(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])                     # even in observe mode: a block is an order
    flow = _chat()
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    assert json.loads(flow.response.content)["error"]["message"] == BLOCKED_APP_MESSAGE
    assert "workspace administrator blocked this app" in BLOCKED_APP_MESSAGE
    (row,) = _rows(proxy)
    assert row["kind"] == "desktop.verdict.denied" and row["verdict"] == "blocked" and row["app"] == "claude"
    assert row["flags"] == ["flag:blocked_app"]
    assert "ordinary question" not in json.dumps(row)


def test_a_blocked_app_wins_over_apps_false(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"], apps={"claude": False, "chatgpt": True})
    flow = _chat()
    proxy.request(flow)
    assert flow.response is not None and flow.response.status_code == 403


def test_only_the_named_app_is_refused(proxy, tmp_path):
    _block(proxy, tmp_path, ["chatgpt"])
    flow = _chat()                                           # claude is not on the list
    proxy.request(flow)
    assert flow.response is None


def test_no_field_and_an_empty_field_behave_exactly_as_before(proxy, tmp_path):
    for names in (None, []):
        _block(proxy, tmp_path, names)
        flow = _chat()
        proxy.request(flow)
        assert flow.response is None
        assert all(r["kind"] != "desktop.verdict.denied" for r in _rows(proxy))
        assert not any("blocked_app" in json.dumps(r) for r in _rows(proxy))


def test_a_garbage_or_unlocked_field_is_ignored(proxy, tmp_path):
    for names, locked in (("claude", ("apps", "blocked_apps")), ({"claude": True}, ("apps", "blocked_apps")),
                          ([3, None, "nope"], ("apps", "blocked_apps")), (["claude"], ("apps",))):
        _block(proxy, tmp_path, names, locked=locked)
        flow = _chat()
        proxy.request(flow)
        assert flow.response is None


def test_a_later_policy_without_the_field_unblocks(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    flow = _chat()
    proxy.request(flow)
    assert flow.response is not None
    _block(proxy, tmp_path, None)
    flow = _chat()
    proxy.request(flow)
    assert flow.response is None


def test_a_page_load_or_a_read_of_a_blocked_app_is_not_a_send(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    flow = _Flow("claude.ai", "/api/organizations/o1/usage", "")
    proxy.request(flow)
    assert flow.response is None


def _write(method, path, host="claude.ai"):
    flow = _Flow(host, path, "file-bytes-and-text")
    flow.request.method = method
    return flow


def test_every_write_to_a_blocked_app_is_refused_including_uploads_and_other_paths(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for method, path in (("POST", "/api/organizations/o1/upload"), ("PUT", "/api/files/f1"),
                         ("PATCH", "/api/chat_conversations/c1"), ("DELETE", "/api/chat_conversations/c1"),
                         ("POST", "/api/organizations/o1/chat_conversations/c1/attachments")):
        flow = _write(method, path)
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, (method, path)
    assert "file-bytes" not in proxy.ledger.read_text()
    rows = _rows(proxy)
    assert rows and all(r["app"] == "claude" and r["target"] == "claude.ai" for r in rows)
    assert len(rows) == 1                                      # the non-chat writes are logged once a minute per host


def test_reads_the_means_paths_and_sign_in_still_pass_so_the_app_can_say_why(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for method, path in (("GET", "/"), ("HEAD", "/chats"), ("OPTIONS", "/api/x"), ("GET", "/api/organizations/o1/chat_conversations"),
                         ("POST", "/api/organizations/o1/usage"), ("POST", "/api/auth/callback"), ("POST", "/oauth/token"),
                         ("POST", "/login"), ("POST", "/api/auth/csrf")):
        flow = _write(method, path)
        proxy.request(flow)
        assert flow.response is None, (method, path)


def test_writes_to_an_app_that_is_not_blocked_are_untouched(proxy, tmp_path):
    _block(proxy, tmp_path, ["chatgpt"])
    flow = _write("POST", "/api/organizations/o1/upload")
    proxy.request(flow)
    assert flow.response is None


def test_the_sign_in_exemption_is_anchored_nested_paths_are_refused(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for path in ("/api/organizations/o1/sso/upload", "/backend-api/token/x", "/api/auth/callback/extra",
                 "/api/organizations/o1/auth/callback", "/oauth/token/x", "/x/login", "/api/auth/other",
                 "/files/csrf"):
        flow = _write("POST", path)
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, path


def test_a_large_or_multipart_body_to_a_real_sign_in_path_is_refused(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    big = _Flow("claude.ai", "/oauth/token", "x" * 9000)
    big.request.method = "POST"
    proxy.request(big)
    assert big.response is not None and big.response.status_code == 403
    multi = _write("POST", "/api/auth/callback")
    multi.request.headers = {"content-type": "multipart/form-data; boundary=B"}
    proxy.request(multi)
    assert multi.response is not None and multi.response.status_code == 403
    declared = _write("POST", "/login")
    declared.request.headers = {"content-length": "999999"}
    proxy.request(declared)
    assert declared.response is not None and declared.response.status_code == 403
    small = _write("POST", "/login")
    small.request.headers = {"content-type": "application/json"}
    proxy.request(small)
    assert small.response is None


def _get(path, headers=None, host="claude.ai"):
    flow = _Flow(host, path, "")
    flow.request.method = "GET"
    flow.request.headers = headers or {}
    return flow


def test_a_websocket_upgrade_is_refused_before_the_read_exemption(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for headers in ({"upgrade": "websocket", "connection": "Upgrade"}, {"Upgrade": "websocket"}, {"connection": "keep-alive, Upgrade"}):
        flow = _get("/ws/chat", headers)
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, headers
    plain = _get("/chats", {"accept": "text/html"})
    proxy.request(plain)
    assert plain.response is None                                  # an ordinary page load still passes
    other = _get("/ws/chat", {"upgrade": "websocket"}, host="chatgpt.com")
    proxy.request(other)
    assert other.response is None                                  # chatgpt is not blocked here
    assert not any("ws/chat" in json.dumps(r) for r in _rows(proxy))


def test_an_open_websocket_to_a_blocked_app_is_dropped_and_killed(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    dropped, killed = [], []

    class _Msg:
        def drop(self):
            dropped.append(1)

    class _WsFlow(_Flow):
        def __init__(self, host):
            super().__init__(host, "/ws", "")
            self.websocket = types.SimpleNamespace(messages=[_Msg()])

        def kill(self):
            killed.append(1)
    proxy.websocket_message(_WsFlow("claude.ai"))
    assert dropped and killed
    dropped.clear(), killed.clear()
    proxy.websocket_message(_WsFlow("chatgpt.com"))
    assert not dropped and not killed
    assert all("message" not in json.dumps(r) for r in _rows(proxy))


def test_the_means_patterns_are_not_an_allowlist(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for path in ("/api/organizations/o1/system_prompts", "/desktop/features", "/api/organizations/o1/usage/export",
                 "/api/x/organizations/o1/usage", "/api/organizations/o1/cowork_sysprompt_map"):
        flow = _write("POST", path)
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, path
    ok = _write("POST", "/api/organizations/o1/usage")
    proxy.request(ok)
    assert ok.response is None                                      # the one exact usage route


def test_an_odd_path_is_never_exempt_whatever_it_resolves_to(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for path in ("/oauth/./token", "/oauth/../oauth/token", "/oauth%2ftoken", "/oauth%2Ftoken", "/oauth%5ctoken",
                 "//oauth/token", "/oauth//token", "/oauth/token/", "/oauth/%2e%2e/token", "/oauth/token%00",
                 "/oauth/%252e/token", "/login/"):
        flow = _write("POST", path)
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, path
    ok = _write("POST", "/oauth/token?grant_type=code")
    proxy.request(ok)
    assert ok.response is None                                      # the query is not part of the route


def test_a_chat_path_is_never_exempt_even_as_a_read(proxy, tmp_path):
    _block(proxy, tmp_path, ["claude"])
    for method in ("GET", "POST"):
        flow = _write(method, "/api/organizations/o1/chat_conversations/c1/completion")
        proxy.request(flow)
        assert flow.response is not None and flow.response.status_code == 403, method


# ------------------------------------------------ what this build can really refuse, and the in-process guard
def test_the_proxy_set_is_the_set_the_capture_proxy_covers():
    from byoai.integrations.shield import COVERED_APPS
    assert tuple(blocked.PROXY_APPS) == tuple(COVERED_APPS)
    assert "gemini" not in blocked.PROXY_APPS and "copilot" not in blocked.PROXY_APPS     # read only by the extension
    assert blocked.enforceable(["chatgpt", "gemini", "claude"]) == ["chatgpt", "claude"]
    assert blocked.enforceable(["gemini", "copilot"]) is None
    assert blocked.enforceable(None) is None


def test_is_blocked_reads_the_cleaned_list_and_raises_nothing():
    pol = {"apps": APPS, "blocked_apps": ["claude"]}
    assert blocked.is_blocked(pol, "claude") is True
    assert blocked.is_blocked(pol, "chatgpt") is False
    assert blocked.is_blocked(pol, None) is False
    assert blocked.is_blocked({"apps": APPS, "blocked_apps": "claude"}, "claude") is False
    assert blocked.is_blocked({"blocked_apps": ["claude"]}, "claude") is False           # no apps to check the name against
    assert blocked.is_blocked("garbage", "claude") is False


def _guard_policy(names, mode="observe"):
    from byoai.integrations.shield import default_policy
    pol = default_policy()
    pol["mode"] = mode
    if names is not None:
        pol["blocked_apps"] = names
    return pol


def test_the_in_process_guard_blocks_a_blocked_app_in_any_mode_and_names_no_text():
    from byoai.shield_guard import blocked_payload, check, check_raw
    pol = _guard_policy(["claude"])                                   # observe mode
    d = check({"messages": [{"role": "user", "content": "an ordinary question"}]}, policy=pol, app="claude")
    assert d.action == "block" and d.rules == ["blocked_app"] and d.body is None
    assert "ordinary" not in json.dumps([d.rules, d.labels])
    raw = check_raw(b"plain text, not json", policy=pol, app="claude")
    assert raw.decision.action == "block" and "blocked_app" in raw.decision.rules
    raw_json = check_raw(b'{"messages":[{"role":"user","content":"hi"}]}', policy=pol, app="claude")
    assert raw_json.decision.action == "block"
    msg = blocked_payload(d)["error"]["message"]
    assert "workspace administrator blocked this app" in msg


def test_the_guard_is_unchanged_for_other_apps_no_field_and_no_app_name():
    from byoai.shield_guard import check
    body = {"messages": [{"role": "user", "content": "an ordinary question"}]}
    for pol, app in ((_guard_policy(["claude"]), "chatgpt"), (_guard_policy(None), "claude"), (_guard_policy([]), "claude"),
                     (_guard_policy(["claude"]), None)):
        d = check(body, policy=pol, app=app)
        assert d.action == "allow" and "blocked_app" not in d.rules, (app, pol.get("blocked_apps"))

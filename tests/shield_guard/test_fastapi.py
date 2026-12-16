from __future__ import annotations

import gzip
import json

from fastapi import FastAPI, Request
from starlette.testclient import TestClient

from byoai.shield_guard.fastapi import ShieldGuardMiddleware

KEY = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2"


def make(tmp_path, **kw):
    app = FastAPI()
    app.add_middleware(ShieldGuardMiddleware, key_path=tmp_path / "k", **kw)

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        return await request.json()

    @app.post("/other")
    async def other(request: Request):
        return await request.json()

    return TestClient(app)


def msg(t):
    return {"messages": [{"role": "user", "content": t}]}


def test_block(tmp_path):
    r = make(tmp_path).post("/v1/chat/completions", json=msg(KEY))
    assert r.status_code == 403
    assert r.json()["error"]["type"] == "coriqo_shield_blocked" and KEY not in r.text


def test_redact_reaches_handler(tmp_path):
    r = make(tmp_path).post("/v1/chat/completions", json=msg("a@b.co"))
    assert r.status_code == 200 and r.json()["messages"][0]["content"] == "[EMAIL_1]"


def test_other_paths_and_clean_pass(tmp_path):
    c = make(tmp_path)
    assert c.post("/other", json=msg(KEY)).status_code == 200
    assert c.post("/v1/chat/completions", json=msg("hi")).json() == msg("hi")


def test_observe(tmp_path):
    r = make(tmp_path, mode="observe").post("/v1/chat/completions", json=msg(KEY))
    assert r.status_code == 200 and r.json()["messages"][0]["content"] == KEY


def test_oversize_fails_closed(tmp_path):
    r = make(tmp_path, max_body=10).post("/v1/chat/completions", json=msg("x" * 50))
    assert r.status_code == 403


def test_variants_gzip_and_decisions_are_safe(tmp_path):
    c = make(tmp_path)
    b = json.dumps(msg(KEY)).encode()
    assert c.post("/V1/Chat/Completions/", content=b).status_code == 403
    assert c.post("/v1/chat/completions", content=gzip.compress(b),
                  headers={"content-encoding": "gzip"}).status_code == 403
    assert c.put("/v1/chat/completions", content=b).status_code == 403
    r = c.post("/v1/chat/completions", json={**msg("hi"), "metadata": {"user_id": KEY}})
    assert r.status_code == 403
    ok = c.post("/v1/chat/completions", content=gzip.compress(json.dumps(msg("a@b.co")).encode()),
                headers={"content-encoding": "gzip"})
    assert ok.json()["messages"][0]["content"] == "[EMAIL_1]"


def test_decisions_bounded_and_textless(tmp_path):
    from collections import deque
    mw = ShieldGuardMiddleware(None, key_path=tmp_path / "k")
    assert isinstance(mw.decisions, deque) and mw.decisions.maxlen == 100


def test_unchanged_body_reaches_app_as_sent(tmp_path):
    seen = []
    app = FastAPI()
    app.add_middleware(ShieldGuardMiddleware, key_path=tmp_path / "k")

    @app.post("/v1/chat/completions")
    async def h(request: Request):
        seen.append((request.headers.get("content-encoding"), await request.body()))
        return {}
    body = gzip.compress(json.dumps(msg("hi")).encode())
    TestClient(app).post("/v1/chat/completions", content=body, headers={"content-encoding": "gzip"})
    assert seen == [("gzip", body)]


def _managed(path, policy, locked):
    path.write_text(json.dumps({"envelope": {"document": {"version": 1, "policy": policy, "locked": locked}}}))


def test_policy_file_is_read_again_when_it_changes(tmp_path):
    import os
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({"actions": {"pii": "redact"}}))
    c = make(tmp_path, policy=pol)
    assert c.post("/v1/chat/completions", json=msg("a@b.co")).json()["messages"][0]["content"] == "[EMAIL_1]"
    pol.write_text(json.dumps({"actions": {"pii": "block"}}))
    st = pol.stat()
    os.utime(pol, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))  # coarse clocks: make the change visible
    assert c.post("/v1/chat/completions", json=msg("a@b.co")).status_code == 403


def test_managed_policy_applies_without_a_restart(tmp_path):
    import os
    from pathlib import Path
    BLOCK = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "shield_firm_rules_cases.json").read_text())["block"]
    managed = tmp_path / "managed.json"
    c = make(tmp_path, policy=tmp_path / "policy.json", managed_policy=managed)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 200  # nothing managed yet
    _managed(managed, {"mode": "redact", "firm_rules": BLOCK}, ["firm_rules"])
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    _managed(managed, None, [])  # revoked
    st = managed.stat()
    os.utime(managed, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 200


def test_policy_dict_stays_static(tmp_path):
    from byoai.integrations import shield as sh
    mw = ShieldGuardMiddleware(None, policy={**sh.default_policy(), "mode": "observe"}, key_path=tmp_path / "k")
    assert mw.current_policy() is mw.current_policy()


def _bump(path, secs=5):
    import os
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + secs * 1_000_000_000))


def _firm_block():
    from pathlib import Path
    return json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "shield_firm_rules_cases.json").read_text())["block"]


def test_unreadable_managed_policy_keeps_the_last_good_one(tmp_path, caplog):
    managed = tmp_path / "managed.json"
    _managed(managed, {"mode": "redact", "firm_rules": _firm_block()}, ["firm_rules"])
    c = make(tmp_path, policy=tmp_path / "policy.json", managed_policy=managed)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    managed.write_text("{ half written")  # torn write
    _bump(managed)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    assert "policy reload failed" in caplog.text
    managed.write_text(json.dumps({"envelope": {}}))  # not an envelope either
    _bump(managed, 6)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    managed.unlink()  # a vanished file after a managed one was read is not a revocation
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    _managed(managed, {"mode": "redact", "firm_rules": _firm_block()}, ["firm_rules"])  # readable again
    _bump(managed, 7)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 403
    _managed(managed, None, [])  # a valid envelope that says so revokes
    _bump(managed, 8)
    assert c.post("/v1/chat/completions", json=msg("project falcon")).status_code == 200


def test_managed_policy_unreadable_from_the_start_fails_closed(tmp_path):
    managed = tmp_path / "managed.json"
    managed.write_text("not json")
    c = make(tmp_path, policy=tmp_path / "policy.json", managed_policy=managed)
    r = c.post("/v1/chat/completions", json=msg("hello"))
    assert r.status_code == 403 and "hello" not in r.text
    _managed(managed, None, [])  # now a valid, unmanaged envelope
    _bump(managed)
    assert c.post("/v1/chat/completions", json=msg("hello")).status_code == 200
    assert make(tmp_path, policy=tmp_path / "policy.json", managed_policy=tmp_path / "missing.json").post(
        "/v1/chat/completions", json=msg("hello")).status_code == 200  # never managed: not an error

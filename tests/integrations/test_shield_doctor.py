import io
import json
import plistlib

import httpx

from byoai.integrations import shield_doctor as d

TOKEN = "cik_key_acme.s3cretvalue"


def _plist(tmp_path, data):
    p = tmp_path / "com.coriqo.shield.plist"
    p.write_bytes(plistlib.dumps(data))
    p.chmod(0o644)
    return p


def _enrolled(key_dir, url="https://app.example.com"):
    key_dir.mkdir(parents=True, exist_ok=True)
    (key_dir / "enrollment.json").write_text(json.dumps(
        {"device_id": "dev-1", "coriqo_base_url": url, "enrolled_at": "2026-12-01", "tenant_slug": "acme"}))


def _run(tmp_path, *, handler=None, listening=True, enrolled=True, plist=None, agent=True, argv=()):
    key_dir = tmp_path / "keys"
    if enrolled:
        _enrolled(key_dir)
    agent_path = tmp_path / "agent.plist"
    if agent:
        agent_path.write_text("x")

    def connect(addr):
        if not listening:
            raise ConnectionRefusedError
        return None

    client = httpx.Client(transport=httpx.MockTransport(handler or (lambda r: httpx.Response(200))))
    out = io.StringIO()
    code = d.main(list(argv), out=out, key_dir=key_dir, port=17831, platform="darwin", client=client,
                  connect=connect, login_agent=agent_path,
                  plist_path=plist or tmp_path / "none.plist", file_path=tmp_path / "none.json", uid=None)
    return code, out.getvalue()


def test_all_good_never_prints_token(tmp_path):
    code, text = _run(tmp_path, plist=_plist(tmp_path, {"EnrolToken": TOKEN, "ServerUrl": "https://app.example.com"}))
    assert code == 0
    assert "reusable enrolment key" in text and "device dev-1 in acme" in text and "All good" in text
    assert "s3cret" not in text


def test_not_enrolled_and_service_down_fail(tmp_path):
    code, text = _run(tmp_path, enrolled=False, listening=False, argv=["--server", "https://app.example.com"])
    assert code == 1
    assert "FAIL  enrolment" in text and "FAIL  local service" in text and "byoai-shield enrol" in text


def test_tls_interception_named(tmp_path):
    def boom(r):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
    code, text = _run(tmp_path, handler=boom)
    assert code == 1 and "TLS inspection" in text


def test_http_server_url_rejected(tmp_path):
    code, text = _run(tmp_path, enrolled=False, argv=["--server", "http://app.example.com"])
    assert "FAIL  server address" in text


def test_untrusted_plist_fails(tmp_path):
    p = _plist(tmp_path, {"EnrolToken": TOKEN})
    p.chmod(0o666)
    key_dir = tmp_path / "keys"
    _enrolled(key_dir)
    checks = d.run_doctor(key_dir=key_dir, port=1, platform="darwin",
                          client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))),
                          connect=lambda a: None, login_agent=tmp_path / "a", plist_path=p,
                          file_path=tmp_path / "n.json", uid=1)
    m = checks[0]
    assert m.status == "FAIL" and "writable by group or other" in m.detail
    assert any(c.name == "login enrol agent" and c.status == "WARN" for c in checks)


def test_json_output(tmp_path):
    code, text = _run(tmp_path, argv=["--json"])
    data = json.loads(text)
    assert data["ok"] is True and {c["name"] for c in data["checks"]} >= {"enrolment", "local service"}

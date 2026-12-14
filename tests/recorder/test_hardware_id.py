"""Hardware identity sent at enrolment (reimage detection)."""

from __future__ import annotations

import logging

import httpx
import pytest

from byoai.recorder import hardware_id as hw
from byoai.recorder.enroll import enroll

RAW = "12345678-90ab-cdef-1234-567890abcdef"
# sha256("coriqo-hwid-v1\0acme\0" + RAW.upper()), mirroring Coriqo's hardware_id_for.
VECTOR = "a99867302cd9c276eaf83c36f3d3e65a8f0e506f22dbcc863127525d625682f4"


def test_formula_fixed_vector_and_normalisation():
    assert hw.hardware_id("acme", RAW.upper()) == VECTOR
    assert hw.hardware_id("  ACME ", f"  {RAW} ") == VECTOR


@pytest.mark.parametrize("token,slug", [
    ("cik_live_acme.secret", "acme"),
    ("cik_key_acme-co.s.x", "acme-co"),
    (" cik_live_acme.s ", "acme"),
    ("cik_live_.secret", None),
    ("cik_live_acme", None),
    ("cik_disc_acme.secret", None),
    ("cik_test_acme.secret", None),
    ("acme.secret", None),
    ("", None),
    (None, None),
])
def test_slug_parsing(token, slug):
    assert hw.tenant_slug_from_token(token) == slug


def test_macos_ioreg_parsing():
    out = '+-o J316sAP  <class IOPlatformExpertDevice>\n  "IOPlatformSerialNumber" = "C02XX"\n' \
          f'  "IOPlatformUUID" = "{RAW.upper()}"\n'
    seen = []
    assert hw.platform_uuid(platform="darwin", run=lambda c: seen.append(c) or out) == RAW.upper()
    assert seen[0][0] == "/usr/sbin/ioreg"
    assert hw.platform_uuid(platform="darwin", run=lambda c: None) is None
    assert hw.platform_uuid(platform="darwin", run=lambda c: 1 / 0) is None


@pytest.mark.parametrize("bad", sorted(hw._BAD_WINDOWS_UUIDS))
def test_windows_placeholder_falls_back_to_machine_guid(bad):
    got = hw.platform_uuid(platform="win32", run=lambda c: f"UUID\r\n{bad}\r\n",
                           machine_guid=lambda: "guid-from-registry")
    assert got == "guid-from-registry"


def test_windows_real_uuid_and_wmic_fallback():
    def run(cmd):
        return None if "powershell" in cmd[0].lower() else f"UUID\n{RAW}\n"
    assert hw.platform_uuid(platform="win32", run=run, machine_guid=lambda: "x") == RAW.upper()
    assert hw.platform_uuid(platform="win32", run=lambda c: None, machine_guid=lambda: None) is None


def test_linux_reads_files():
    files = {"/etc/machine-id": "abc123\n"}
    assert hw.platform_uuid(platform="linux", read=files.get) == "abc123"
    assert hw.platform_uuid(platform="linux", read=lambda p: None) is None


def test_missing_uuid_or_slug_omits():
    assert hw.hardware_id_for_token("cik_live_acme.s", uuid_source=lambda: None) is None
    assert hw.hardware_id_for_token("nope", uuid_source=lambda: RAW) is None
    assert hw.hardware_id_for_token("cik_live_acme.s", uuid_source=lambda: RAW) == VECTOR


def _enrol(tmp_path, monkeypatch, uuid):
    monkeypatch.setattr(hw, "platform_uuid", lambda **_: uuid)
    bodies = []

    def handler(request):
        import json
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"device_id": "dev_1"})

    enroll(coriqo_base_url="https://c.test", token="cik_live_acme.secret", key_dir=tmp_path / "k",
           http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    return bodies[0]


def test_enrol_body_includes_hardware_id_and_no_raw_uuid_logged(tmp_path, monkeypatch, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    body = _enrol(tmp_path, monkeypatch, RAW)
    assert body["hardware_id"] == VECTOR and body["token"] == "cik_live_acme.secret"
    assert RAW.lower() not in caplog.text.lower()
    out = capsys.readouterr()
    assert RAW.lower() not in (out.out + out.err).lower()
    stored = "".join(p.read_text(errors="replace") for p in (tmp_path / "k").rglob("*") if p.is_file())
    assert RAW.lower() not in stored.lower() and VECTOR not in stored


def test_enrol_body_omits_field_without_uuid(tmp_path, monkeypatch):
    assert "hardware_id" not in _enrol(tmp_path, monkeypatch, None)

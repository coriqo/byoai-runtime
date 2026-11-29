"""work_domains / work_tenant_ids / discovery_mode: server rules and the
extension's copy of them agree."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.integrations import shield
from byoai.integrations.shield_work_scope import (
    clean_discovery_mode,
    clean_work_domains,
    clean_work_tenant_ids,
    validate_discovery_mode,
    validate_work_domains,
    validate_work_tenant_ids,
)
from byoai.shield_server.policy import LOCKABLE_KEYS, PolicyValidationError, validate_policy

JS = Path(__file__).resolve().parents[2] / "src/byoai/browser_extension/work-scope.js"
BAD_DOMAINS = ["localhost", "Example.com", "a..com", "-a.com", "a-.com", "a.com.", "a.123",
               "http://a.com", "a.com/x", "a b.com", "x" * 64 + ".com", ("a." * 127) + "com", "", 5, None]
GOOD_DOMAINS = ["a.com", "sub.example.co.uk", "xn--bcher-kva.example", "a-b.c1"]
BAD_TENANTS = ["", "A", "a b", "x" * 129, "a/b", 3, None]
GOOD_TENANTS = ["abc", "a.b_c:d-e", "x" * 128]
BASE = {"mode": "redact", "retention_days": 30, "keep_text": False, "notice": True,
        "apps": {"claude": True}}


def test_domains():
    for d in GOOD_DOMAINS:
        assert validate_work_domains([d]) == [d]
    for d in BAD_DOMAINS:
        with pytest.raises(ValueError):
            validate_work_domains([d])
    with pytest.raises(ValueError):
        validate_work_domains(["a.com", "a.com"])
    with pytest.raises(ValueError):
        validate_work_domains([f"a{i}.com" for i in range(1001)])
    with pytest.raises(ValueError):
        validate_work_domains("a.com")
    assert clean_work_domains(["a.com", "A.com", "a.com", "b.com"]) == ["a.com", "b.com"]


def test_tenants_and_mode():
    for t in GOOD_TENANTS:
        assert validate_work_tenant_ids([t]) == [t]
    for t in BAD_TENANTS:
        with pytest.raises(ValueError):
            validate_work_tenant_ids([t])
    with pytest.raises(ValueError):
        validate_work_tenant_ids(["a", "a"])
    assert validate_discovery_mode("off") == "off"
    for m in ("observe", "", None, True, "OFF"):
        with pytest.raises(ValueError):
            validate_discovery_mode(m)
    assert clean_discovery_mode("x") == "proxy"
    assert clean_work_tenant_ids(["a", "B", "a"]) == ["a"]


def test_server_accepts_rejects_and_locks():
    assert {"work_domains", "work_tenant_ids", "discovery_mode"} <= set(LOCKABLE_KEYS)
    out = validate_policy({**BASE, "work_domains": ["a.com"], "work_tenant_ids": ["t1"],
                           "discovery_mode": "off"})
    assert out["work_domains"] == ["a.com"] and out["discovery_mode"] == "off"
    assert "work_domains" not in validate_policy(BASE)
    for bad in ({"work_domains": ["A.com"]}, {"work_tenant_ids": ["a", "a"]},
                {"discovery_mode": "observe"}):
        with pytest.raises(PolicyValidationError):
            validate_policy({**BASE, **bad})


def test_device_update_and_lock():
    p = shield.apply_policy_update(shield.default_policy(), {
        "work_domains": ["a.com"], "work_tenant_ids": ["t"], "discovery_mode": "off"})
    assert (p["work_domains"], p["work_tenant_ids"], p["discovery_mode"]) == (["a.com"], ["t"], "off")
    with pytest.raises(ValueError):
        shield.apply_policy_update(shield.default_policy(), {"work_domains": ["Bad.com"]})
    assert shield.merge_policy({"work_domains": ["Bad", "a.com"]})["work_domains"] == ["a.com"]
    shield._validate_managed_policy({"work_domains": ["a.com"], "discovery_mode": "proxy"})
    with pytest.raises(ValueError):
        shield._validate_managed_policy({"discovery_mode": "observe"})
    assert "work_domains" in shield.MANAGED_LOCKABLE_KEYS


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_extension_matches_server():
    jobs = {"domains": GOOD_DOMAINS + BAD_DOMAINS + GOOD_DOMAINS[:1],
            "tenants": GOOD_TENANTS + BAD_TENANTS + GOOD_TENANTS[:1]}
    script = ("const m=require(process.argv[1]);const j=JSON.parse(process.argv[2]);"
              "process.stdout.write(JSON.stringify({d:m.cleanDomains(j.domains),"
              "t:m.cleanTenantIds(j.tenants),bad:m.cleanDomains(5),"
              "m:['off','proxy','broad','x',null].map(m.cleanDiscoveryMode)}))")
    out = json.loads(subprocess.run(["node", "-e", script, str(JS), json.dumps(jobs)],
                                    capture_output=True, text=True, check=True).stdout)
    assert out["d"] == clean_work_domains(jobs["domains"])
    assert out["t"] == clean_work_tenant_ids(jobs["tenants"])
    assert out["bad"] == [] and out["m"] == ["off", "proxy", "broad", "proxy", "proxy"]


def test_lock_without_a_discovery_value_keeps_the_local_one(tmp_path):
    import json

    from byoai.integrations.shield import ShieldConfig, load_policy
    local = tmp_path / "policy.json"
    local.write_text(json.dumps({"discovery_mode": "off"}))
    managed = tmp_path / "m.json"
    managed.write_text(json.dumps({"envelope": {"document": {
        "policy": {"mode": "redact"}, "locked": ["discovery_mode"]}}}))
    cfg = ShieldConfig(ledger=tmp_path / "l.jsonl", seal_path=tmp_path / "s.json", key_dir=tmp_path / "k",
                       policy_path=local, managed_policy_path=managed)
    assert load_policy(cfg)["discovery_mode"] == "off"

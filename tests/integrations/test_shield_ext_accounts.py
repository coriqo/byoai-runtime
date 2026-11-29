"""Account check (shield-accounts.js) run under node: all 4 covered apps,
policy probes, malformed probes, no leaks, and the contract row rules."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXT = ROOT / "src" / "byoai" / "browser_extension"
FIX = json.loads((ROOT / "tests/fixtures/coriqo_contract/browser.account.json").read_text())
PROBES = json.loads((EXT / "account-probes.json").read_text())["probes"]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

POLICY = {"work_domains": ["acme.com"], "work_tenant_ids": ["org-acme"], "account_probes": []}
EMAIL, ORG = "jane.doe@acme.com", "org-acme"

DRIVER = """
const a = require(process.argv[1]);
const c = JSON.parse(process.argv[2]);
const out = c.map(x => {
  const probe = x.host ? a.resolveProbe(x.host, x.base, x.policy) : x.probe;
  return a.classify(probe, x.observed, x.policy);
});
process.stdout.write(JSON.stringify(out));
"""


def run(cases):
    for c in cases:
        c.setdefault("base", PROBES)
    r = subprocess.run(["node", "-e", DRIVER, str(EXT / "shield-accounts.js"), json.dumps(cases)],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def contract_ok(row):
    return (isinstance(row, dict)
            and set(row) == {"v", "app", "account_kind", "plan_class", "org_match", "probe_id", "probe_verified"}
            and row["v"] == 1 and isinstance(row["app"], str) and row["app"]
            and row["account_kind"] in ("work", "personal", "unknown")
            and row["plan_class"] in ("enterprise", "team", "free", "paid", "unknown")
            and isinstance(row["org_match"], bool) and isinstance(row["probe_id"], str)
            and isinstance(row["probe_verified"], bool))


def test_contract_checker_matches_fixture():
    assert all(contract_ok(r) for r in FIX["valid"])
    assert not any(contract_ok(i["row"]) for i in FIX["invalid"])


HOSTS = {"claude": "claude.ai", "chatgpt": "chatgpt.com", "gemini": "gemini.google.com", "copilot": "copilot.microsoft.com"}
WORK_PLAN = {"claude": "team", "chatgpt": "enterprise", "gemini": "workspace", "copilot": "m365"}
FREE_PLAN = {"claude": "free", "chatgpt": "free", "gemini": "free", "copilot": "free"}


@pytest.mark.parametrize("app", sorted(HOSTS))
def test_each_app(app):
    h = HOSTS[app]
    cases = [
        {"host": h, "policy": POLICY, "observed": {"org_id": ORG, "email": "x@gmail.com", "plan": "free"}},
        {"host": h, "policy": POLICY, "observed": {"plan": WORK_PLAN[app], "email": "x@gmail.com"}},
        {"host": h, "policy": POLICY, "observed": {"email": EMAIL}},
        {"host": h, "policy": POLICY, "observed": {"email": "me@gmail.com", "plan": FREE_PLAN[app]}},
        {"host": h, "policy": POLICY, "observed": {"email": "me@random-corp.io", "plan": FREE_PLAN[app]}},
        {"host": h, "policy": POLICY, "observed": {}},
    ]
    out = run(cases)
    kinds = [o["account_kind"] for o in out]
    # index 1: a work plan behind a personal email is not shown to be OUR workspace, so it is unknown
    assert kinds == ["work", "unknown", "work", "personal", "unknown", "unknown"]
    assert out[0]["org_match"] is True and not any(o["org_match"] for o in out[1:])
    assert all(o["app"] == app and o["probe_id"] == app and o["probe_verified"] is False for o in out)
    assert out[1]["plan_class"] in ("enterprise", "team")
    assert out[3]["plan_class"] == "free"
    assert out[5]["plan_class"] == "unknown"
    assert all(contract_ok(o) for o in out)


@pytest.mark.parametrize("dom", ["gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "aol.com"])
def test_consumer_domains_personal(dom):
    o = run([{"host": "claude.ai", "policy": POLICY, "observed": {"email": f"a@{dom}"}}])[0]
    assert o["account_kind"] == "personal"


def test_unknown_plan_label_is_unknown_class():
    o = run([{"host": "chatgpt.com", "policy": POLICY, "observed": {"plan": "mystery"}}])[0]
    assert o["plan_class"] == "unknown" and o["account_kind"] == "unknown"


def test_work_domain_beats_consumer():
    pol = {**POLICY, "work_domains": ["gmail.com"]}
    o = run([{"host": "claude.ai", "policy": pol, "observed": {"email": "a@gmail.com"}}])[0]
    assert o["account_kind"] == "work"


def test_extra_probe_from_policy():
    extra = {"id": "perplexity", "hosts": ["www.perplexity.ai"],
             "source": {"kind": "dom", "selector": "#acct", "attr": "data-plan"},
             "plans": {"enterprise": "work", "free": "personal"}}
    pol = {**POLICY, "account_probes": [extra]}
    o = run([{"host": "www.perplexity.ai", "policy": pol, "observed": {"plan": "enterprise"}}])[0]
    assert o["app"] == "perplexity" and o["account_kind"] == "work" and o["plan_class"] == "enterprise"
    assert o["probe_verified"] is False and contract_ok(o)
    extra2 = {**extra, "verified": True}
    o = run([{"host": "www.perplexity.ai", "policy": {**POLICY, "account_probes": [extra2]}, "observed": {}}])[0]
    assert o["probe_verified"] is False
    clash = {**extra, "id": "claude", "hosts": ["claude.ai"], "plans": {"free": "work"}}
    o = run([{"host": "claude.ai", "policy": {**POLICY, "account_probes": [clash]}, "observed": {"plan": "free"}}])[0]
    assert o["account_kind"] != "work"


BAD = [
    None, 5, "x", [], {},
    {"id": "a", "hosts": ["bad host!"], "source": {"kind": "dom"}, "plans": {}},
    {"id": "a", "hosts": ["a.com"], "source": {"kind": "eval"}, "plans": {}},
    {"id": "a", "hosts": ["a.com"], "source": {"kind": "dom"}, "plans": {"x": "admin"}},
    {"id": "", "hosts": ["a.com"], "source": {"kind": "dom"}, "plans": {}},
    {"id": "a", "hosts": ["a.com"] * 50, "source": {"kind": "dom"}, "plans": {}},
    {"id": "a", "hosts": ["a.com"], "source": {"kind": "dom", "selector": "x" * 5000}, "plans": {}},
    {"id": "a", "hosts": ["a.com"], "source": {"kind": "dom"}, "plans": {f"p{i}": "work" for i in range(100)}},
    {"id": "a", "hosts": "a.com", "source": {"kind": "dom"}, "plans": {}},
]


@pytest.mark.parametrize("bad", range(len(BAD)))
def test_bad_probe_ignored(bad):
    pol = {**POLICY, "account_probes": [BAD[bad]]}
    out = run([{"host": "a.com", "policy": pol, "observed": {"plan": "x"}},
               {"host": "claude.ai", "policy": pol, "observed": {"email": EMAIL}}])
    assert out[0]["account_kind"] == "unknown" and out[0]["probe_id"] == "unknown"
    assert out[1]["account_kind"] == "work"


def test_garbage_inputs_never_raise():
    cases = [
        {"probe": None, "observed": None, "policy": None},
        {"probe": 5, "observed": "x", "policy": []},
        {"probe": PROBES[0], "observed": {"email": 5, "plan": {}, "org_id": []}, "policy": {"work_domains": "x", "work_tenant_ids": 7}},
        {"probe": PROBES[0], "observed": {"email": "@", "plan": "__proto__"}, "policy": {"account_probes": "no"}},
        {"host": "claude.ai", "observed": {}, "policy": {"account_probes": {"a": 1}}},
    ]
    out = run(cases)
    assert len(out) == 5 and all(contract_ok(o) for o in out)
    assert all(o["account_kind"] == "unknown" for o in out)


def test_output_has_no_leaks():
    obs = {"email": "jane.doe@acme.com", "plan": "team", "org_id": "org-SECRET-123"}
    pol = {**POLICY, "work_tenant_ids": ["org-secret-123"]}
    out = run([{"host": h, "policy": pol, "observed": obs} for h in HOSTS.values()])
    for o in out:
        blob = json.dumps(o).lower()
        for secret in ("jane", "doe", "acme", "org-secret", "@"):
            assert secret not in blob
        assert contract_ok(o)


def test_probe_data_is_valid_and_unverified():
    ids = [p["id"] for p in PROBES]
    assert {"claude", "chatgpt", "gemini", "copilot"} <= set(ids)
    assert all(p["verified"] is False for p in PROBES)
    sites = json.loads((EXT / "sites.json").read_text())["sites"]
    covered = {s["app"]: set(s["hosts"]) for s in sites}
    for p in PROBES:
        if p["id"] in covered:
            assert covered[p["id"]] & set(p["hosts"])


def test_a_raw_policy_probe_handed_to_classify_cannot_claim_verified():
    probe = {"id": "x", "hosts": ["a.example.com"], "source": {"kind": "dom", "selector": "#me", "attr": "data-e"},
             "plans": {}, "verified": True, "plan_classes": {"free": "enterprise"}}
    (row,) = run([{"probe": probe, "observed": {"email": "a@gmail.com", "plan": "free"}, "policy": POLICY}])
    assert row["probe_verified"] is False and row["plan_class"] != "enterprise"


def test_a_work_plan_in_someone_elses_organisation_is_not_our_work():
    probe = next(p for p in PROBES if p["id"] == "chatgpt")
    plan = next(k for k, v in probe["plans"].items() if v == "work")
    rows = run([
        {"host": "chatgpt.com", "observed": {"email": "a@gmail.com", "plan": plan, "org_id": "org-other"}, "policy": POLICY},
        {"host": "chatgpt.com", "observed": {"email": "a@acme.com", "plan": plan}, "policy": POLICY},
    ])
    assert rows[0]["account_kind"] == "unknown" and rows[0]["org_match"] is False  # foreign org: plan alone is not enough
    assert rows[1]["account_kind"] == "work"  # no org shown: the plan still counts


def test_a_work_plan_with_an_email_on_another_domain_is_not_our_work():
    probe = next(p for p in PROBES if p["id"] == "chatgpt")
    plan = next(k for k, v in probe["plans"].items() if v == "work")
    policy = {"work_domains": ["acme.com"], "work_tenant_ids": [], "account_probes": []}
    rows = run([
        {"host": "chatgpt.com", "observed": {"email": "a@other.org", "plan": plan}, "policy": policy},
        {"host": "chatgpt.com", "observed": {"email": "a@acme.com", "plan": plan}, "policy": policy},
    ])
    assert rows[0]["account_kind"] == "unknown"  # not ours and not a known consumer domain
    assert rows[1]["account_kind"] == "work"

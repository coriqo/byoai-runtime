"""Account reader (shield-account-reader.js) under node with stub chrome,
fetch and document: the 4 apps, failures, limits, and a leak scan."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXT = ROOT / "src" / "byoai" / "browser_extension"
PROBES = json.loads((EXT / "account-probes.json").read_text())["probes"]

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

EMAIL, ORG, SECRET = "jane.doe@acme.com", "org-acme-123", "cookie-secret-value"
POLICY = {"work_domains": ["acme.com"], "work_tenant_ids": [ORG]}

DRIVER = r"""
const sc = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const sent = [], logs = [], fetched = [];
for (const k of ['log','info','warn','error','debug']) console[k] = (...a) => logs.push(a);
const origin = 'https://' + sc.host;
globalThis.location = { hostname: sc.host, origin };
globalThis.window = globalThis;
// Content scripts have no chrome.storage: storage reads go to the worker, which answers through
// the real gate (storage-gate.js) with this script's allowlisted keys only.
const gate = require(process.argv[1] + '/storage-gate.js');
const stored = sc.policy === null ? {} : { shield_policy: sc.policy, coriqo_session: { access_token: 'tok' } };
const local = { get: async (keys) => Object.fromEntries(keys.filter(k => k in stored).map(k => [k, stored[k]])) };
globalThis.chrome = {
  runtime: { getURL: p => 'chrome-extension://x/' + p, lastError: null,
    sendMessage: (m, cb) => {
      sent.push(m);
      if (m && m.type === 'cs.storage.get') gate.handle(m, local).then(r => cb && cb(r));
      else cb && cb();
    } },
};
const cookieReads = [];
globalThis.document = {
  querySelector: s => sc.dom && sc.dom.selector === s ? { getAttribute: () => sc.dom.value, textContent: sc.dom.value } : null,
  get cookie() { cookieReads.push(1); return sc.cookie || '' },
};
const probes = sc.probes;
globalThis.__shieldAccountProbes = { probes };  // account-probes.js sets this in the real extension
globalThis.fetch = (url, opts) => {
  fetched.push([String(url), opts && opts.credentials]);
  if (String(url).startsWith('chrome-extension://')) return Promise.resolve({ ok: true, json: async () => ({ probes }) });
  const r = sc.resp;
  if (!r || r.fail) return Promise.reject(new Error('net'));
  if (r.hang) return new Promise(() => {});
  return Promise.resolve({ ok: true, headers: { get: () => r.len == null ? null : String(r.len) }, text: async () => r.body });
};
globalThis.__shieldAccounts = require(process.argv[1] + '/shield-accounts.js');
const origST = setTimeout;
globalThis.setTimeout = (f, ms) => origST(f, ms > 1000 ? 20 : ms);  // shrink the 5s timeout
const rd = require(process.argv[1] + '/shield-account-reader.js');
(async () => {
  await rd.run();
  if (sc.again) { location.hostname = sc.again; await rd.run(); await rd.run(); }
  process.stdout.write(JSON.stringify({ sent, logs, fetched, cookieReads: cookieReads.length }));
})();
"""


def run(**sc):
    sc.setdefault("probes", PROBES)
    sc.setdefault("policy", POLICY)
    out = subprocess.run(["node", "-e", DRIVER, str(EXT)], input=json.dumps(sc), capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def rows(r):
    return [m["row"] for m in r["sent"] if m["type"] == "account.row"]


def no_leak(r):
    blob = json.dumps(r["sent"]) + json.dumps(r["logs"])
    for s in (EMAIL, "acme.com", ORG, SECRET, "jane"):
        assert s not in blob


def test_claude_happy():
    body = json.dumps({"email_address": EMAIL, "memberships": [{"organization": {"billing_type": "team", "uuid": ORG}}], "extra": "x"})
    r = run(host="claude.ai", resp={"body": body})
    row = rows(r)[0]
    assert row == {"v": 1, "app": "claude", "account_kind": "work", "plan_class": "team", "org_match": True,
                   "probe_id": "claude", "probe_verified": False}
    assert ["/api/account", "same-origin"] in r["fetched"]
    no_leak(r)


def test_chatgpt_happy_personal():
    body = json.dumps({"email": "bob@gmail.com", "plan_type": "plus", "orgs": {"data": [{"id": "o1"}]}})
    r = run(host="chatgpt.com", resp={"body": body})
    row = rows(r)[0]
    assert (row["account_kind"], row["plan_class"], row["org_match"]) == ("personal", "paid", False)
    assert "gmail.com" not in json.dumps(r["sent"])


def test_gemini_dom_email_by_domain():
    r = run(host="gemini.google.com", dom={"selector": PROBES[2]["source"]["selector"], "value": f"Google Account: Jane ({EMAIL})"})
    row = rows(r)[0]
    assert row["app"] == "gemini" and row["account_kind"] == "work"
    no_leak(r)


def test_copilot_dom_plan():
    r = run(host="copilot.microsoft.com", dom={"selector": "[data-account-type]", "value": "m365"})
    row = rows(r)[0]
    assert (row["app"], row["account_kind"], row["plan_class"]) == ("copilot", "work", "enterprise")


@pytest.mark.parametrize("resp", [
    {"fail": True},
    {"hang": True},
    {"body": "x" * (300 * 1024)},
    {"body": "y", "len": 300 * 1024},
    {"body": "{not json"},
    {"body": "{}"},
], ids=["fetch_fail", "timeout", "oversized", "oversized_header", "bad_json", "missing_fields"])
def test_failures_give_unknown_row_and_never_throw(resp):
    r = run(host="claude.ai", resp=resp)
    row = rows(r)[0]
    assert (row["account_kind"], row["plan_class"], row["org_match"]) == ("unknown", "unknown", False)


def test_cross_origin_path_refused():
    for path in ("//evil.example/x", "https://evil.example/x", "/..\\x"):
        probes = [{**PROBES[0], "source": {**PROBES[0]["source"], "path": path}}]
        r = run(host="claude.ai", probes=probes, resp={"body": json.dumps({"email_address": EMAIL})})
        assert r["fetched"] == []
        assert rows(r)[0]["account_kind"] == "unknown"


def test_cookie_flag_never_leaks_value():
    probe = {"id": "cf", "hosts": ["claude.ai"], "verified": False,
             "source": {"kind": "cookie_flag", "name": "sess", "present_plan": "team", "absent_plan": "free"},
             "plans": {"team": "work", "free": "personal"}, "plan_classes": {}}
    r = run(host="claude.ai", probes=[probe], cookie=f"a=1; sess={SECRET}")
    row = rows(r)[0]
    assert row["account_kind"] == "work" and row["plan_class"] == "team"
    no_leak(r)
    r = run(host="claude.ai", probes=[probe], cookie=f"a={SECRET}")
    assert (rows(r)[0]["account_kind"], rows(r)[0]["plan_class"]) == ("unknown", "free")
    no_leak(r)


def test_no_policy_still_classifies():
    r = run(host="chatgpt.com", policy=None, resp={"body": json.dumps({"email": "a@gmail.com", "plan_type": "free"})})
    assert rows(r)[0]["account_kind"] == "personal"


def test_once_per_host_and_again_on_host_change():
    r = run(host="chatgpt.com", again="chat.openai.com", resp={"body": "{}"})
    assert len(rows(r)) == 2


def test_message_keys_and_no_console():
    r = run(host="claude.ai", resp={"body": json.dumps({"email_address": EMAIL})})
    # The policy read goes to the worker gate, scoped to the reader; the row to Shield is unchanged.
    gets = [m for m in r["sent"] if m["type"] == "cs.storage.get"]
    assert gets == [{"type": "cs.storage.get", "scope": "reader", "keys": ["shield_policy"]}]
    msgs = [m for m in r["sent"] if m["type"] == "account.row"]
    assert len(msgs) == 1 and set(msgs[0]) == {"type", "row"}
    assert set(msgs[0]["row"]) == {"v", "app", "account_kind", "plan_class", "org_match", "probe_id", "probe_verified"}
    assert r["logs"] == []
    assert "tok" not in json.dumps(r["sent"])


def test_the_probes_script_matches_the_json_and_nothing_is_exposed_to_websites():
    js = (EXT / "account-probes.js").read_text()
    body = js[js.index("root.__shieldAccountProbes = ") + len("root.__shieldAccountProbes = "):js.rindex("})(")]
    assert json.loads(body) == json.loads((EXT / "account-probes.json").read_text())
    manifest = json.loads((EXT / "manifest.json").read_text())
    assert "web_accessible_resources" not in manifest
    entry = next(c for c in manifest["content_scripts"] if "shield-account-reader.js" in c["js"])
    assert entry["js"] == ["shield-accounts.js", "account-probes.js", "shield-account-reader.js"]

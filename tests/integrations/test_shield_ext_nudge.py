"""on_personal_account: the policy key is validated like work_domains (server, device, extension),
and the extension's nudge shows only for a personal row, a warn/block policy, an undismissed day."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from byoai.integrations import shield
from byoai.integrations.shield_work_scope import (
    clean_on_personal_account,
    validate_on_personal_account,
)
from byoai.shield_server.policy import LOCKABLE_KEYS, PolicyValidationError, validate_policy

ROOT = Path(__file__).resolve().parents[2]
EXT = ROOT / "src/byoai/browser_extension"
FIX = json.loads((ROOT / "tests/fixtures/coriqo_contract/policy_keys.json").read_text())
BASE = {"mode": "redact", "retention_days": 30, "keep_text": False, "notice": True, "apps": {"claude": True}}
BAD = [{"chatgpt": "ban"}, {"nope": "warn"}, {"chatgpt": None}, {"chatgpt": "Warn"}, [], "warn", None]

needs_node = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")


def test_contract_fixture_values():
    valid = [r["on_personal_account"] for r in FIX["valid"] if "on_personal_account" in r]
    assert valid and all(validate_on_personal_account(v) == v for v in valid)
    for r in FIX["invalid"]:
        if "on_personal_account" in r["row"]:
            with pytest.raises(ValueError):
                validate_on_personal_account(r["row"]["on_personal_account"])


def test_strict_validation_and_cleaning():
    for b in BAD:
        with pytest.raises(ValueError):
            validate_on_personal_account(b)
    assert clean_on_personal_account({"chatgpt": "warn", "x": "warn", "claude": "ban"}) == {"chatgpt": "warn"}
    assert clean_on_personal_account("nope") == {}


def test_server_device_and_lock_paths():
    assert "on_personal_account" in LOCKABLE_KEYS and "on_personal_account" in shield.MANAGED_LOCKABLE_KEYS
    out = validate_policy({**BASE, "on_personal_account": {"chatgpt": "warn"}})
    assert out["on_personal_account"] == {"chatgpt": "warn"}
    assert "on_personal_account" not in validate_policy(BASE)
    with pytest.raises(PolicyValidationError):
        validate_policy({**BASE, "on_personal_account": {"chatgpt": "ban"}})
    p = shield.apply_policy_update(shield.default_policy(), {"on_personal_account": {"claude": "block"}})
    assert p["on_personal_account"] == {"claude": "block"}
    with pytest.raises(ValueError):
        shield.apply_policy_update(shield.default_policy(), {"on_personal_account": {"claude": "ban"}})
    shield._validate_managed_policy({"on_personal_account": {"gemini": "log"}})
    with pytest.raises(ValueError):
        shield._validate_managed_policy({"on_personal_account": {"gemini": "ban"}})
    assert shield.merge_policy({"on_personal_account": {"gemini": "ban", "claude": "warn"}})["on_personal_account"] == {"claude": "warn"}


def _node(expr: str, arg) -> Any:
    script = ("const W=require(process.argv[1]+'/work-scope.js');const N=require(process.argv[1]+'/shield-nudge.js');"
              "const a=JSON.parse(process.argv[2]);process.stdout.write(JSON.stringify(" + expr + "))")
    r = subprocess.run(["node", "-e", script, str(EXT), json.dumps(arg)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


@needs_node
def test_extension_cleaner_matches_server():
    cases = [{"chatgpt": "warn", "x": "warn", "claude": "ban", "gemini": "block", "copilot": "log"}, {}, []]
    assert _node("a.map(W.cleanOnPersonal)", cases) == [clean_on_personal_account(c) for c in cases]
    assert _node("[W.cleanOnPersonal(5),W.cleanOnPersonal(null)]", 0) == [{}, {}]


def _row(app="chatgpt", kind="personal"):
    return {"row": {"v": 1, "app": app, "account_kind": kind, "plan_class": "free", "org_match": False,
                    "probe_id": app, "probe_verified": False}, "at": 1}


def _decide(**over):
    o = {"consented": True, "host": "chatgpt.com", "policy": {"on_personal_account": {"chatgpt": "warn"}},
         "rows": {"chatgpt": _row()}, "dismissed": {}, "today": "2026-11-29"}
    o.update(over)
    return _node("N.decide(a)", o)


@needs_node
def test_nudge_shows_only_when_it_should():
    got = _decide()
    assert got["app"] == "chatgpt"
    assert got["text"] == ("This looks like a personal account; your organisation uses a work account "
                           "for ChatGPT.")
    assert _decide(policy={"on_personal_account": {"chatgpt": "block"}}) is not None  # never blocks, still says so
    assert _decide(policy={"on_personal_account": {"chatgpt": "log"}}) is None
    assert _decide(policy={}) is None
    assert _decide(policy={"on_personal_account": {"claude": "warn"}}) is None
    assert _decide(rows={"chatgpt": _row(kind="unknown")}) is None
    assert _decide(rows={"chatgpt": _row(kind="work")}) is None
    assert _decide(rows={}) is None
    assert _decide(consented=False) is None
    assert _decide(host="example.com") is None
    bad = _row()
    bad["row"]["email"] = "a@b.c"  # not the 7-key shape: dropped
    assert _decide(rows={"chatgpt": bad}) is None
    assert _decide(rows={"chatgpt": _row("claude")}) is None  # a row filed under the wrong app


@needs_node
def test_dismiss_lasts_the_day_per_app():
    assert _decide(dismissed={"chatgpt": "2026-11-29"}) is None
    assert _decide(dismissed={"chatgpt": "2026-11-28"}) is not None
    assert _decide(dismissed={"claude": "2026-11-29"}) is not None
    assert _node("N.dismiss(a.m,'chatgpt','2026-11-29')", {"m": {"claude": "2026-11-28", "gemini": "2026-11-29", "evil": "x"}}) == {
        "gemini": "2026-11-29", "chatgpt": "2026-11-29"}


def test_manifest_loads_the_nudge_before_the_relay():
    m = json.loads((EXT / "manifest.json").read_text())
    js = next(c["js"] for c in m["content_scripts"] if "content-relay.js" in c["js"])
    assert js.index("shield-nudge.js") < js.index("content-relay.js")
    assert js.index("work-scope.js") < js.index("shield-nudge.js")
    assert js.index("shield-account-store.js") < js.index("shield-nudge.js")

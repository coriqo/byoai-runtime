"""C0: the shared wire-contract fixtures (internal_doc spec section 8). Both repos test against the same files.

This is a small reference validator: every `valid` row passes, every `invalid` row fails. No row carries message text:
identifiers are short and use a closed charset, hosts are bare DNS names, and the only free text is an admin-written
nudge message (policy, not a row), capped at 200 characters. An empty policy is valid because every key is optional.
"""
import json
import re
from pathlib import Path

import pytest

DIR = Path(__file__).parent / "fixtures" / "coriqo_contract"
def HEX(n):  # noqa: N802 - compiled per use; tiny fixture set
    return re.compile(rf"^[0-9a-f]{{{n}}}$")


# Identifiers are short and use a closed charset, so a row cannot carry a sentence. Hosts are DNS labels, no paths.
IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
def INT(x):  # noqa: N802
    return isinstance(x, int) and not isinstance(x, bool)


def STR(x):  # noqa: N802
    return isinstance(x, str) and bool(IDENT.match(x))


def BOOL(x):  # noqa: N802
    return isinstance(x, bool)


# Same type and value: True and 1.0 are not the integer 1, and a string enum never matches a number.
def ENUM(*v):  # noqa: N802
    return lambda x: any(type(x) is type(i) and x == i for i in v)


def LIST(f):  # noqa: N802
    return lambda x: isinstance(x, list) and all(f(i) for i in x)

SPECS = {
    "browser.receipt": {
        "v": ENUM(1), "kind": ENUM("block", "redact", "warn_sent", "warn_cancelled", "gap"), "app": STR, "at": INT,
        "rule_ids": LIST(STR), "tier": ENUM("secret", "pii", "flag", "none"), "chars": lambda x: INT(x) and x >= 0,
        "policy_hash": lambda x: isinstance(x, str) and bool(HEX(64).match(x)), "ext_version": STR, "browser_key_id": STR,
        "seq": lambda x: INT(x) and x >= 0, "prev": lambda x: isinstance(x, str) and bool(HEX(64).match(x)),
        "sig": lambda x: isinstance(x, str) and bool(HEX(128).match(x)),
    },
    "browser.ai.discovered": {
        "v": ENUM(1), "domain": lambda x: isinstance(x, str) and bool(HOST.match(x)),
        "signal": LIST(ENUM("request_shape", "stream_shape", "dom")),
        "confidence": lambda x: isinstance(x, (int, float)) and not isinstance(x, bool) and 0 <= x <= 1,
        "first_seen": INT, "model?": STR,
    },
    "desktop.ai.discovered": {
        "v": ENUM(1), "host": lambda x: isinstance(x, str) and bool(HOST.match(x)),
        "shape": ENUM("chat_messages", "sse_delta", "prompt_completion", "generate_content"), "first_seen": INT, "model?": STR,
    },
    "browser.account": {
        "v": ENUM(1), "app": STR, "account_kind": ENUM("work", "personal", "unknown"),
        "plan_class": ENUM("enterprise", "team", "free", "paid", "unknown"), "org_match": BOOL, "probe_id": STR,
        "probe_verified": BOOL,
    },
    "browser.nudge": {"v": ENUM(1), "app": STR, "event": ENUM("shown", "followed"), "target_app": STR},
}
ACTION = ENUM("log", "warn", "block")


def _probe(p):
    return (isinstance(p, dict) and set(p) == {"id", "hosts", "source", "plans"} and STR(p["id"]) and LIST(lambda h: isinstance(h, str) and bool(HOST.match(h)))(p["hosts"])
            and isinstance(p["source"], dict) and p["source"].get("kind") in ("page_json", "dom", "cookie_flag")
            and isinstance(p["plans"], dict) and all(STR(k) and v in ("work", "personal") for k, v in p["plans"].items()))


def _nudge(n):
    return (isinstance(n, dict) and set(n) == {"target_app", "url", "message"} and STR(n["target_app"])
            and isinstance(n["message"], str) and 0 < len(n["message"]) <= 200
            and isinstance(n["url"], str) and len(n["url"]) <= 300 and n["url"].startswith("https://"))


POLICY = {
    "work_domains": LIST(lambda x: isinstance(x, str) and bool(HOST.match(x))), "work_tenant_ids": LIST(STR), "account_probes": LIST(_probe),
    "on_personal_account": lambda x: isinstance(x, dict) and all(ACTION(v) for v in x.values()),
    "nudge": _nudge, "discovery_mode": ENUM("off", "proxy", "broad"),
    "models": lambda x: isinstance(x, dict) and all(BOOL(v) for v in x.values()),
    "mcp_servers": lambda x: isinstance(x, dict) and all(BOOL(v) for v in x.values()),
}


def ok(kind, row):
    if not isinstance(row, dict):
        return False
    spec = POLICY if kind == "policy_keys" else SPECS[kind]
    required = {k for k in spec if not k.endswith("?")} if kind != "policy_keys" else set()
    allowed = {k.rstrip("?") for k in spec}
    if set(row) - allowed or required - set(row):
        return False
    return all(spec[k if k in spec else k + "?"](v) for k, v in row.items())


FILES = sorted(DIR.glob("*.json"))


def test_every_kind_has_a_fixture_file():
    assert {f.stem for f in FILES} == set(SPECS) | {"policy_keys"}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_valid_rows_pass_and_invalid_rows_fail(path):
    doc = json.loads(path.read_text())
    assert doc["kind"] == path.stem
    assert doc["valid"] and doc["invalid"]
    for row in doc["valid"]:
        assert ok(doc["kind"], row), row
    for bad in doc["invalid"]:
        assert bad["why"] and not ok(doc["kind"], bad["row"]), bad["why"]

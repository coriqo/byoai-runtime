"""Account row store: exact shape, tab/site match, one row per app."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[2] / "src" / "byoai" / "browser_extension"
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

GOOD = {"v": 1, "app": "claude", "account_kind": "work", "plan_class": "team", "org_match": True,
        "probe_id": "claude", "probe_verified": False}


def run(expr: str):
    js = f"const S=require({json.dumps(str(EXT / 'shield-account-store.js'))});" \
         f"console.log(JSON.stringify({expr}))"
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def put(row, url="https://claude.ai/chat", store=None):
    return run(f"S.put({json.dumps(store)},{json.dumps(row)},{json.dumps(url)},5)")


def test_good_row_is_kept():
    assert put(GOOD)["claude"]["row"] == GOOD


@pytest.mark.parametrize("bad", [
    {**GOOD, "extra": "a@b.com"},
    {k: v for k, v in GOOD.items() if k != "plan_class"},
    {**GOOD, "v": "1"},
    {**GOOD, "app": "other", "probe_id": "other"},
    {**GOOD, "account_kind": "admin"},
    {**GOOD, "org_match": 1},
    {**GOOD, "probe_id": "chatgpt"},
    [], None, "x",
])
def test_bad_shape_is_dropped(bad):
    assert put(bad) is None


def test_row_for_another_site_is_dropped():
    assert put(GOOD, url="https://evil.example/claude.ai") is None
    assert put(GOOD, url="https://claude.ai.evil.com/") is None
    assert put(GOOD, url="not a url") is None


def test_one_row_per_app_and_bad_stored_rows_are_pruned():
    store = {"chatgpt": {"row": {**GOOD, "app": "chatgpt", "probe_id": "chatgpt"}, "at": 1},
             "gemini": {"row": {"junk": 1}, "at": 1}}
    out = put({**GOOD, "account_kind": "personal"}, store=store)
    assert set(out) == {"chatgpt", "claude"} and out["claude"]["row"]["account_kind"] == "personal"


@pytest.mark.parametrize("host,app", [("copilot.com", "copilot"), ("m365.cloud.microsoft", "copilot"),
                                      ("copilot.cloud.microsoft", "copilot"), ("chat.openai.com", "chatgpt")])
def test_every_watched_host_is_accepted(host, app):
    row = {**GOOD, "app": app, "probe_id": app}
    assert put(row, url=f"https://{host}/")[app]["row"] == row

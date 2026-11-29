"""U3.1 review: a stopped send's text never leaves the page, not even to Shield."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).parent / "js" / "content_text_port.js"


def _run(mode: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    done = subprocess.run([node, str(SCRIPT), str(ROOT / "src/byoai/browser_extension"), mode],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize("mode,verdict", [
    ("block", "blocked"), ("core_missing", "blocked"), ("cancel", "warned→cancelled")])
def test_stopped_sends_send_no_text_and_get_no_hash(mode, verdict):
    out = _run(mode)
    assert out["status"] == 403 and out["upstream"] == 0      # really stopped
    assert out["captures"] == [] and out["textLeaked"] is False
    rows = out["eventRows"]
    assert [r["verdict"] for r in rows if r["kind"] == "browser.chat.request"] == [verdict]
    assert all("text_hmac" not in r and "hash_text" not in r for r in rows)


def test_a_send_that_goes_out_carries_its_text_to_the_worker():
    out = _run("allow")
    assert out["upstream"] == 1
    assert [c["hasText"] for c in out["captures"]] == [True]
    assert "text_hmac" not in out["captures"][0]["row"]      # the hash is Shield's to add

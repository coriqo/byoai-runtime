"""U3.1 review: message text goes only to a Shield pinned before the request."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).parent / "js" / "text_hmac_tofu.js"


def _run(mode: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    done = subprocess.run([node, str(SCRIPT), str(ROOT / "src/byoai/browser_extension"), mode],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_rogue_server_answering_a_fresh_install_gets_no_text():
    assert _run("fresh") == {"mac": None, "hmacCalls": 0, "pairHeader": None}


def test_a_server_with_a_different_key_gets_no_text():
    assert _run("mismatch") == {"mac": None, "hmacCalls": 0, "pairHeader": None}


def test_the_already_pinned_shield_is_asked():
    out = _run("pinned")
    assert out["hmacCalls"] == 1 and out["mac"].startswith("hmac-sha256:")
    assert out["pairHeader"] == "e" * 64        # the secret the pinned Shield signed


def test_a_pairing_secret_not_signed_by_the_pinned_key_is_refused():
    assert _run("badpair") == {"mac": None, "hmacCalls": 0, "pairHeader": None}


def test_hash_text_is_stripped_from_every_row_shape_without_throwing():
    out = _run("strip")["out"]
    assert [o["row"] for o in out[:6]] == [None] * 6          # non-objects, arrays, unreadable
    assert all("hash_text" not in (o["row"] or {}) for o in out)
    assert "secret words" not in json.dumps([o["row"] for o in out])
    assert out[6] == {"row": {"kind": "browser.chat.reply"}, "text": "secret words"}
    assert out[7]["row"] == {"kind": "browser.chat.request", "chars": 12}
    assert out[8] == {"row": {"kind": "browser.chat.attachment"}, "text": ""}


def test_request_is_queued_before_its_reply_and_gets_its_hash_before_flush():
    """The hash answer is slow (300 ms); the reply arrives meanwhile."""
    out = _run("order")
    [batch] = out["posted"]
    assert [r["kind"] for r in batch] == ["browser.chat.request", "browser.chat.reply"]
    assert batch[0]["text_hmac"].startswith("hmac-sha256:") and "text_hmac" not in batch[1]
    assert all("hash_text" not in r for r in batch) and out["storeHasText"] is False

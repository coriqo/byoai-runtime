"""Extension 0.11.4: the model name the page's own request states is recorded
as a fact on browser.chat.request, and only then."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.integrations.shield import clean_browser_row

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).parent / "js" / "content_model.js"
EXT = ROOT / "src/byoai/browser_extension"
GPT_URL = "https://chatgpt.com/backend-api/conversation"


def _body(model=None) -> str:
    b = {"action": "next", "messages": [{"id": "a1", "author": {"role": "user"},
         "content": {"content_type": "text", "parts": ["hello there"]}}]}
    if model is not None:
        b["model"] = model
    return json.dumps(b)


def _run(tmp_path, cases):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    f = tmp_path / "cases.json"
    f.write_text(json.dumps(cases), encoding="utf-8")
    done = subprocess.run([node, str(SCRIPT), str(EXT), "chatgpt.com", str(f)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_model_recorded_omitted_or_dropped(tmp_path):
    rows = _run(tmp_path, [
        {"url": GPT_URL, "body": _body("  gpt-4o  "), "consented": True},
        {"url": GPT_URL, "body": _body(), "consented": True},
        {"url": GPT_URL, "body": _body("gpt 4o; <script>"), "consented": True},
        {"url": GPT_URL, "body": _body(123), "consented": True},
        {"url": GPT_URL, "body": _body("gpt-4o"), "consented": False},
        {"url": GPT_URL, "body": _body("m" * 150), "consented": True},
    ])
    assert rows[0] and rows[0]["model"] == "gpt-4o"
    assert rows[1] and "model" not in rows[1]
    assert rows[2] and "model" not in rows[2]
    assert rows[3] and "model" not in rows[3]
    assert rows[4] is None or "model" not in rows[4]
    assert rows[5] and "model" not in rows[5]  # too long: omitted, never cut


def test_python_side_keeps_a_clean_model_on_request_rows_only():
    def row(**kw):
        out = clean_browser_row(kw)
        assert out is not None
        return out

    assert row(kind="browser.chat.request", app="chatgpt", model="gpt-4o")["model"] == "gpt-4o"
    for bad in ("gpt 4o", "", "x" * 101, 7, "a;b", "-x"):
        assert "model" not in row(kind="browser.chat.request", model=bad)
    assert "model" not in row(kind="browser.chat.reply", model="gpt-4o")

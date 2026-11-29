"""Extension 0.11.1: the extension's text_hmac for a sent message equals the
desktop proxy's text_hmac for the same message.

Each body goes through the page-world capture (content.js, under node). The
proxy's hash is taken the way shield_proxy takes it: fingerprint(message_text())
of the body that actually left the page. The extension's hash is taken the way
/api/browser/hmac takes it: fingerprint() of the text background.js POSTs.
After in-page redaction both must hash the redacted text (what left), not the
typed one.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.integrations.shield import fingerprint, message_text

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).parent / "js" / "content_hash_text.js"
EXT = ROOT / "src/byoai/browser_extension"
CLAUDE_URL = "https://claude.ai/api/organizations/o/chat_conversations/c/completion"
GPT_URL = "https://chatgpt.com/backend-api/conversation"
API_URL = "https://chatgpt.com/v1/messages"

TEXTS = {
    "plain": "hello there, plain words",
    "trailing_ws": "  leading and trailing spaces \t\n\n",
    "unicode": "naïve café, Ελληνικά, 日本語, עברית, combining é",
    "emoji": "ship it 🚀👩🏽‍💻 🇳🇬 ok",
    "crlf": "line one\r\nline two\r\n\r\nline four\r",
    "long": ("Résumé of the quarterly plan. " * 4000).strip(),
    "redacted": "email j.rivers@gmail.com about the café 🚀",
}


def _claude(text: str) -> dict:
    return {"prompt": text, "timezone": "UTC", "attachments": [], "files": []}


def _gpt(text: str | list[str]) -> dict:
    parts = text if isinstance(text, list) else [text]
    return {"action": "next", "model": "auto", "messages": [{
        "id": "aaa1", "author": {"role": "user"},
        "content": {"content_type": "text", "parts": parts}}],
        "parent_message_id": "p1"}


CLAUDE_CASES = [(f"claude-{n}", CLAUDE_URL, _claude(t), None) for n, t in TEXTS.items()] + [
    ("claude-warn-redacted", CLAUDE_URL, _claude(TEXTS["redacted"]), "redacted"),
    ("claude-warn-sent", CLAUDE_URL, _claude(TEXTS["redacted"]), "sent"),
]
GPT_CASES = [(f"chatgpt-{n}", GPT_URL, _gpt(t), None) for n, t in TEXTS.items()] + [
    ("chatgpt-multipart", GPT_URL, _gpt(["part one ", "part two 🚀\r\n", "write to x.y@example.org"]), None),
    ("messages-api-blocks", API_URL, {"model": "m", "messages": [
        {"role": "user", "content": "earlier"},
        {"role": "user", "content": [{"type": "text", "text": "a "},
                                     {"type": "image", "source": {}},
                                     {"type": "text", "text": "b j.rivers@gmail.com\n"}]}]}, None),
]
CASES = CLAUDE_CASES + GPT_CASES


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    tmp = tmp_path_factory.mktemp("hash")
    res = {}
    for host, mine in (("claude.ai", CLAUDE_CASES), ("chatgpt.com", GPT_CASES)):
        f = tmp / f"{host}.json"
        f.write_text(json.dumps([{"url": u, "body": json.dumps(b, ensure_ascii=False), "warn": w}
                                 for _, u, b, w in mine], ensure_ascii=False), encoding="utf-8")
        done = subprocess.run([node, str(SCRIPT), str(EXT), host, str(f)],
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert done.returncode == 0, done.stderr
        for (name, *_), r in zip(mine, json.loads(done.stdout.strip().splitlines()[-1]), strict=True):
            res[name] = r
    return res


@pytest.mark.parametrize("name", [c[0] for c in CASES])
def test_extension_and_proxy_hash_the_same_bytes(runs, name, tmp_path):
    key = tmp_path / "fingerprint.key"
    r = runs[name]
    assert r["upstream"] is not None and r["hmac_body"] is not None, r
    proxy_text = message_text(json.loads(r["upstream"]))     # what shield_proxy hashes
    ext_text = json.loads(r["hmac_body"])["text"]            # what /api/browser/hmac hashes
    assert ext_text == proxy_text
    assert fingerprint(ext_text, key) == fingerprint(proxy_text, key)


def test_redacted_send_hashes_the_placeholders_not_the_typed_details(runs):
    for name in ("claude-redacted", "chatgpt-redacted", "claude-warn-redacted", "messages-api-blocks"):
        text = json.loads(runs[name]["hmac_body"])["text"]
        assert "j.rivers@gmail.com" not in text and "[EMAIL_1]" in text, (name, text)


def test_untouched_text_is_hashed_byte_for_byte(runs):
    for name in ("plain", "trailing_ws", "unicode", "emoji", "crlf", "long"):
        for app in ("claude", "chatgpt"):
            assert json.loads(runs[f"{app}-{name}"]["hmac_body"])["text"] == TEXTS[name], (app, name)

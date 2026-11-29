"""The extension's JS shape detector must agree with the Python reference."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.integrations.shield_ai_shapes import detect_shape

ROOT = Path(__file__).resolve().parents[2]
JS = ROOT / "src/byoai/browser_extension/shield-ai-shapes.js"
CORPUS = sorted((ROOT / "tests/shield_shapes_corpus").glob("*.json"))
FIXTURE = ROOT / "tests/fixtures/coriqo_contract/browser.ai.discovered.json"

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE, reason="node not installed")

DRIVER = """
const m = require(process.argv[1]);
const jobs = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = jobs.map(j => j.fn === 'detect' ? m.detectShape(j.arg) : m.toDiscovered(j.arg));
process.stdout.write(JSON.stringify(out));
"""


def _node(jobs: list[dict]) -> list:
    done = subprocess.run(
        [NODE, "-e", DRIVER, str(JS)], input=json.dumps(jobs), capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _raw_body(case: dict) -> str | None:
    if case.get("body_raw") is not None:
        return case["body_raw"]
    if case.get("body") is not None:
        return json.dumps(case["body"])
    return None


def test_corpus_parity() -> None:
    assert CORPUS
    cases = [json.loads(p.read_text()) for p in CORPUS]
    jobs = []
    for c in cases:
        jobs.append({"fn": "detect", "arg": {
            "method": c.get("method"), "contentType": c.get("content_type"),
            "body": _raw_body(c), "responseHead": c.get("response_head")}})
    got = _node(jobs)
    for p, c, g in zip(CORPUS, cases, got, strict=True):
        raw = _raw_body(c)
        want = detect_shape(
            c.get("method"), c.get("content_type"),
            raw.encode() if raw is not None else None,
            response_head=c.get("response_head"),
        )
        assert g == want, p.name
        assert (g["shape"] if g else None) == c["expect"], p.name


def test_edge_parity() -> None:
    big = json.dumps({"messages": [{"role": "user", "content": "x" * 1_048_600}]})
    deep = '{"messages":' + "[" * 40 + "]" * 40 + "}"
    odd = [
        ("POST", "application/json", big),
        ("POST", "application/json", deep),
        ("POST", "application/json", "{not json"),
        ("POST", "application/json", "[]"),
        ("post", "application/JSON", '{"prompt":"a","model":"m-1\\n"}'),
        ("POST", "application/json", '{"prompt":"a","model":"bad model"}'),
        ("POST", "application/json", '{"contents":[{"parts":[{}],"role":null}]}'),
        (None, "application/json", "{}"),
    ]
    jobs = [{"fn": "detect", "arg": {"method": m, "contentType": c, "body": b}} for m, c, b in odd]
    for g, (m, c, b) in zip(_node(jobs), odd, strict=True):
        assert g == detect_shape(m, c, b.encode()), (m, c, b[:40])


def test_never_throws_on_junk() -> None:
    jobs = [{"fn": "detect", "arg": a} for a in (None, 5, "x", [], {"method": 1}, {"method": "POST"})]
    assert _node(jobs) == [None] * 6


def test_to_discovered_fixture() -> None:
    fx = json.loads(FIXTURE.read_text())

    def args(row: dict) -> dict:
        return {"host": row.get("domain"), "signals": row.get("signal"),
                "confidence": row.get("confidence"), "now": row.get("first_seen"),
                "model": row.get("model")}

    valid = _node([{"fn": "disc", "arg": args(r)} for r in fx["valid"]])
    assert valid == fx["valid"]
    invalid = _node([{"fn": "disc", "arg": args(i["row"])} for i in fx["invalid"]])
    # "no text field" row only carries an extra key the builder never emits.
    for i, g in zip(fx["invalid"], invalid, strict=True):
        if "prompt" in i["row"]:
            assert g is not None and "prompt" not in g
        else:
            assert g is None, i["why"]


def test_to_discovered_normalises_host() -> None:
    ok = {"signals": ["dom"], "confidence": 0.5, "now": 1}
    got = _node([{"fn": "disc", "arg": {**ok, "host": h}} for h in
                 ("Chat.Example.COM", "a.com:443", "a.com/x", "", "a_b.com", "a.com.")])
    assert got[0]["domain"] == "chat.example.com"
    assert got[1:] == [None] * 5

"""Extension receipts built in JS verify with the real Python verifier."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.recorder.receipts_verify import receipt_hash, verify_receipts

EXT = Path(__file__).resolve().parents[2] / "src/byoai/browser_extension/shield-receipts.js"

DRIVER = r"""
const R = require(process.argv[2]);
const { webcrypto } = require('node:crypto');
const subtle = webcrypto.subtle;
const max = Number(process.argv[3]);
const n = Number(process.argv[4]);
const foldAcked = process.argv[5] === undefined ? null : Number(process.argv[5]);
const more = Number(process.argv[6] || 0);
(async () => {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const pub = Buffer.from(await subtle.exportKey('raw', pair.publicKey));
  let store; let t = 1764400000000;
  const deps = {
    get: async () => store, set: async (r) => { await new Promise(x => setTimeout(x, 1)); store = r; },
    sign: async (b) => 'ed25519:' + Buffer.from(await subtle.sign({ name: 'Ed25519' }, pair.privateKey, b)).toString('base64'),
    publicKeyHex: async () => pub.toString('hex'), now: () => t++, extVersion: () => '0.12.0', subtle, max,
  };
  const kinds = ['block', 'redact', 'warn_sent', 'warn_cancelled'];
  const jobs = [];
  for (let i = 0; i < n; i++) {
    jobs.push(R.record({ kind: kinds[i % 4], app: 'ChatGPT', rule_ids: ['aws_access_key', 'Bad Id!', 'x'.repeat(65)],
      tier: 'secret', chars: 10 + i, text: 'SECRET-TEXT', extra: { text: 'SECRET-TEXT' } }, deps));
  }
  await Promise.all(jobs);
  if (foldAcked !== null) {
    await R.foldUnsent(foldAcked, deps);
    for (let i = 0; i < more; i++) await R.record({ kind: 'block', app: 'chatgpt', rule_ids: ['x'], tier: 'secret', chars: 1 }, deps);
  }
  console.log(JSON.stringify({ pub: pub.toString('base64'), rows: store }));
})().catch((e) => { console.error(e); process.exit(1); });
"""


def _chain(tmp_path, n, cap=500, fold=None, more=0):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    drv = tmp_path / "driver.js"
    drv.write_text(DRIVER)
    done = subprocess.run([node, str(drv), str(EXT), str(cap), str(n)] + ([] if fold is None else [str(fold), str(more)]),
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    return out["pub"], out["rows"]


def test_chain_verifies_and_tamper_fails(tmp_path):
    pub, rows = _chain(tmp_path, 6)
    assert [r["seq"] for r in rows] == list(range(6))  # concurrent calls never share a seq
    assert rows[0]["prev"] == "0" * 64
    res = verify_receipts(rows, pinned_key=pub, expect_first_seq=0, expect_head=receipt_hash(rows[-1]))
    assert res.ok, res.reasons
    bad = [dict(r) for r in rows]
    bad[2]["chars"] += 1
    assert not verify_receipts(bad, pinned_key=pub, expect_first_seq=0).ok
    assert not verify_receipts(rows[:2] + rows[3:], pinned_key=pub, expect_first_seq=0).ok


def test_no_text_and_fields_are_frozen(tmp_path):
    _, rows = _chain(tmp_path, 2)
    assert "SECRET" not in json.dumps(rows)
    assert all(set(r) == {"v", "kind", "app", "at", "rule_ids", "tier", "chars", "policy_hash",
                          "ext_version", "browser_key_id", "seq", "prev", "sig"} for r in rows)
    assert rows[0]["app"] == "chatgpt" and rows[0]["rule_ids"] == ["aws_access_key"]


def test_cap_leaves_a_signed_gap(tmp_path):
    pub, rows = _chain(tmp_path, 7, cap=3)
    assert len(rows) <= 3 and rows[0]["kind"] == "gap"  # a later fold covers the earlier gap too, so chars grows
    first = rows[0]["seq"] - rows[0]["chars"]
    res = verify_receipts(rows, pinned_key=pub, expect_first_seq=first)
    assert res.ok, res.reasons
    # With nothing acknowledged, every fold covers the whole history back to seq 0, so the chain still starts at the start.
    assert first == 0 and verify_receipts(rows, pinned_key=pub).ok


def test_the_first_fold_verifies(tmp_path):
    # One fold only (4 receipts, cap 3): the gap covers seqs 0..2, so it is the start of the chain.
    pub, rows = _chain(tmp_path, 4, cap=3)
    assert rows[0]["kind"] == "gap" and rows[0]["seq"] - rows[0]["chars"] == 0
    res = verify_receipts(rows, pinned_key=pub, expect_first_seq=0)
    assert res.ok, res.reasons


def test_every_fold_along_a_long_run_verifies(tmp_path):
    for n in range(4, 15):
        pub, rows = _chain(tmp_path, n, cap=3)
        first = rows[0]["seq"] - rows[0]["chars"] if rows[0]["kind"] == "gap" else 0
        res = verify_receipts(rows, pinned_key=pub, expect_first_seq=first)
        assert res.ok, (n, res.reasons)


def test_sig_is_raw_hex_of_the_ed25519_bytes(tmp_path):
    _, rows = _chain(tmp_path, 1)
    assert len(rows[0]["sig"]) == 128 and len(base64.b16decode(rows[0]["sig"].upper())) == 64


def test_folding_unsent_receipts_keeps_the_chain_continuous_and_hides_their_content(tmp_path):
    # 5 receipts, the first two already acknowledged: the other three fold into one gap, then a new receipt follows.
    pub, rows = _chain(tmp_path, 5, fold=1, more=2)
    assert [r["seq"] for r in rows] == [0, 1, 5, 6, 7]
    gap = rows[2]
    assert gap["kind"] == "gap" and gap["chars"] == 3 and gap["rule_ids"] == [] and gap["app"] == "none"
    assert gap["prev"] == receipt_hash(rows[1])
    res = verify_receipts(rows, pinned_key=pub, expect_first_seq=0)
    assert res.ok, res.reasons


def test_folding_everything_before_a_first_link_starts_at_the_chain_start(tmp_path):
    pub, rows = _chain(tmp_path, 4, fold=-1, more=1)
    assert [r["seq"] for r in rows] == [4, 5] and rows[0]["kind"] == "gap" and rows[0]["chars"] == 4
    assert rows[0]["prev"] == "0" * 64  # it covers seq 0 onward, so it is the start of the chain
    res = verify_receipts(rows, pinned_key=pub, expect_first_seq=0)
    assert res.ok, res.reasons
    assert not any(k in json.dumps(rows) for k in ("aws_access_key", "SECRET"))  # nothing about what was folded


def test_a_full_store_drops_what_coriqo_holds_and_keeps_the_last_of_it_as_anchor(tmp_path):
    # 3 receipts stored, the first two acknowledged; the store is full (cap 3): the first acked one goes, the last
    # acked one stays as the anchor, and no gap is needed.
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    drv = tmp_path / "d.js"
    drv.write_text(DRIVER.replace("max,\n  };", "max, acked: async () => 1,\n  };"))
    done = subprocess.run([node, str(drv), str(EXT), "3", "4"], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    rows = out["rows"]
    assert [r["seq"] for r in rows] == [1, 2, 3] and all(r["kind"] != "gap" for r in rows)
    assert verify_receipts(rows, pinned_key=out["pub"], expect_first_seq=1).ok

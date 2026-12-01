"""Rekor anchors of an extension receipt chain head (docs/extension-receipts.md).

Every forgery must come back ``ok=False``; nothing may raise.
"""

from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from byoai.recorder.keys import DeviceKey
from byoai.recorder.receipts_verify import (
    GENESIS_PREV,
    RECEIPT_HEAD_KIND,
    browser_key_id_for,
    receipt_hash,
    receipt_head_subject,
    receipt_signing_bytes,
    verify_receipt_anchor,
    verify_receipts,
)
from byoai.recorder.rekor_anchor import (
    AnchorKey,
    build_hashedrekord_request,
    make_anchor,
    make_binding,
)

from .fake_rekor import FakeRekor


def _key() -> DeviceKey:
    return DeviceKey(Ed25519PrivateKey.generate())


def _receipt(key: DeviceKey, seq: int, prev: str, chars: int = 212) -> dict:
    body = {
        "v": 1, "kind": "block", "app": "chatgpt", "at": 1764400000000 + seq,
        "rule_ids": ["aws_access_key"], "tier": "secret", "chars": chars,
        "policy_hash": "default", "ext_version": "0.12.0",
        "browser_key_id": browser_key_id_for(key.public_key_b64), "seq": seq, "prev": prev,
    }
    sig = key.sign(receipt_signing_bytes(body))
    return {**body, "sig": base64.b64decode(sig[len("ed25519:"):]).hex()}


def _chain(key: DeviceKey, n: int, rewrite: int = -1) -> list[dict]:
    rows, prev = [], GENESIS_PREV
    for i in range(n):
        r = _receipt(key, i, prev, chars=1 if i == rewrite else 212)
        rows.append(r)
        prev = receipt_hash(r)
    return rows


def _head(key: DeviceKey, row: dict, **kw) -> dict:
    head = {"kind": RECEIPT_HEAD_KIND, "device_id": key.device_id, "seq": row["seq"],
            "head_hash": receipt_hash(row), "at": 1764400100000}
    head.update(kw)
    head["sig"] = key.sign(receipt_head_subject(head))
    return head


def _anchor(key: DeviceKey, rekor: FakeRekor, head: dict, anchor_key: AnchorKey | None = None,
            binding_key: DeviceKey | None = None) -> dict:
    anchor_key = anchor_key or AnchorKey(ec.generate_private_key(ec.SECP256R1()))
    uuid, entry = rekor.add(build_hashedrekord_request(anchor_key, receipt_head_subject(head)))
    a = make_anchor({}, make_binding(binding_key or key, anchor_key), uuid, entry)
    del a["checkpoint"]
    a["head"] = head
    return a


@pytest.fixture
def rekor():
    return FakeRekor()


@pytest.fixture
def key():
    return _key()


@pytest.fixture
def chain(key):
    return _chain(key, 5)


@pytest.fixture
def good(key, rekor, chain):
    return _anchor(key, rekor, _head(key, chain[3]))


def _check(rows, key, anchors, rekor, **kw):
    return verify_receipts(rows, pinned_key=key.public_key_b64, rekor_anchors=anchors,
                           rekor_public_key_pem=rekor.public_pem, **kw)


def test_good_anchor_verifies_and_covers(key, rekor, chain, good):
    ok, problems, head = verify_receipt_anchor(good, pinned_key=key.public_key_b64,
                                               rekor_public_key_pem=rekor.public_pem)
    assert ok, problems
    assert head["seq"] == 3
    res = _check(chain, key, [good], rekor, require_rekor=True)
    assert res.ok, res.reasons
    assert res.anchored == 1


def test_anchor_is_json_round_trippable(key, rekor, chain, good):
    res = _check(chain, key, json.loads(json.dumps([good])), rekor, require_rekor=True)
    assert res.ok, res.reasons


def test_missing_anchor_only_a_finding_when_required(key, rekor, chain):
    assert _check(chain, key, None, rekor).ok
    assert _check(chain, key, [], rekor).ok
    res = _check(chain, key, None, rekor, require_rekor=True)
    assert not res.ok and "rekor anchor required" in res.reasons[-1]


def test_anchor_for_an_older_dropped_row_does_not_cover(key, rekor, chain):
    a = _anchor(key, rekor, _head(key, chain[0]))
    # Rows 0 and 1 already sent and dropped; this segment starts at seq 2.
    seg = chain[2:]
    assert _check(seg, key, [a], rekor, expect_first_seq=2).ok
    res = _check(seg, key, [a], rekor, expect_first_seq=2, require_rekor=True)
    assert not res.ok and res.anchored == 0


def test_rewritten_chain_after_anchoring_fails(key, rekor, chain, good):
    # Same key, same seqs, but row 3 rewritten (and everything after re-chained).
    other = _chain(key, 5, rewrite=3)
    res = _check(other, key, [good], rekor)
    assert not res.ok
    assert any("does not match the receipt" in r for r in res.reasons)


def test_cut_off_tail_fails(key, rekor, chain, good):
    res = _check(chain[:3], key, [good], rekor)
    assert not res.ok
    assert any("cut-off tail" in r for r in res.reasons)


@pytest.mark.parametrize("field,value", [
    ("seq", 2), ("head_hash", "0" * 64), ("at", 1), ("device_id", "dev_X"),
    ("kind", "byoai.receipt_head.v2"),
])
def test_tampered_head_fails(key, rekor, chain, good, field, value):
    bad = copy.deepcopy(good)
    bad["head"][field] = value
    assert not verify_receipt_anchor(bad, pinned_key=key.public_key_b64,
                                     rekor_public_key_pem=rekor.public_pem)[0]
    assert not _check(chain, key, [bad], rekor).ok


def test_head_re_signed_but_not_what_rekor_holds_fails(key, rekor, chain, good):
    bad = copy.deepcopy(good)
    bad["head"] = _head(key, chain[4])  # validly signed, but the log entry is for seq 3
    ok, problems, _ = verify_receipt_anchor(bad, pinned_key=key.public_key_b64,
                                            rekor_public_key_pem=rekor.public_pem)
    assert not ok
    assert any("hash is not sha256" in p for p in problems)


def test_extra_head_field_fails(key, rekor, chain):
    head = _head(key, chain[3])
    head = {**head, "note": "x"}
    a = _anchor(key, rekor, head)
    assert not verify_receipt_anchor(a, pinned_key=key.public_key_b64,
                                     rekor_public_key_pem=rekor.public_pem)[0]


@pytest.mark.parametrize("field,value", [
    ("anchor_spki_sha256", "00" * 32), ("device_id", "dev_AAAA"), ("sig", "ed25519:AAAA"),
    ("kind", "other"),
])
def test_tampered_binding_fails(key, rekor, chain, good, field, value):
    bad = copy.deepcopy(good)
    bad["binding"][field] = value
    assert not _check(chain, key, [bad], rekor).ok


def test_binding_by_another_key_fails(key, rekor, chain):
    a = _anchor(key, rekor, _head(key, chain[3]), binding_key=_key())
    res = _check(chain, key, [a], rekor)
    assert not res.ok and any("different device key" in r for r in res.reasons)


@pytest.mark.parametrize("field", ["body", "signedEntryTimestamp", "logID", "integratedTime"])
def test_tampered_entry_fails(key, rekor, chain, good, field):
    bad = copy.deepcopy(good)
    r = bad["rekor"]
    if field == "body":
        doc = json.loads(base64.b64decode(r["body"]))
        doc["spec"]["data"]["hash"]["value"] = "ab" * 32
        r["body"] = base64.b64encode(json.dumps(doc, separators=(",", ":")).encode()).decode()
    elif field == "signedEntryTimestamp":
        r[field] = base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x01").decode()
    elif field == "logID":
        r[field] = "00" * 32
    else:
        r[field] += 1
    assert not _check(chain, key, [bad], rekor).ok


def test_entry_by_attacker_anchor_key_fails(key, rekor, chain, good):
    # An attacker logs the same head hash under their own key, keeping our binding.
    attacker = AnchorKey(ec.generate_private_key(ec.SECP256R1()))
    forged = _anchor(key, rekor, good["head"], anchor_key=attacker)
    forged["binding"] = good["binding"]
    res = _check(chain, key, [forged], rekor)
    assert not res.ok and any("different anchor key" in r for r in res.reasons)


def test_wrong_pinned_keys_fail(key, rekor, chain, good):
    other = _key()
    assert not verify_receipt_anchor(good, pinned_key=other.public_key_b64,
                                     rekor_public_key_pem=rekor.public_pem)[0]
    assert not verify_receipt_anchor(good, pinned_key=key.public_key_b64,
                                     rekor_public_key_pem=FakeRekor().public_pem)[0]
    # The default pin is the public-good Rekor key: a fake log never passes it.
    assert not verify_receipt_anchor(good, pinned_key=key.public_key_b64)[0]


def test_head_from_another_browser_fails(key, rekor, chain):
    other = _key()
    other_chain = _chain(other, 5)
    a = _anchor(other, rekor, _head(other, other_chain[3]))
    assert not _check(chain, key, [a], rekor).ok


@pytest.mark.parametrize("junk", [
    None, 0, "x", [], {}, {"type": "rekor_hashedrekord_v1"},
    {"type": "rekor_hashedrekord_v1", "head": "x"},
    {"type": "rekor_hashedrekord_v1", "head": {}, "binding": [], "rekor": 5},
])
def test_garbage_anchor_never_raises(key, rekor, chain, junk):
    ok, problems, _ = verify_receipt_anchor(junk, pinned_key=key.public_key_b64,
                                            rekor_public_key_pem=rekor.public_pem)
    assert not ok and problems
    assert not _check(chain, key, [junk], rekor).ok


def test_field_garbage_never_raises(key, rekor, chain, good):
    junk_values = [None, 1, 1.5, True, "", "x" * 70000, [], {}, -1, 2**70, {"a": [1]}]
    for path in (("head",), ("binding",), ("rekor",), ("rekor", "inclusionProof"),
                 ("head", "seq"), ("head", "sig"), ("binding", "sig"), ("rekor", "body")):
        for v in junk_values:
            bad = copy.deepcopy(good)
            target = bad
            for p in path[:-1]:
                target = target[p]
            target[path[-1]] = v
            assert not verify_receipt_anchor(bad, pinned_key=key.public_key_b64,
                                             rekor_public_key_pem=rekor.public_pem)[0]
            assert not _check(chain, key, [bad], rekor).ok


@pytest.mark.parametrize("anchors", ["x", {"a": 1}, 5])
def test_anchors_not_a_list(key, rekor, chain, anchors):
    res = _check(chain, key, anchors, rekor)
    assert not res.ok


def test_no_pinned_key_never_passes(rekor, chain, good):
    res = verify_receipts(chain, pinned_key=None, rekor_anchors=[good],
                          rekor_public_key_pem=rekor.public_pem)
    assert not res.ok


def test_cli_reads_anchors_from_the_file(tmp_path, key, rekor, chain, good, capsys):
    from byoai.recorder.cli import main

    pem = tmp_path / "rekor.pem"
    pem.write_text(rekor.public_pem)
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"receipts": chain, "rekor_anchors": [good]}))
    pub = base64.b64decode(key.public_key_b64).hex()
    assert main(["receipts", str(f), "--pub", pub, "--rekor-key", str(pem), "--require-rekor"]) == 0
    assert "1 Rekor anchor(s) verify" in capsys.readouterr().out
    f.write_text(json.dumps({"receipts": chain}))
    assert main(["receipts", str(f), "--pub", pub, "--rekor-key", str(pem), "--require-rekor"]) == 1
    assert main(["receipts", str(f), "--pub", pub, "--rekor-key", str(pem)]) == 0
    assert main(["receipts", str(f), "--pub", pub, "--rekor-key", str(tmp_path / "nope")]) == 2


def test_anchor_inside_an_honest_gap_is_uncovered_not_failed(key, rekor):
    # The extension folds unsent receipts into one signed gap when its store fills up,
    # so an anchor made before the fold can name a seq that is now inside the gap.
    full = _chain(key, 6)
    anchored = _anchor(key, rekor, _head(key, full[4]))
    body = {
        "v": 1, "kind": "gap", "app": "none", "at": 1764400009999, "rule_ids": [], "tier": "none",
        "chars": 4, "policy_hash": "default", "ext_version": "0.12.0",
        "browser_key_id": browser_key_id_for(key.public_key_b64), "seq": 6, "prev": receipt_hash(full[1]),
    }
    sig = key.sign(receipt_signing_bytes(body))
    gap = {**body, "sig": base64.b64decode(sig[len("ed25519:"):]).hex()}
    rows = full[:2] + [gap]   # seqs 2..5 folded into the gap at seq 6
    res = _check(rows, key, [anchored], rekor)
    assert res.ok, res.reasons
    assert res.uncovered_anchor_seqs == [4] and res.anchored == 0
    # It proves nothing about these receipts, so require_rekor still wants a covering anchor.
    assert not _check(rows, key, [anchored], rekor, require_rekor=True).ok


def test_a_huge_gap_claim_does_not_blow_up_the_verifier(key, rekor):
    # A gap may claim to cover up to its own seq; the verifier checks ranges, it never
    # expands them, so a claim of 2**52 seqs costs nothing.
    big = 2**52
    body = {
        "v": 1, "kind": "gap", "app": "none", "at": 1764400009999, "rule_ids": [], "tier": "none",
        "chars": big, "policy_hash": "default", "ext_version": "0.12.0",
        "browser_key_id": browser_key_id_for(key.public_key_b64), "seq": big, "prev": GENESIS_PREV,
    }
    sig = key.sign(receipt_signing_bytes(body))
    gap = {**body, "sig": base64.b64decode(sig[len("ed25519:"):]).hex()}
    a = _anchor(key, rekor, _head(key, _chain(key, 1)[0]))
    res = _check([gap], key, [a], rekor)
    assert res.uncovered_anchor_seqs == [0]

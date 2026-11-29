"""Signed extension receipts: verifier contract plus a forgery suite.

Every attack here must come back ``ok=False``; nothing may raise.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from byoai.recorder.canonical import canonicalize
from byoai.recorder.keys import DeviceKey
from byoai.recorder.receipts_verify import (
    GENESIS_PREV,
    browser_key_id_for,
    receipt_hash,
    receipt_signing_bytes,
    verify_receipts,
)

FIXTURE = Path(__file__).parent / "fixtures" / "coriqo_contract" / "browser.receipt.json"


def _key() -> DeviceKey:
    return DeviceKey(Ed25519PrivateKey.generate())


def _sign(key: DeviceKey, body: dict) -> dict:
    sig = key.sign(receipt_signing_bytes(body))
    raw = base64.b64decode(sig[len("ed25519:"):])
    out = dict(body)
    out["sig"] = raw.hex()
    return out


def _body(key: DeviceKey, seq: int, prev: str, kind: str = "block", **kw) -> dict:
    b = {
        "v": 1,
        "kind": kind,
        "app": "chatgpt",
        "at": 1764400000000 + seq,
        "rule_ids": ["aws_access_key"],
        "tier": "secret",
        "chars": 212,
        "policy_hash": "a" * 64,
        "ext_version": "0.12.0",
        "browser_key_id": browser_key_id_for(key.public_key_b64),
        "seq": seq,
        "prev": prev,
    }
    if kind == "gap":
        b.update(app="none", rule_ids=[], tier="none", chars=0)
    b.update(kw)
    return b


def _chain(key: DeviceKey, n: int, start: int = 0) -> list[dict]:
    rows, prev = [], GENESIS_PREV
    for i in range(start, start + n):
        r = _sign(key, _body(key, i, prev))
        rows.append(r)
        prev = receipt_hash(r)
    return rows


@pytest.fixture
def key() -> DeviceKey:
    return _key()


@pytest.fixture
def rows(key) -> list[dict]:
    return _chain(key, 5)


def _ok(rows, key, **kw):
    return verify_receipts(rows, pinned_key=key.public_key_b64, **kw)


# ---------------------------------------------------------------- happy path


def test_valid_chain_ok(rows, key):
    res = _ok(rows, key, require_pinned=True, expect_head=receipt_hash(rows[-1]), expect_first_seq=0)
    assert res.ok, res.reasons
    assert res.reasons == []
    assert res.head == receipt_hash(rows[-1])
    assert res.count == 5


def test_signing_bytes_are_canonical_without_sig(rows):
    body = {k: v for k, v in rows[0].items() if k != "sig"}
    assert receipt_signing_bytes(rows[0]) == canonicalize(body)
    assert receipt_hash(rows[0]) == hashlib.sha256(canonicalize(body)).hexdigest()


def test_signed_gap_covers_missing_rows(key):
    a = _chain(key, 3)
    gap = _sign(key, _body(key, 6, receipt_hash(a[-1]), kind="gap", chars=3))
    nxt = _sign(key, _body(key, 7, receipt_hash(gap)))
    res = _ok(a + [gap, nxt], key, expect_first_seq=0, expect_head=receipt_hash(nxt))
    assert res.ok, res.reasons


def test_all_kinds_accepted(key):
    prev, rows = GENESIS_PREV, []
    for i, kind in enumerate(["block", "redact", "warn_sent", "warn_cancelled"]):
        r = _sign(key, _body(key, i, prev, kind=kind))
        rows.append(r)
        prev = receipt_hash(r)
    assert _ok(rows, key).ok


def test_policy_hash_default_accepted(key):
    r = _sign(key, _body(key, 0, GENESIS_PREV, policy_hash="default"))
    assert _ok([r], key).ok


# ---------------------------------------------------------------- frozen fixture


def test_fixture_valid_rows_pass_shape_but_fail_signature():
    doc = json.loads(FIXTURE.read_text())
    for row in doc["valid"]:
        res = verify_receipts([row], pinned_key=_key().public_key_b64)
        assert not res.ok
        assert all("shape" not in r for r in res.reasons), res.reasons


@pytest.mark.parametrize("case", json.loads(FIXTURE.read_text())["invalid"], ids=lambda c: c["why"])
def test_fixture_invalid_rows_rejected_on_shape(case):
    res = verify_receipts([case["row"]], pinned_key=_key().public_key_b64)
    assert not res.ok
    assert any("shape" in r for r in res.reasons), res.reasons


# ---------------------------------------------------------------- forgery suite


def test_bad_signature(rows, key):
    rows[2]["sig"] = ("0" if rows[2]["sig"][0] != "0" else "1") + rows[2]["sig"][1:]
    assert not _ok(rows, key).ok


def test_tampered_field_breaks_signature(rows, key):
    rows[1]["chars"] = 1
    assert not _ok(rows, key).ok


def test_wrong_key_vs_pinned(rows):
    assert not verify_receipts(rows, pinned_key=_key().public_key_b64).ok


def test_signed_by_other_key_with_victim_key_id(key):
    attacker = _key()
    body = _body(attacker, 0, GENESIS_PREV, browser_key_id=browser_key_id_for(key.public_key_b64))
    assert not _ok([_sign(attacker, body)], key).ok


def test_key_id_not_bound_to_pinned_key(key):
    other = _key()
    body = _body(key, 0, GENESIS_PREV, browser_key_id=browser_key_id_for(other.public_key_b64))
    assert not _ok([_sign(key, body)], key).ok


def test_mixed_key_ids_rejected(key):
    other = _key()
    a = _sign(key, _body(key, 0, GENESIS_PREV))
    b = _sign(other, _body(other, 1, receipt_hash(a)))
    assert not _ok([a, b], key).ok


def test_reordered_rows(rows, key):
    rows[1], rows[2] = rows[2], rows[1]
    assert not _ok(rows, key).ok


def test_missing_middle_row(rows, key):
    del rows[2]
    assert not _ok(rows, key).ok


def test_unsigned_gap_claim_rejected(key):
    a = _chain(key, 3)
    gap = _sign(key, _body(key, 6, receipt_hash(a[-1]), kind="gap", chars=3))
    gap["chars"] = 4
    assert not _ok(a + [gap], key).ok


def test_gap_count_mismatch_rejected(key):
    a = _chain(key, 3)
    gap = _sign(key, _body(key, 6, receipt_hash(a[-1]), kind="gap", chars=2))
    assert not _ok(a + [gap], key).ok


def test_gap_with_wrong_prev_rejected(key):
    a = _chain(key, 3)
    gap = _sign(key, _body(key, 6, receipt_hash(a[0]), kind="gap", chars=3))
    assert not _ok(a + [gap], key).ok


def test_gap_with_content_fields_rejected(key):
    gap = _sign(key, _body(key, 0, GENESIS_PREV, kind="gap", rule_ids=["email"]))
    assert not _ok([gap], key).ok


def test_replayed_receipt(rows, key):
    assert not _ok(rows + [copy.deepcopy(rows[1])], key).ok


def test_duplicate_seq(rows, key):
    dup = _sign(key, _body(key, 4, receipt_hash(rows[3]), chars=99))
    assert not _ok(rows + [dup], key).ok


def test_prev_mismatch(key):
    a = _sign(key, _body(key, 0, GENESIS_PREV))
    b = _sign(key, _body(key, 1, "f" * 64))
    assert not _ok([a, b], key).ok


def test_first_row_at_zero_must_use_genesis_prev(key):
    assert not _ok([_sign(key, _body(key, 0, "f" * 64))], key).ok


def test_truncated_tail(rows, key):
    head = receipt_hash(rows[-1])
    assert not _ok(rows[:-1], key, expect_head=head).ok


def test_bad_expect_head_type(rows, key):
    assert not _ok(rows, key, expect_head=12345).ok


def test_dropped_head_rows(rows, key):
    assert not _ok(rows[2:], key, expect_first_seq=0).ok


def test_dropped_head_rows_without_an_anchor_fail_closed(rows, key):
    # Deleting the front of a validly signed chain must not verify just because the caller forgot expect_first_seq.
    res = _ok(rows[2:], key)
    assert not res.ok
    assert any("no expect_first_seq anchors" in r for r in res.reasons)


def test_a_later_segment_verifies_when_the_caller_anchors_it(key):
    seg = _chain(key, 3, start=0)
    tail = []
    prev = receipt_hash(seg[-1])
    for i in range(3, 6):
        r = _sign(key, _body(key, i, prev))
        tail.append(r)
        prev = receipt_hash(r)
    # An anchored segment verifies on its own: its first prev cannot be checked without the earlier rows.
    assert _ok(tail, key, expect_first_seq=3).ok
    assert _ok(seg + tail, key, expect_first_seq=0).ok


def test_first_seq_other_than_expected(key):
    rows = _chain(key, 3)
    assert not _ok(rows, key, expect_first_seq=1).ok


def test_bad_expect_first_seq_type(rows, key):
    assert not _ok(rows, key, expect_first_seq=True).ok
    assert not _ok(rows, key, expect_first_seq="0").ok


def test_unknown_kind(key):
    assert not _ok([_sign(key, _body(key, 0, GENESIS_PREV, kind="allow"))], key).ok


def test_text_field_never_accepted(key):
    assert not _ok([_sign(key, _body(key, 0, GENESIS_PREV, text="hello"))], key).ok


@pytest.mark.parametrize("extra", ["prompt", "message", "content", "url", "x"])
def test_any_extra_field_rejected(key, extra):
    assert not _ok([_sign(key, _body(key, 0, GENESIS_PREV, **{extra: "v"}))], key).ok


def test_require_pinned_without_key(rows):
    res = verify_receipts(rows, require_pinned=True)
    assert not res.ok
    assert any("pinned" in r for r in res.reasons)


def test_no_key_at_all_fails_closed(rows):
    assert not verify_receipts(rows).ok


def test_bad_pinned_key_value(rows):
    assert not verify_receipts(rows, pinned_key="not base64!!").ok
    assert not verify_receipts(rows, pinned_key=123).ok


def test_empty_list_not_ok(key):
    assert not _ok([], key).ok


# ---------------------------------------------------------------- never raises


class _Weird:
    def __iter__(self):
        raise RuntimeError("boom")


@pytest.mark.parametrize(
    "bad",
    [None, 5, "rows", b"rows", {"a": 1}, [None], [1, 2], ["x"], [[]], _Weird(), [{}]],
)
def test_bad_container_never_raises(bad, key):
    res = _ok(bad, key)
    assert not res.ok


@pytest.mark.parametrize(
    "field,value",
    [
        ("seq", 10**400),
        ("seq", -1),
        ("seq", 1.5),
        ("seq", True),
        ("at", 10**400),
        ("at", float("nan")),
        ("chars", -5),
        ("v", 2),
        ("rule_ids", "aws"),
        ("rule_ids", [1]),
        ("rule_ids", ["ok"] * 1000),
        ("prev", None),
        ("prev", "A" * 64),
        ("sig", 7),
        ("sig", "z" * 128),
        ("browser_key_id", ["bk_"]),
        ("app", "\ud800"),
        ("policy_hash", "sha256:" + "a" * 64),
        ("ext_version", "1.0.0 beta"),
    ],
)
def test_bad_field_values_never_raise(rows, key, field, value):
    rows[0][field] = value
    res = _ok(rows, key)
    assert not res.ok


def test_missing_each_field(key):
    base = _sign(key, _body(key, 0, GENESIS_PREV))
    for f in list(base):
        row = {k: v for k, v in base.items() if k != f}
        assert not _ok([row], key).ok, f


def test_non_string_keys_never_raise(key):
    row = _sign(key, _body(key, 0, GENESIS_PREV))
    row[1] = "x"
    assert not _ok([row], key).ok


def test_huge_list_capped(key):
    row = _sign(key, _body(key, 0, GENESIS_PREV))
    assert not _ok([row] * 200_001, key).ok

"""Offline verifier for signed browser extension receipts.

A receipt records that an enrolled browser made an enforcement decision
(block, redact, warn). It never carries message text. See
``docs/extension-receipts.md`` for the format.

Byte rules are the frozen seal-format ones, nothing new:

* signed bytes  = ``canonical.canonicalize(receipt without "sig")`` (RFC 8785,
  seal-format §3), the same rule a checkpoint uses (§6.3);
* signature     = Ed25519, checked through ``keys.DeviceKey.verify`` (§6.2);
* ``prev``      = bare ``hex(SHA256(signed bytes of the previous receipt))``.

``verify_receipts`` fails closed and never raises.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from byoai.recorder.canonical import canonicalize
from byoai.recorder.keys import DeviceKey

__all__ = [
    "GENESIS_PREV",
    "RECEIPT_KINDS",
    "ReceiptsResult",
    "browser_key_id_for",
    "receipt_hash",
    "receipt_signing_bytes",
    "verify_receipts",
]

GENESIS_PREV = "0" * 64
RECEIPT_KINDS = frozenset({"block", "redact", "warn_sent", "warn_cancelled", "gap"})
MAX_RECEIPTS = 200_000
_MAX_INT = 2**53 - 1  # largest integer a browser can carry exactly
_MAX_RULE_IDS = 64

_FIELDS = frozenset(
    {
        "v", "kind", "app", "at", "rule_ids", "tier", "chars", "policy_hash",
        "ext_version", "browser_key_id", "seq", "prev", "sig",
    }
)
_IDENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_KEY_ID = re.compile(r"bk_[0-9a-f]{16}")
_VERSION = re.compile(r"[0-9]{1,6}(\.[0-9]{1,6}){0,3}")


@dataclass
class ReceiptsResult:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    count: int = 0
    head: str | None = None


def receipt_signing_bytes(receipt: dict[str, Any]) -> bytes:
    """``C(receipt without "sig")``. May raise on non-canonicalisable input."""
    return canonicalize({k: v for k, v in receipt.items() if k != "sig"})


def _hash_signed(signed: bytes) -> str:
    return hashlib.sha256(signed).hexdigest()


def receipt_hash(receipt: dict[str, Any]) -> str:
    """Bare hex SHA-256 of the signed bytes; the next receipt's ``prev``."""
    return _hash_signed(receipt_signing_bytes(receipt))


def browser_key_id_for(public_key_b64: str) -> str:
    """``"bk_" + hex(SHA256(raw_public_key))[0:16]``."""
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("public key must be 32 bytes")
    return "bk_" + hashlib.sha256(raw).hexdigest()[:16]


def _is_int(x: Any, lo: int = 0, hi: int = _MAX_INT) -> bool:
    return type(x) is int and lo <= x <= hi


def _match(rx: re.Pattern[str], x: Any) -> bool:
    return type(x) is str and rx.fullmatch(x) is not None


def _shape_error(row: Any) -> str | None:
    if type(row) is not dict:
        return "not an object"
    if not all(type(k) is str for k in row):
        return "non-string key"
    keys = set(row)
    if keys != _FIELDS:
        extra, missing = sorted(keys - _FIELDS), sorted(_FIELDS - keys)
        return f"fields: extra={extra} missing={missing}"
    if not (type(row["v"]) is int and row["v"] == 1):
        return "v must be integer 1"
    if type(row["kind"]) is not str or row["kind"] not in RECEIPT_KINDS:
        return "unknown kind"
    for name in ("app", "tier"):
        if not _match(_IDENT, row[name]):
            return f"{name} is not an identifier"
    rule_ids = row["rule_ids"]
    if type(rule_ids) is not list or len(rule_ids) > _MAX_RULE_IDS:
        return "rule_ids must be a short list"
    if not all(_match(_IDENT, r) for r in rule_ids):
        return "rule_ids entry is not an identifier"
    for name in ("at", "chars", "seq"):
        if not _is_int(row[name]):
            return f"{name} must be an integer in [0, 2^53)"
    ph = row["policy_hash"]
    if not (ph == "default" or _match(_HEX64, ph)):
        return "policy_hash must be 64 hex or 'default'"
    if not _match(_VERSION, row["ext_version"]):
        return "bad ext_version"
    if not _match(_KEY_ID, row["browser_key_id"]):
        return "bad browser_key_id"
    if not _match(_HEX64, row["prev"]):
        return "prev must be 64 lowercase hex"
    if not _match(_HEX128, row["sig"]):
        return "sig must be 128 lowercase hex"
    if row["kind"] == "gap":
        if row["app"] != "none" or row["tier"] != "none" or rule_ids:
            return "gap receipt carries decision fields"
    return None


def verify_receipts(
    receipts: Any,
    *,
    pinned_key: Any = None,
    require_pinned: bool = False,
    expect_head: Any = None,
    expect_first_seq: Any = None,
) -> ReceiptsResult:
    """Verify one browser's receipt chain. Fails closed; never raises."""
    try:
        return _verify(receipts, pinned_key, require_pinned, expect_head, expect_first_seq)
    except Exception as exc:  # pragma: no cover - defence in depth
        return ReceiptsResult(ok=False, reasons=[f"internal error: {type(exc).__name__}"])


def _verify(receipts, pinned_key, require_pinned, expect_head, expect_first_seq):
    reasons: list[str] = []
    res = ReceiptsResult(ok=False, reasons=reasons)

    if type(receipts) is not list:
        reasons.append("receipts must be a list")
        return res
    if not receipts:
        reasons.append("no receipts")
        return res
    if len(receipts) > MAX_RECEIPTS:
        reasons.append(f"too many receipts (> {MAX_RECEIPTS})")
        return res
    res.count = len(receipts)

    # Key: without a usable key nothing can be checked, so that is a failure
    # whether or not the caller asked for strictness.
    key_id = None
    if pinned_key is None:
        reasons.append(
            "pinned key required but absent" if require_pinned
            else "no pinned key: signatures cannot be checked"
        )
    else:
        try:
            key_id = browser_key_id_for(pinned_key) if type(pinned_key) is str else None
        except Exception:
            key_id = None
        if key_id is None:
            reasons.append("pinned key is not a base64 32-byte Ed25519 key")

    if expect_head is not None and not _match(_HEX64, expect_head):
        reasons.append("expect_head must be 64 lowercase hex")
    if expect_first_seq is not None and not _is_int(expect_first_seq):
        reasons.append("expect_first_seq must be a non-negative integer")

    seen_seq: set[int] = set()
    seen_sig: set[str] = set()
    prev_row: dict | None = None
    prev_hash: str | None = None
    first_key_id: str | None = None

    for i, row in enumerate(receipts):
        err = _shape_error(row)
        if err is not None:
            reasons.append(f"row {i}: shape: {err}")
            return res  # later rows' chain checks would be noise
        try:
            signed = receipt_signing_bytes(row)
        except Exception:
            reasons.append(f"row {i}: shape: not canonicalisable")
            return res
        h = _hash_signed(signed)
        seq, kind = row["seq"], row["kind"]

        if seq in seen_seq:
            reasons.append(f"row {i}: duplicate seq {seq}")
        seen_seq.add(seq)
        if row["sig"] in seen_sig:
            reasons.append(f"row {i}: replayed receipt")
        seen_sig.add(row["sig"])

        if first_key_id is None:
            first_key_id = row["browser_key_id"]
        elif row["browser_key_id"] != first_key_id:
            reasons.append(f"row {i}: browser_key_id differs within one chain")
        if key_id is not None:
            if row["browser_key_id"] != key_id:
                reasons.append(f"row {i}: browser_key_id not bound to pinned key")
            sig_str = "ed25519:" + base64.b64encode(bytes.fromhex(row["sig"])).decode("ascii")
            if not (isinstance(pinned_key, str) and DeviceKey.verify(pinned_key, signed, sig_str)):
                reasons.append(f"row {i}: bad signature")

        # Chain. A gap receipt with chars=n covers exactly the n seqs before it.
        covered = row["chars"] if kind == "gap" else 0
        if prev_row is None:
            start = seq - covered
            if start < 0:
                reasons.append(f"row {i}: gap covers seqs below 0")
            elif start == 0 and row["prev"] != GENESIS_PREV:
                reasons.append(f"row {i}: first receipt must have genesis prev")
            if expect_first_seq is not None and _is_int(expect_first_seq) and start != expect_first_seq:
                reasons.append(f"row {i}: first seq {start} != expected {expect_first_seq}")
            elif expect_first_seq is None and start > 0:
                # Without an anchor, dropping the front of a chain would verify. Fail closed: the caller says where it starts.
                reasons.append(f"row {i}: chain starts at seq {start} and no expect_first_seq anchors it")
        else:
            want = prev_row["seq"] + 1 + covered
            if seq != want:
                if seq <= prev_row["seq"]:
                    reasons.append(f"row {i}: seq {seq} out of order")
                else:
                    reasons.append(f"row {i}: seq gap {prev_row['seq']} -> {seq} not covered by a signed gap receipt")
            if row["prev"] != prev_hash:
                reasons.append(f"row {i}: prev mismatch")
        prev_row, prev_hash = row, h

    res.head = prev_hash
    if expect_head is not None and _match(_HEX64, expect_head) and prev_hash != expect_head:
        reasons.append("chain head does not match expect_head (truncated or extended)")

    res.ok = not reasons
    return res

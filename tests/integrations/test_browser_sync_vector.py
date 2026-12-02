"""The extension's own Coriqo upload signs exactly what the Python shipper signs.

tests/fixtures/browser_sync_vector.json is shared with
web/tests/extension/browser-sync.test.mjs: both sides must produce the same
canonical bytes and the same Ed25519 signatures from the same test key, so a
drift on either side fails a test instead of a live upload.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from byoai.recorder.canonical import canonicalize

ROOT = Path(__file__).resolve().parents[2]
VECTOR = json.loads((ROOT / "tests" / "fixtures" / "browser_sync_vector.json").read_text())
KEY = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTOR["seed_hex"]))


def _sig(data: bytes) -> str:
    # byoai.recorder.keys.DeviceKey.sign's spelling
    return "ed25519:" + base64.b64encode(KEY.sign(data)).decode()


def test_public_key_is_the_seeds():
    assert KEY.public_key().public_bytes_raw().hex() == VECTOR["public_key_hex"]


def test_events_body_canonical_bytes_and_signature():
    canonical = canonicalize(VECTOR["events_body"])
    assert canonical.decode() == VECTOR["events_canonical"]
    assert _sig(canonical) == VECTOR["events_signature"]


def test_policy_body_canonical_bytes_and_signature():
    canonical = canonicalize(VECTOR["policy_body"])
    assert canonical.decode() == VECTOR["policy_canonical"]
    assert _sig(canonical) == VECTOR["policy_signature"]


def test_link_proof_message_matches_coriqo_wire_format():
    p = VECTOR["proof"]
    # Coriqo's shield_proof.signed_message(nonce, tenant_slug, public_key_hex)
    msg = f"coriqo-shield-link-v1\n{p['nonce']}\n{p['tenant_slug']}\n{VECTOR['public_key_hex']}".encode()
    assert msg.decode() == p["message"]
    assert _sig(msg) == p["signature"]


def test_events_body_carries_only_batchin_fields():
    body = VECTOR["events_body"]
    assert set(body) <= {"device_id", "sent_at", "level", "policy_version", "batch_id", "events", "daily", "gap"}
    for row in body["daily"]:
        assert set(row) <= {"date", "app", "messages", "flags", "redacted", "blocked"}
        for key in row["flags"]:
            tier, _, rule = key.partition(":")
            assert tier in ("high", "pii", "agent", "conduct") and rule


def test_ai_discovered_field_canonical_bytes_and_contract_rows():
    """The optional ai_discovered field: the same bytes as the extension's canonicalJson (confidence is a fraction,
    written as RFC 8785 numbers), and every row is a valid browser.ai.discovered contract row."""
    from tests.test_coriqo_contract_fixtures import ok

    doc = json.loads((ROOT / "tests" / "fixtures" / "browser_sync_ai_discovered.json").read_text())
    assert canonicalize(doc["body"]).decode() == doc["canonical"]
    rows = doc["body"]["ai_discovered"]
    assert rows and all(ok("browser.ai.discovered", r) for r in rows)

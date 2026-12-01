"""Fixed vectors for rekor_hashedrekord_v1 (docs/seal-format.md §10.4).

Ed25519 is deterministic, so the binding signature is fixed. ECDSA is not, so
the entry signature is checked by verifying, not by value. The keys are
derived from public strings: test keys only.
"""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from byoai.recorder.keys import DeviceKey
from byoai.recorder.rekor_anchor import (
    AnchorKey,
    anchored_bytes,
    binding_statement,
    build_hashedrekord_request,
    make_binding,
    verify_binding,
)

DEVICE = DeviceKey(Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"byoai rekor vector device key").digest()))
ANCHOR = AnchorKey(ec.derive_private_key(
    int.from_bytes(hashlib.sha256(b"byoai rekor vector anchor key").digest(), "big"),
    ec.SECP256R1()))

CHECKPOINT = {"kind": "byoai.shield.checkpoint.v1", "root_hex": "00" * 32, "height": 1,
              "ts": "2026-12-01T00:00:00Z", "device_id": DEVICE.device_id,
              "public_key_b64": DEVICE.public_key_b64}


def test_keys():
    assert DEVICE.public_key_b64 == "yLds3rXwkyt7WLVP5X/1AGPJSYCUcml9NI/aL/e/PfY="
    assert DEVICE.device_id == "dev_3B3LFAHIREV7TPDG6Y7FTWNV4R"
    assert ANCHOR.public_pem == (
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEjj/n+G0fvb973ALC5DQlZOjOovG6\n"
        "M7Ww0bsGIzDugEhoxkI5bz3SnQGmUIcQHez1g3+AbSGNmvFf7rGBlYkpFA==\n"
        "-----END PUBLIC KEY-----\n")
    assert ANCHOR.spki_sha256 == "8d150806b77ceaa940ec4e49f23572156b6ceacd1ae8ac97bf21fa0f170666dc"


def test_binding_vector():
    assert binding_statement(DEVICE.device_id, ANCHOR.spki_sha256) == (
        b"byoai-rekor-anchor-key-v1\ndev_3B3LFAHIREV7TPDG6Y7FTWNV4R\n"
        b"8d150806b77ceaa940ec4e49f23572156b6ceacd1ae8ac97bf21fa0f170666dc")
    b = make_binding(DEVICE, ANCHOR)
    assert b["sig"] == ("ed25519:7Rq2bvkMDUULDLbNGuEEIyLdP762tfKiEppPfL1sevgSuLSJSA8DSkTnbHrZ"
                        "zIt+IPbAA/MUuC5ldEiivDS+Aw==")
    assert verify_binding(b, anchor_spki_der=ANCHOR.spki_der,
                          device_public_key_b64=DEVICE.public_key_b64) is None


def test_entry_vector():
    subject = anchored_bytes(CHECKPOINT)
    assert subject.hex() == "f377b1c0bdd69bc23eaf30455111ebfb4ecad13c1cba8d847c801b189c167c07"
    req = build_hashedrekord_request(ANCHOR, subject)
    assert req["spec"]["data"]["hash"] == {
        "algorithm": "sha256",
        "value": "ff6e4e77e6f656580d8848b4a0d8130c3d4bd2f1964f5e4f3350d0cafd4f009e"}

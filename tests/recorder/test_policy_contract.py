"""The signed-policy contract (coriqo.policy.v1).

``fixtures/policy_vectors.json`` is a byte-for-byte copy of Coriqo's. A host has
to reproduce these hashes to verify that a policy is the one Coriqo signed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from byoai.recorder.canonical import canonicalize

pytest.importorskip("cryptography")
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DOC = json.loads((Path(__file__).parents[1] / "fixtures/policy_vectors.json").read_text())


def verify(algorithm: str, signature: bytes, message: bytes) -> None:
    key = serialization.load_pem_public_key(DOC["public_keys"][algorithm].encode())
    if algorithm == "ed25519":
        key.verify(signature, message)
    else:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("vector", DOC["vectors"], ids=lambda v: v["name"])
def test_vector_hash_and_signatures(vector):
    body = json.loads(vector["response_body"])
    material = {k: v for k, v in body.items() if k != "served_at"}
    assert canonicalize(material) == vector["canonical"].encode()
    assert hashlib.sha256(canonicalize(material)).hexdigest() == vector["sha256"]
    assert type(vector["seq"]) is int and vector["seq"] >= 1
    signed = {"v": DOC["contract"], "agent_id": body["agent_id"], "seq": vector["seq"], "sha256": vector["sha256"]}
    message = canonicalize(signed)
    assert message == vector["signed_message"].encode()
    for algorithm, signature in vector["signatures"].items():
        verify(algorithm, base64.b64decode(signature), message)
        with pytest.raises(InvalidSignature):
            verify(algorithm, base64.b64decode(signature), message + b" ")
        with pytest.raises(InvalidSignature):
            verify(algorithm, base64.b64decode(signature), canonicalize({**signed, "seq": vector["seq"] + 1}))


def test_the_sequence_travels_in_its_own_header():
    assert DOC["rules"]["headers"]["X-Coriqo-Policy-Sequence"] == "<seq, decimal>"

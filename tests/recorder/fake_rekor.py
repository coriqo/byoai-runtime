"""A local stand-in for a Rekor server, with its own ECDSA P-256 log key.

Builds the same artefacts the real log returns (canonical hashedrekord body,
SET over canonical {body, integratedTime, logID, logIndex}, RFC 6962
inclusion proof, signed-note checkpoint), so the submit path and the offline
verifier can be tested end to end without touching the public log.
"""
from __future__ import annotations

import base64
import hashlib
import json

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from byoai.recorder.canonical import canonicalize


def _leaf(b: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + b).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def _k(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _k(len(leaves))
    return _node(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) == 1:
        return []
    k = _k(len(leaves))
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


class FakeRekor:
    ORIGIN = "fake.rekor.test - 42"

    def __init__(self, prefill: int = 5) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        spki = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.log_id = hashlib.sha256(spki).hexdigest()
        self.hint = hashlib.sha256(spki).digest()[:4]
        self.public_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        self.leaves = [_leaf(f"other entry {i}".encode()) for i in range(prefill)]
        self.requests: list[dict] = []
        self.fail_next = 0
        self.time = 1_760_000_000

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def canonical_body(self, req: dict) -> bytes:
        spec = req["spec"]
        doc = {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
            "data": {"hash": spec["data"]["hash"]},
            "signature": {"content": spec["signature"]["content"],
                          "publicKey": {"content": spec["signature"]["publicKey"]["content"]}}}}
        return json.dumps(doc, separators=(",", ":")).encode()

    def note(self, size: int, root: bytes) -> str:
        text = f"{self.ORIGIN}\n{size}\n{base64.b64encode(root).decode()}\n"
        sig = base64.b64encode(self.hint + self.sign(text.encode())).decode()
        return text + "\n" + f"— fake.rekor.test {sig}\n"

    def add(self, req: dict) -> tuple[str, dict]:
        body = self.canonical_body(req)
        idx = len(self.leaves)
        self.leaves.append(_leaf(body))
        self.leaves.append(_leaf(b"a later entry"))  # the tree keeps growing
        size = len(self.leaves)
        root = mth(self.leaves)
        body_b64 = base64.b64encode(body).decode()
        self.time += 1
        set_sig = self.sign(canonicalize({"body": body_b64, "integratedTime": self.time,
                                          "logID": self.log_id, "logIndex": idx + 1000}))
        entry = {
            "body": body_b64, "integratedTime": self.time, "logID": self.log_id,
            "logIndex": idx + 1000,
            "verification": {
                "signedEntryTimestamp": base64.b64encode(set_sig).decode(),
                "inclusionProof": {
                    "logIndex": idx, "treeSize": size, "rootHash": root.hex(),
                    "hashes": [h.hex() for h in path(idx, self.leaves)],
                    "checkpoint": self.note(size, root),
                },
            },
        }
        return hashlib.sha256(body).hexdigest(), entry

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/log/entries"
        req = json.loads(request.content)
        self.requests.append(req)
        if self.fail_next:
            self.fail_next -= 1
            return httpx.Response(503, json={"message": "unavailable"})
        uuid, entry = self.add(req)
        return httpx.Response(201, json={uuid: entry})

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

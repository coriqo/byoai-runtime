"""Rekor anchoring of device checkpoints (``docs/seal-format.md`` §10.4).

A device checkpoint is signed with the device's Ed25519 key over 32 bytes:
``checkpoint_leaf_hash(checkpoint without sig)``. The public Rekor log
(``hashedrekord`` v0.0.1) only accepts Ed25519 as Ed25519ph, which that key
cannot produce, so anchoring uses a separate per-device ECDSA P-256 *anchor
key*:

* the Rekor entry is ``data.hash = sha256(those 32 bytes)``, signed with the
  anchor key (ECDSA P-256, SHA-256), with the anchor public key as PEM. Nothing
  else about the device or its records goes into the entry;
* a *binding* ties the anchor key to the device: the device Ed25519 key signs
  ``b"byoai-rekor-anchor-key-v1\\n" + device_id + "\\n" + sha256(anchor SPKI DER) hex``.

The stored anchor (type ``rekor_hashedrekord_v1``) carries the Rekor entry as
the log returned it (canonical body, ``integratedTime``, ``logIndex``,
``logID``, signed entry timestamp, inclusion proof with the log's signed
checkpoint note) and the binding. :func:`verify_rekor_anchor` checks all of it
offline against a pinned Rekor public key. It never raises.

Formats follow Rekor's own source (``pkg/verify/verify.go``,
``pkg/util/checkpoint.go``, ``pkg/util/signed_note.go``,
``pkg/types/hashedrekord/v0.0.1/entry.go``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from byoai.recorder.canonical import canonicalize
from byoai.recorder.keys import DeviceKey, atomic_write_bytes, derive_device_id
from byoai.recorder.merkle import _leaf_hash, checkpoint_leaf_hash

__all__ = [
    "ANCHOR_TYPE",
    "ANCHOR_KEY_FILENAME",
    "BINDING_PREFIX",
    "REKOR_PUBLIC_GOOD_PEM",
    "AnchorKey",
    "anchored_bytes",
    "binding_statement",
    "build_hashedrekord_request",
    "load_or_create_anchor_key",
    "make_anchor",
    "make_binding",
    "rotate_anchor_key",
    "verify_binding",
    "verify_rekor_anchor",
    "verify_rekor_log_entry",
]

ANCHOR_TYPE = "rekor_hashedrekord_v1"
ANCHOR_KEY_FILENAME = "rekor_anchor_p256.pem"
BINDING_PREFIX = b"byoai-rekor-anchor-key-v1\n"
_KEY_MODE = 0o600

#: The public-good Rekor instance's log key (rekor.sigstore.dev), as served by
#: ``GET https://rekor.sigstore.dev/api/v1/log/publicKey`` and listed as the
#: ``tlogs`` entry for ``https://rekor.sigstore.dev`` in Sigstore's
#: ``trusted_root.json`` (sigstore/root-signing). Its log ID (sha256 of the
#: DER SubjectPublicKeyInfo) is
#: ``c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d``.
#: Callers can pass another key (a private Rekor, or after a key change).
REKOR_PUBLIC_GOOD_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
    "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
    "-----END PUBLIC KEY-----\n"
)

# Bounds on untrusted input, checked before any parsing work.
_MAX_BODY_B64 = 64 * 1024
_MAX_NOTE = 16 * 1024
_MAX_PROOF_HASHES = 64


# -- anchor key -------------------------------------------------------------


class AnchorKey:
    """A device's ECDSA P-256 anchor key. Signing is the only private operation."""

    __slots__ = ("_private_key", "public_pem", "spki_der")

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("the anchor key must be ECDSA P-256")
        self._private_key = private_key
        pub = private_key.public_key()
        self.public_pem = pub.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self.spki_der = pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @property
    def spki_sha256(self) -> str:
        return hashlib.sha256(self.spki_der).hexdigest()

    def sign(self, data: bytes) -> bytes:
        """ASN.1 DER ECDSA signature over sha256(data)."""
        return self._private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def _check_key_permissions(path: Path) -> None:
    if os.name != "posix":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & ~_KEY_MODE:
        raise PermissionError(
            f"anchor key {path} has mode {mode:04o}; refusing to load a key with "
            f"permissions wider than {_KEY_MODE:04o}. Fix with: chmod 600 {path}"
        )


def _write_anchor_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    atomic_write_bytes(path, pem, mode=_KEY_MODE, prefix=".anchorkey-")


def _load_anchor_key(path: Path) -> AnchorKey:
    _check_key_permissions(path)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError(f"{path} is not an ECDSA key")
    return AnchorKey(key)


def load_or_create_anchor_key(key_dir: Path | str) -> AnchorKey:
    """Load the anchor key from ``key_dir`` (next to the device key), creating
    it on first use with mode 0600."""
    directory = Path(key_dir)
    path = directory / ANCHOR_KEY_FILENAME
    if path.exists():
        return _load_anchor_key(path)
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    _write_anchor_key(path, key)
    return AnchorKey(key)


def rotate_anchor_key(key_dir: Path | str) -> AnchorKey:
    """Replace the anchor key with a new one. The old private key is kept as
    ``.rotated-<spki sha256 prefix>.<filename>`` (mode 0600). Anchors made with
    the old key stay verifiable: each stored anchor carries its own binding."""
    directory = Path(key_dir)
    path = directory / ANCHOR_KEY_FILENAME
    if path.exists():
        old = _load_anchor_key(path)
        archive = directory / f".rotated-{old.spki_sha256[:16]}.{ANCHOR_KEY_FILENAME}"
        atomic_write_bytes(archive, path.read_bytes(), mode=_KEY_MODE, prefix=".anchorkey-")
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    _write_anchor_key(path, key)
    return AnchorKey(key)


# -- binding ----------------------------------------------------------------


def binding_statement(device_id: str, anchor_spki_sha256: str) -> bytes:
    return BINDING_PREFIX + device_id.encode("utf-8") + b"\n" + anchor_spki_sha256.encode("ascii")


def make_binding(device_key: DeviceKey, anchor_key: AnchorKey) -> dict[str, Any]:
    """The device key's signed statement that ``anchor_key`` is its anchor key."""
    digest = anchor_key.spki_sha256
    return {
        "kind": "byoai.rekor_anchor_binding.v1",
        "device_id": device_key.device_id,
        "device_public_key_b64": device_key.public_key_b64,
        "anchor_spki_sha256": digest,
        "sig": device_key.sign(binding_statement(device_key.device_id, digest)),
    }


def verify_binding(
    binding: Any,
    *,
    anchor_spki_der: bytes,
    device_public_key_b64: str,
    device_id: str | None = None,
) -> str | None:
    """Why ``binding`` does not tie ``anchor_spki_der`` to the device key
    ``device_public_key_b64`` (and ``device_id``, when given), or None when it
    does. Never raises."""
    try:
        if not isinstance(binding, dict):
            return "the anchor has no key binding"
        if binding.get("kind") != "byoai.rekor_anchor_binding.v1":
            return "the key binding is not a byoai.rekor_anchor_binding.v1"
        b_dev_id = binding.get("device_id")
        b_key = binding.get("device_public_key_b64")
        b_digest = binding.get("anchor_spki_sha256")
        sig = binding.get("sig")
        if not (isinstance(b_dev_id, str) and isinstance(b_key, str)
                and isinstance(b_digest, str) and isinstance(sig, str)):
            return "the key binding is missing fields"
        if b_key != device_public_key_b64:
            return "the key binding is signed by a different device key"
        try:
            if derive_device_id(b_key) != b_dev_id:
                return "the key binding's device_id does not belong to its device key"
        except (ValueError, binascii.Error):
            return "the key binding's device key is not base64"
        if device_id is not None and b_dev_id != device_id:
            return "the key binding names a different device_id"
        if b_digest != hashlib.sha256(anchor_spki_der).hexdigest():
            return "the key binding is for a different anchor key"
        if not DeviceKey.verify(b_key, binding_statement(b_dev_id, b_digest), sig):
            return "the key binding signature does not verify"
        return None
    except Exception:  # noqa: BLE001 - verifier never raises
        return "the key binding could not be checked"


# -- building the entry -----------------------------------------------------


def anchored_bytes(checkpoint: dict[str, Any]) -> bytes:
    """The 32 bytes the device signed for ``checkpoint`` (``sig`` excluded)."""
    return checkpoint_leaf_hash({k: v for k, v in checkpoint.items() if k != "sig"})


def build_hashedrekord_request(anchor_key: AnchorKey, subject: bytes) -> dict[str, Any]:
    """The ``POST /api/v1/log/entries`` body: the hash of ``subject``, the
    anchor key's signature over it and the anchor public key. Nothing else."""
    if len(subject) != 32:
        raise ValueError("the anchored value must be 32 bytes")
    return {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256",
                              "value": hashlib.sha256(subject).hexdigest()}},
            "signature": {
                "content": base64.b64encode(anchor_key.sign(subject)).decode("ascii"),
                "publicKey": {"content": base64.b64encode(
                    anchor_key.public_pem.encode("ascii")).decode("ascii")},
            },
        },
    }


_REKOR_ENTRY_FIELDS = ("uuid", "body", "integratedTime", "logIndex", "logID",
                       "signedEntryTimestamp", "inclusionProof")


def make_anchor(
    checkpoint: dict[str, Any], binding: dict[str, Any], uuid: str, entry: dict[str, Any]
) -> dict[str, Any]:
    """The stored anchor for ``checkpoint`` from one Rekor log entry response
    (the value under its uuid key)."""
    ver = entry.get("verification") or {}
    proof = ver.get("inclusionProof") or {}
    return {
        "type": ANCHOR_TYPE,
        "checkpoint": dict(checkpoint),
        "binding": binding,
        "rekor": {
            "uuid": uuid,
            "body": entry.get("body"),
            "integratedTime": entry.get("integratedTime"),
            "logIndex": entry.get("logIndex"),
            "logID": entry.get("logID"),
            "signedEntryTimestamp": ver.get("signedEntryTimestamp"),
            "inclusionProof": {
                "logIndex": proof.get("logIndex"),
                "rootHash": proof.get("rootHash"),
                "treeSize": proof.get("treeSize"),
                "hashes": proof.get("hashes"),
                "checkpoint": proof.get("checkpoint"),
            },
        },
    }


# -- verification -----------------------------------------------------------


def _int(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _hex32(v: Any) -> bytes | None:
    if not isinstance(v, str) or len(v) != 64:
        return None
    try:
        return bytes.fromhex(v)
    except ValueError:
        return None


def _b64(v: Any) -> bytes | None:
    if not isinstance(v, str):
        return None
    try:
        return base64.b64decode(v, validate=True)
    except (ValueError, binascii.Error):
        return None


def _ec_p256_from_pem(pem: Any) -> ec.EllipticCurvePublicKey | None:
    try:
        data = pem.encode("ascii") if isinstance(pem, str) else pem
        key = serialization.load_pem_public_key(data)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return None
    return key


def _spki_der(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def _ecdsa_ok(key: ec.EllipticCurvePublicKey, sig: bytes, data: bytes) -> bool:
    try:
        key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _root_from_path(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes | None:
    from byoai.recorder.anchor import _max_audit_path_len, _root_from_audit_path

    if not 0 <= index < size or len(path) > _max_audit_path_len(size):
        return None
    try:
        return _root_from_audit_path(leaf, index, size, path)
    except ValueError:
        return None


def _parse_signed_note(text: str) -> tuple[str, list[tuple[str, bytes, bytes]]] | None:
    """Split a signed note into (note text, [(name, key hint, signature)]),
    as ``SignedNote.UnmarshalText`` does. None when malformed."""
    split = text.rfind("\n\n")
    if split < 0:
        return None
    body, rest = text[: split + 1], text[split + 2:]
    if not rest or not rest.endswith("\n"):
        return None
    sigs = []
    for line in rest[:-1].split("\n"):
        if not line.startswith("— "):
            return None
        name, sep, b64 = line[2:].partition(" ")
        if not sep or not name or not b64 or any(c.isspace() for c in name):
            return None
        raw = _b64(b64)
        if raw is None or len(raw) < 5:
            return None
        sigs.append((name, raw[:4], raw[4:]))
    if not sigs:
        return None
    return body, sigs


def _parse_log_checkpoint(note: str) -> tuple[str, int, bytes] | None:
    lines = note.split("\n")
    if len(lines) < 4 or not lines[0]:
        return None
    size_s, hash_s = lines[1], lines[2]
    if not size_s.isdigit() or len(size_s) > 20:
        return None
    root = _b64(hash_s)
    if root is None:
        return None
    return lines[0], int(size_s), root


def verify_rekor_log_entry(rekor: Any, rekor_public_key_pem: str | bytes) -> list[str]:
    """Problems with one Rekor log entry (as stored under ``anchor["rekor"]``)
    against the log key ``rekor_public_key_pem``: the signed entry timestamp,
    the RFC 6962 inclusion of the body, the log's signed checkpoint and that
    the proof's root is the one it signs. Empty list = all checks pass.
    Never raises."""
    try:
        return _verify_rekor_log_entry(rekor, rekor_public_key_pem)
    except Exception as exc:  # noqa: BLE001 - verifier never raises
        return [f"the Rekor entry could not be checked ({type(exc).__name__})"]


def _verify_rekor_log_entry(rekor: Any, rekor_public_key_pem: str | bytes) -> list[str]:
    log_key = _ec_p256_from_pem(rekor_public_key_pem)
    if log_key is None:
        return ["the pinned Rekor public key is not an ECDSA P-256 PEM key"]
    if not isinstance(rekor, dict):
        return ["the anchor has no Rekor entry"]
    body_b64 = rekor.get("body")
    integrated = _int(rekor.get("integratedTime"))
    log_index = _int(rekor.get("logIndex"))
    log_id = rekor.get("logID")
    set_sig = _b64(rekor.get("signedEntryTimestamp"))
    proof = rekor.get("inclusionProof")
    if not isinstance(body_b64, str) or len(body_b64) > _MAX_BODY_B64 or _b64(body_b64) is None:
        return ["the Rekor entry body is missing or not base64"]
    if integrated is None or log_index is None or log_index < 0:
        return ["the Rekor entry has no integratedTime/logIndex"]
    if not isinstance(log_id, str) or _hex32(log_id) is None or log_id != log_id.lower():
        return ["the Rekor entry logID is not 64 lower-case hex characters"]
    if set_sig is None:
        return ["the Rekor entry has no signed entry timestamp"]
    if not isinstance(proof, dict):
        return ["the Rekor entry has no inclusion proof"]

    problems: list[str] = []
    spki = _spki_der(log_key)
    if log_id != hashlib.sha256(spki).hexdigest():
        problems.append("the Rekor entry logID is not the pinned Rekor key's log ID")

    # Signed entry timestamp: ECDSA over the canonical JSON of these four fields
    # (pkg/verify/verify.go VerifySignedEntryTimestamp).
    set_payload = canonicalize({"body": body_b64, "integratedTime": integrated,
                                "logID": log_id, "logIndex": log_index})
    if not _ecdsa_ok(log_key, set_sig, set_payload):
        problems.append("the Rekor signed entry timestamp does not verify with the pinned key")

    # Inclusion of the canonical body (pkg/verify/verify.go VerifyInclusion).
    p_index = _int(proof.get("logIndex"))
    p_size = _int(proof.get("treeSize"))
    p_root = _hex32(proof.get("rootHash"))
    raw_hashes = proof.get("hashes")
    if (p_index is None or p_size is None or p_root is None
            or not isinstance(raw_hashes, list) or len(raw_hashes) > _MAX_PROOF_HASHES):
        return [*problems, "the Rekor inclusion proof is malformed"]
    path = [_hex32(h) for h in raw_hashes]
    if any(h is None for h in path):
        return [*problems, "the Rekor inclusion proof has a hash that is not 32 bytes of hex"]
    body = base64.b64decode(body_b64)
    got = _root_from_path(_leaf_hash(body), p_index, p_size, path)  # type: ignore[arg-type]
    if got is None or got != p_root:
        problems.append("the Rekor inclusion proof does not lead to its root hash")

    # The log's signed checkpoint (pkg/util/signed_note.go Verify, checkpoint.go).
    note_text = proof.get("checkpoint")
    if not isinstance(note_text, str) or len(note_text) > _MAX_NOTE:
        return [*problems, "the Rekor inclusion proof has no signed log checkpoint"]
    parsed = _parse_signed_note(note_text)
    if parsed is None:
        return [*problems, "the Rekor log checkpoint is not a signed note"]
    note, sigs = parsed
    hint = hashlib.sha256(spki).digest()[:4]
    for _name, sig_hint, sig in sigs:
        if sig_hint != hint:
            problems.append("the Rekor log checkpoint carries a signature by another key")
            break
        if not _ecdsa_ok(log_key, sig, note.encode("utf-8")):
            problems.append("the Rekor log checkpoint signature does not verify")
            break
    cp = _parse_log_checkpoint(note)
    if cp is None:
        problems.append("the Rekor log checkpoint is malformed")
    else:
        _origin, size, root = cp
        if root != p_root:
            problems.append("the Rekor log checkpoint signs a different root than the proof")
        if size != p_size:
            problems.append("the Rekor log checkpoint signs a different tree size than the proof")
    return problems


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _parse_body(body_b64: str) -> tuple[str, bytes, bytes] | str:
    """(hash hex, signature, public key PEM bytes) from a canonical
    hashedrekord v0.0.1 body, or why it isn't one."""
    raw = _b64(body_b64)
    if raw is None:
        return "the Rekor entry body is not base64"
    try:
        doc = json.loads(raw, object_pairs_hook=_no_dupes)
    except ValueError:
        return "the Rekor entry body is not JSON"
    if not isinstance(doc, dict) or set(doc) != {"apiVersion", "kind", "spec"}:
        return "the Rekor entry body is not a hashedrekord entry"
    if doc["apiVersion"] != "0.0.1" or doc["kind"] != "hashedrekord":
        return "the Rekor entry is not hashedrekord v0.0.1"
    spec = doc["spec"]
    if not isinstance(spec, dict) or set(spec) != {"data", "signature"}:
        return "the Rekor entry spec has unexpected fields"
    data, sig = spec["data"], spec["signature"]
    if not isinstance(data, dict) or set(data) != {"hash"}:
        return "the Rekor entry data has unexpected fields"
    h = data["hash"]
    if not isinstance(h, dict) or set(h) != {"algorithm", "value"} or h["algorithm"] != "sha256":
        return "the Rekor entry hash is not sha256"
    if not isinstance(sig, dict) or set(sig) != {"content", "publicKey"}:
        return "the Rekor entry signature has unexpected fields"
    pk = sig["publicKey"]
    if not isinstance(pk, dict) or set(pk) != {"content"}:
        return "the Rekor entry public key has unexpected fields"
    sig_raw, pem = _b64(sig["content"]), _b64(pk["content"])
    if sig_raw is None or pem is None or not isinstance(h["value"], str):
        return "the Rekor entry signature or key is not base64"
    return h["value"], sig_raw, pem


def verify_rekor_anchor(
    anchor: Any,
    subject: bytes | None = None,
    *,
    rekor_public_key_pem: str | bytes | None = None,
    device_public_key_b64: str | None = None,
    pinned_device_public_key_b64: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify a ``rekor_hashedrekord_v1`` anchor offline. Never raises.

    ``subject`` is the 32 bytes the anchor must commit to. When None, it is
    the device-signed bytes of ``anchor["checkpoint"]``, and that checkpoint's
    own Ed25519 signature must verify with its ``public_key_b64``.

    The device key the binding must be signed by is
    ``pinned_device_public_key_b64`` when given, else
    ``device_public_key_b64``, else the checkpoint's ``public_key_b64``. When
    a pinned key is given, the checkpoint's key must equal it too.

    ``rekor_public_key_pem`` defaults to :data:`REKOR_PUBLIC_GOOD_PEM`.
    Returns ``(ok, problems)``; ``ok`` is True only when every check passes.
    """
    try:
        return _verify_rekor_anchor(anchor, subject, rekor_public_key_pem,
                                    device_public_key_b64, pinned_device_public_key_b64)
    except Exception as exc:  # noqa: BLE001 - verifier never raises
        return False, [f"the Rekor anchor could not be checked ({type(exc).__name__})"]


def _verify_rekor_anchor(anchor, subject, rekor_pem, device_key_b64, pinned_b64):
    if not isinstance(anchor, dict):
        return False, ["the Rekor anchor is not an object"]
    if anchor.get("type") != ANCHOR_TYPE:
        return False, [f"the anchor is not of type {ANCHOR_TYPE}"]
    problems: list[str] = []
    checkpoint = anchor.get("checkpoint")
    cp_device_id = None
    if subject is None:
        if not isinstance(checkpoint, dict):
            return False, ["the Rekor anchor has no checkpoint"]
        cp_key = checkpoint.get("public_key_b64")
        cp_device_id = checkpoint.get("device_id")
        if not isinstance(cp_key, str) or not isinstance(cp_device_id, str):
            return False, ["the anchored checkpoint names no device key/device_id"]
        try:
            subject = anchored_bytes(checkpoint)
        except Exception:  # noqa: BLE001
            return False, ["the anchored checkpoint cannot be hashed"]
        if not DeviceKey.verify(cp_key, subject, checkpoint.get("sig", "")):
            problems.append("the anchored checkpoint's device signature does not verify")
        if pinned_b64 is not None and cp_key != pinned_b64:
            problems.append("the anchored checkpoint is signed by a key other than the pinned one")
        if device_key_b64 is not None and cp_key != device_key_b64:
            problems.append("the anchored checkpoint is signed by a different device key")
        device_key_b64 = device_key_b64 or cp_key
    if not isinstance(subject, (bytes, bytearray)) or len(subject) != 32:
        return False, ["the anchored value is not 32 bytes"]
    signer = pinned_b64 if pinned_b64 is not None else device_key_b64
    if signer is None:
        return False, ["no device key to check the anchor key binding against"]

    rekor = anchor.get("rekor")
    problems += verify_rekor_log_entry(
        rekor, rekor_pem if rekor_pem is not None else REKOR_PUBLIC_GOOD_PEM)
    if not isinstance(rekor, dict) or not isinstance(rekor.get("body"), str):
        return False, problems or ["the anchor has no Rekor entry body"]

    parsed = _parse_body(rekor["body"])
    if isinstance(parsed, str):
        return False, [*problems, parsed]
    hash_hex, sig, pem = parsed
    if hash_hex != hashlib.sha256(bytes(subject)).hexdigest():
        problems.append("the Rekor entry's hash is not sha256 of the anchored bytes")
    entry_key = _ec_p256_from_pem(pem)
    if entry_key is None:
        return False, [*problems, "the Rekor entry key is not an ECDSA P-256 public key"]
    if not _ecdsa_ok(entry_key, sig, bytes(subject)):
        problems.append("the Rekor entry signature does not verify over the anchored bytes")
    why = verify_binding(anchor.get("binding"), anchor_spki_der=_spki_der(entry_key),
                         device_public_key_b64=signer, device_id=cp_device_id)
    if why:
        problems.append(why)
    return not problems, problems

"""Signed policy (``coriqo.policy.v1``): is the mandate in hand the one Coriqo signed?

Coriqo sends three headers with a mandate: the SHA-256 of the RFC 8785 form of
the response body (without ``served_at``), a signature over that hash and the
agent id, and the id of the signing key. This module recomputes the hash,
verifies the signature and pins the public key on first use in
``policy_key_pins.json``, beside the device key.

The rules:

* A server that never sent the headers changes nothing.
* A pinned ``key_id`` is never replaced. A different key offered under it is
  written to the pin file as a change and not accepted.
* Once a valid signature has been seen for a server, a missing or bad one is a
  ``problem``: the gate then refuses calls that move an asset. The payment and
  asset limits of the last verified policy still count, so stripping them from
  an unsigned answer lifts nothing. An agent with no verified policy on record
  is treated as limited.

No method here raises into a refresh.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonicalize

__all__ = [
    "CONTRACT",
    "PINS_FILENAME",
    "PolicyCheck",
    "PolicyVerifier",
    "SignedPolicy",
    "policy_sha256",
    "signed_message",
    "verify_signature",
]

log = logging.getLogger(__name__)

CONTRACT = "coriqo.policy.v1"
PINS_FILENAME = "policy_key_pins.json"

_SHA_HEADER = "x-coriqo-policy-sha256"
_SIGNATURE_HEADER = "x-coriqo-policy-signature"
_KEY_HEADER = "x-coriqo-policy-key"

#: A key that could not settle a signature is not asked for again within this.
_KEY_REFETCH_S = 60.0

KeyFetcher = Callable[[], Awaitable[Sequence[Mapping[str, Any]]]]


@dataclass(frozen=True, slots=True)
class PolicyCheck:
    """What was found out about one mandate response."""

    #: Hash recomputed from the body, or ``None`` when no headers came.
    sha256: str | None = None
    #: The server's hash header matched the body.
    served: bool = False
    verified: bool = False
    #: Set when calls that move an asset must be refused.
    problem: str | None = None
    #: Limits of the last verified policy, held while ``problem`` is set.
    held_payments: bool = False
    held_assets: bool = False
    #: The signing key could not be fetched, so the signature is not judged yet.
    undecided: bool = False


class SignedPolicy(dict):
    """A mandate body that carries what was verified about it."""

    def __init__(
        self,
        body: Mapping[str, Any],
        check: PolicyCheck,
        acknowledge: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        super().__init__(body)
        self.policy_check = check
        self.acknowledge = acknowledge


def policy_sha256(body: Mapping[str, Any]) -> str:
    material = {k: v for k, v in body.items() if k != "served_at"}
    return hashlib.sha256(canonicalize(material)).hexdigest()


def signed_message(agent_id: str, sha256: str) -> bytes:
    return canonicalize({"v": CONTRACT, "agent_id": agent_id, "sha256": sha256})


def verify_signature(algorithm: str, public_key_pem: str, signature_b64: str, message: bytes) -> bool:
    """``ed25519`` (raw) or ``es256`` (DER ECDSA SHA-256). False on anything else."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        signature = base64.b64decode(signature_b64, validate=True)
        if algorithm == "ed25519" and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
        elif algorithm == "es256" and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        else:
            return False
    except Exception:  # noqa: BLE001 - any failure to verify is "not verified"
        return False
    return True


def _limits(body: Mapping[str, Any]) -> dict[str, bool]:
    payments = any(
        body.get(k) is not None
        for k in ("max_transaction_usd", "max_transaction_usd_per_day")
    )
    scope = body.get("asset_scope")
    scoped = isinstance(scope, Mapping) and any(
        scope.get(k) is not None for k in ("asset_classes", "venues")
    )
    return {"payments": payments, "assets": payments or scoped}


class PolicyVerifier:
    """Checks mandate responses from one server and tenant (``scope``)."""

    def __init__(
        self,
        path: Path | str,
        scope: str,
        fetch_keys: KeyFetcher,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._path = Path(path)
        self._scope = scope
        self._fetch_keys = fetch_keys
        self._clock = clock
        self._asked: dict[str, float] = {}
        #: Set while the pin file cannot be written, so the process still pins.
        self._unsaved: dict[str, Any] | None = None
        #: Key ids whose last fetch failed.
        self._unfetched: set[str] = set()
        #: Agents checked at once share one key fetch.
        self._fetching = asyncio.Lock()

    # -- the pin file ------------------------------------------------------

    def _load(self) -> tuple[dict[str, Any], bool]:
        """``(document, readable)``. A file that exists and cannot be read is
        left alone: overwriting it would silently pin again."""
        if self._unsaved is not None:
            return self._unsaved, True
        try:
            raw = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}, True
        except (OSError, UnicodeError):
            return {}, False
        try:
            doc = json.loads(raw)
        except ValueError:
            return {}, False
        return (doc, True) if isinstance(doc, dict) else ({}, False)

    def _save(self, doc: dict[str, Any]) -> None:
        tmp = self._path.with_name(f"{self._path.name}.{uuid.uuid4().hex}.tmp")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self._path)
            self._unsaved = None
        except OSError as exc:
            self._unsaved = doc
            with contextlib.suppress(OSError):
                tmp.unlink()
            log.warning("coriqo: could not save the policy key pins to %s: %s", self._path, exc)

    # -- checking ----------------------------------------------------------

    async def check(
        self, agent_id: str, body: Mapping[str, Any], headers: Mapping[str, str]
    ) -> PolicyCheck:
        try:
            return await self._check(agent_id, body, headers)
        except Exception:  # noqa: BLE001 - a check never breaks a refresh
            log.exception("coriqo: could not check the policy signature")
            return PolicyCheck(problem="the policy signature could not be checked")

    async def _check(
        self, agent_id: str, body: Mapping[str, Any], headers: Mapping[str, str]
    ) -> PolicyCheck:
        claimed = headers.get(_SHA_HEADER)
        signature = headers.get(_SIGNATURE_HEADER)
        algorithm, _, key_id = (headers.get(_KEY_HEADER) or "").partition(";")
        sent = bool(claimed or signature or key_id)

        doc, readable = self._load()
        entry = doc.get(self._scope) or {}
        seen = bool(entry.get("keys")) or not readable
        if not sent and not seen:
            return PolicyCheck()

        sha = None
        if sent:
            try:
                sha = policy_sha256(body)
            except (ValueError, OverflowError) as exc:
                log.warning("coriqo: could not hash the policy for agent %s: %s", agent_id, exc)
        served = sha is not None and sha == claimed
        problem = None
        verified = False
        if not readable:
            problem = f"the policy key pin file {self._path} cannot be read"
        elif not sent:
            problem = "the server stopped signing the policy"
        elif not (served and signature and key_id):
            problem = "the policy signature is missing or does not cover this body"
        elif str(body.get("agent_id") or agent_id).lower() != agent_id.lower():
            problem = "the policy is for another agent"
        else:
            message = signed_message(str(body.get("agent_id") or agent_id), sha)
            verified = await self._verify(algorithm, key_id, signature, message)
            if not verified:
                problem = f"the signature by key {key_id!r} did not verify"

        doc, readable = self._load()  # _verify may have pinned a key
        entry = doc.setdefault(self._scope, {})
        if verified:
            limits = _limits(body)
            if entry.setdefault("limits", {}).get(agent_id) != limits:
                entry["limits"][agent_id] = limits
                self._save(doc)
        if not seen or verified:
            problem = None  # nothing was ever verified here: behave as before
        if problem:
            log.warning("coriqo: policy not verified for agent %s: %s", agent_id, problem)
        # Nothing on record for this agent: its real limits are unknown, so held.
        unknown = {"payments": True, "assets": True}
        held = entry.get("limits", {}).get(agent_id, unknown) if problem else {}
        return PolicyCheck(
            sha256=sha,
            served=served,
            verified=verified,
            problem=problem,
            held_payments=bool(held.get("payments")),
            held_assets=bool(held.get("assets")),
            undecided=not verified and key_id in self._unfetched,
        )

    def _pin(self, key_id: str) -> Mapping[str, Any] | None:
        doc, _ = self._load()
        return (doc.get(self._scope) or {}).get("keys", {}).get(key_id)

    async def _verify(self, algorithm: str, key_id: str, signature: str, message: bytes) -> bool:
        def by_pin() -> bool:
            pin = self._pin(key_id)
            return bool(pin) and pin["algorithm"] == algorithm and verify_signature(
                algorithm, pin["public_key_pem"], signature, message
            )

        if by_pin():
            return True
        async with self._fetching:
            # Another agent's check may have pinned the key while this one waited.
            return by_pin() or await self._verify_offered(algorithm, key_id, signature, message)

    async def _verify_offered(
        self, algorithm: str, key_id: str, signature: str, message: bytes
    ) -> bool:
        pin = self._pin(key_id)
        offered = await self._offered(key_id)
        if offered is None:
            return False
        offered_algorithm = str(offered.get("algorithm"))
        pem = str(offered.get("public_key_pem"))
        if pin:
            if (offered_algorithm, pem) != (pin["algorithm"], pin["public_key_pem"]):
                self._record_change(key_id, "different_key_refused", offered_algorithm, pem)
            return False
        if offered_algorithm != algorithm or not verify_signature(algorithm, pem, signature, message):
            return False
        doc, _ = self._load()
        keys = doc.setdefault(self._scope, {}).setdefault("keys", {})
        if keys:
            self._record_change(key_id, "new_key_pinned", algorithm, pem)
            doc, _ = self._load()
            keys = doc[self._scope]["keys"]
        keys[key_id] = {"algorithm": algorithm, "public_key_pem": pem, "first_seen": _now()}
        self._save(doc)
        self._asked.pop(key_id, None)  # settled: a later mismatch may look at once
        return True

    async def _offered(self, key_id: str) -> Mapping[str, Any] | None:
        now = self._clock()
        last = self._asked.get(key_id)
        if last is not None and now - last < _KEY_REFETCH_S:
            return None
        self._asked[key_id] = now
        try:
            keys = await self._fetch_keys()
            self._unfetched.discard(key_id)
            return next((k for k in keys if k.get("key_id") == key_id), None)
        except Exception as exc:  # noqa: BLE001 - an older server has no key route
            self._unfetched.add(key_id)
            log.warning("coriqo: could not fetch the policy signing keys: %s", exc)
            return None

    def _record_change(self, key_id: str, event: str, algorithm: str, pem: str) -> None:
        doc, readable = self._load()
        if not readable:
            return
        changes = doc.setdefault(self._scope, {}).setdefault("changes", [])
        fingerprint = hashlib.sha256(pem.encode("utf-8")).hexdigest()
        if any(c.get("key_id") == key_id and c.get("sha256") == fingerprint for c in changes):
            return
        log.warning("coriqo: policy signing key change (%s) for key_id %r", event, key_id)
        changes.append({
            "at": _now(), "event": event, "key_id": key_id,
            "algorithm": algorithm, "sha256": fingerprint,
        })
        self._save(doc)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()

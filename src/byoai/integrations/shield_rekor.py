"""Anchor Shield's signed seal-chain checkpoints in a Rekor transparency log.

Recording never waits on this. :meth:`RekorAnchorer.offer` only remembers the
newest signed checkpoint; a background thread submits it at most once a day,
only when the chain has grown since the last anchor, and retries failures with
backoff. What goes to the log is ``sha256`` of the 32 bytes the device signed,
an ECDSA P-256 signature over them by the device's anchor key, and that
anchor public key. No entry content, host, app, count or height.

Settings (read by :func:`rekor_url_from_env`):

* ``BYOAI_SHIELD_REKOR``: ``off`` (or ``0``, ``false``, ``no``) turns anchoring off.
* ``BYOAI_SHIELD_REKOR_URL``: the Rekor instance, default ``https://rekor.sigstore.dev``.

Anchors and the queue live in ``<seal file stem>.rekor.json`` next to the seal
file (``sealchain.rekor.json``). Format and verification: ``docs/seal-format.md`` §10.4.
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from byoai._version import USER_AGENT
from byoai.recorder.keys import DeviceKey
from byoai.recorder.rekor_anchor import (
    AnchorKey,
    anchored_bytes,
    build_hashedrekord_request,
    load_or_create_anchor_key,
    make_anchor,
    make_binding,
)

DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"
ANCHOR_EVERY_S = 24 * 3600
BACKOFF_BASE_S = 60
BACKOFF_MAX_S = 6 * 3600


def rekor_url_from_env(env: Mapping[str, str] | None = None) -> str | None:
    """The Rekor URL to anchor to, or None when anchoring is turned off."""
    src: Mapping[str, str] = os.environ if env is None else env
    if (src.get("BYOAI_SHIELD_REKOR") or "").strip().lower() in ("off", "0", "false", "no"):
        return None
    url = (src.get("BYOAI_SHIELD_REKOR_URL") or "").strip() or DEFAULT_REKOR_URL
    return url.rstrip("/")


class RekorError(RuntimeError):
    def __init__(self, message: str, *, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.retry_after = retry_after  # seconds the log asked us to wait, 0 when it didn't


def _retry_after(resp: Any) -> float:
    try:
        return min(max(float(resp.headers.get("retry-after", "")), 0.0), ANCHOR_EVERY_S)
    except ValueError:  # absent, or a date: our own backoff is enough
        return 0.0


class RekorClient:
    """``POST /api/v1/log/entries`` for one hashedrekord entry."""

    def __init__(self, url: str, *, timeout: float = 20.0, transport: Any = None) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.transport = transport

    def submit(self, request: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """Add ``request`` to the log. When the log already holds this entry
        (409 Conflict), fetch the existing one from the ``Location`` the log
        names and return it, after checking it is ours: the same hash and the
        same anchor public key as ``request``."""
        import httpx

        with httpx.Client(timeout=self.timeout, transport=self.transport,
                          headers={"User-Agent": USER_AGENT}) as client:
            resp = client.post(f"{self.url}/api/v1/log/entries", json=request)
            if resp.status_code == 409:
                return self._existing(client, resp, request)
        if resp.status_code != 201:
            raise RekorError(f"Rekor answered {resp.status_code}", retry_after=_retry_after(resp))
        return _one_entry(resp)

    def _existing(self, client: Any, resp: Any,
                  request: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        location = resp.headers.get("location") or ""
        uuid = location.rstrip("/").rsplit("/", 1)[-1]
        if not uuid or not all(c in "0123456789abcdef" for c in uuid) or len(uuid) > 128:
            raise RekorError("Rekor answered 409 without a usable entry location")
        got = client.get(f"{self.url}/api/v1/log/entries/{uuid}")
        if got.status_code != 200:
            raise RekorError(f"Rekor answered {got.status_code} for the existing entry")
        got_uuid, entry = _one_entry(got)
        if got_uuid != uuid:
            raise RekorError("Rekor returned a different entry than the one it named")
        if not _same_entry(entry.get("body"), request):
            raise RekorError("the existing Rekor entry is not this anchor's entry")
        return got_uuid, entry


def _one_entry(resp: Any) -> tuple[str, dict[str, Any]]:
    try:
        doc = resp.json()
    except ValueError as exc:
        raise RekorError("Rekor answered with something that is not JSON") from exc
    if not isinstance(doc, dict) or len(doc) != 1:
        raise RekorError("Rekor answered with an unexpected shape")
    uuid, entry = next(iter(doc.items()))
    if not isinstance(uuid, str) or not isinstance(entry, dict):
        raise RekorError("Rekor answered with an unexpected shape")
    return uuid, entry


def _same_entry(body_b64: Any, request: dict[str, Any]) -> bool:
    """True when the log entry ``body_b64`` has the hash and anchor key of
    ``request`` (the signature may differ: ECDSA signatures are randomised)."""
    import base64
    import binascii

    if not isinstance(body_b64, str):
        return False
    try:
        body = json.loads(base64.b64decode(body_b64, validate=True))
        spec, want = body["spec"], request["spec"]
        return (body.get("kind") == "hashedrekord"
                and spec["data"]["hash"] == want["data"]["hash"]
                and spec["signature"]["publicKey"]["content"]
                == want["signature"]["publicKey"]["content"])
    except (ValueError, binascii.Error, KeyError, TypeError, AttributeError):
        return False


def _write_private(path: Path, text: str) -> None:
    from byoai.recorder.keys import atomic_write_bytes

    atomic_write_bytes(path, text.encode("utf-8"), mode=0o600, prefix=".rekor-")


class RekorAnchorer:
    """Queue, gate and submit checkpoints; store what the log returns."""

    def __init__(self, *, device_key: DeviceKey, key_dir: Path, state_path: Path,
                 client: RekorClient, clock: Callable[[], float] = time.time,
                 background: bool = True, rand: Callable[[], float] = random.random) -> None:
        self.rand = rand
        self.device_key = device_key
        self.key_dir = Path(key_dir)
        self.state_path = Path(state_path)
        self.client = client
        self.clock = clock
        self.background = background
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self.state = self._load()

    # -- state ------------------------------------------------------------
    def _load(self) -> dict[str, Any]:
        blank = {"format": 1, "bindings": [], "anchors": [], "pending": None,
                 "attempts": 0, "next_try_at": 0, "last_anchored_at": 0,
                 "last_anchored_height": 0, "last_error": None}
        try:
            doc = json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            return blank
        if not isinstance(doc, dict):
            return blank
        out = {**blank, **doc}
        for key in ("bindings", "anchors"):
            if not isinstance(out[key], list):
                out[key] = []
        for key in ("attempts", "next_try_at", "last_anchored_at", "last_anchored_height"):
            if not isinstance(out[key], (int, float)) or isinstance(out[key], bool):
                out[key] = 0
        if not isinstance(out["pending"], dict):
            out["pending"] = None
        return out

    def _save(self) -> None:
        _write_private(self.state_path, json.dumps(self.state, indent=1, sort_keys=True))

    @property
    def anchors(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.state["anchors"])

    # -- queue ------------------------------------------------------------
    def offer(self, checkpoint: dict[str, Any]) -> None:
        """Remember ``checkpoint`` as the one to anchor next. Cheap; no network."""
        with self._lock:
            height = checkpoint.get("height")
            if not isinstance(height, int) or height <= self.state["last_anchored_height"]:
                return
            pending = self.state["pending"]
            if pending and pending.get("height", 0) > height:
                return
            self.state["pending"] = dict(checkpoint)
            self._save()
        if self.background:
            self._ensure_thread()
            self._wake.set()

    def due(self, now: float | None = None) -> bool:
        now = self.clock() if now is None else now
        with self._lock:
            s = self.state
            return bool(s["pending"]) and now >= s["next_try_at"] and (
                now - s["last_anchored_at"] >= ANCHOR_EVERY_S)

    def _binding_for(self, key: AnchorKey) -> dict[str, Any]:
        for b in self.state["bindings"]:
            if (b.get("anchor_spki_sha256") == key.spki_sha256
                    and b.get("device_public_key_b64") == self.device_key.public_key_b64):
                return b
        b = make_binding(self.device_key, key)
        self.state["bindings"].append(b)   # old bindings stay for old anchors
        return b

    def run_once(self, now: float | None = None) -> dict[str, Any] | None:
        """Submit the pending checkpoint if it is due. Returns the stored anchor."""
        now = self.clock() if now is None else now
        with self._lock:
            if not self.due(now):
                return None
            cp = dict(self.state["pending"])
            key = load_or_create_anchor_key(self.key_dir)
            binding = self._binding_for(key)
            request = build_hashedrekord_request(key, anchored_bytes(cp))
        try:
            uuid, entry = self.client.submit(request)
        except Exception as exc:  # noqa: BLE001 - any failure is retried later
            with self._lock:
                self.state["attempts"] += 1
                delay = min(BACKOFF_BASE_S * 2 ** (self.state["attempts"] - 1), BACKOFF_MAX_S)
                # Spread out: when the public log comes back, not every computer asks at once.
                delay = max(delay, getattr(exc, "retry_after", 0.0)) * (1 + self.rand() / 2)
                self.state["next_try_at"] = now + delay
                self.state["last_error"] = f"{type(exc).__name__}: {exc}"[:200]
                self._save()
            return None
        anchor = make_anchor(cp, binding, uuid, entry)
        with self._lock:
            self.state["anchors"].append(anchor)
            self.state["last_anchored_at"] = now
            self.state["last_anchored_height"] = cp["height"]
            pending = self.state["pending"]
            if pending and pending.get("height", 0) <= cp["height"]:
                self.state["pending"] = None
            self.state.update(attempts=0, next_try_at=0, last_error=None)
            self._save()
        return anchor

    # -- background -------------------------------------------------------
    def _ensure_thread(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._loop, name="shield-rekor",
                                            daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        while True:
            try:
                self.run_once()
            except Exception:  # noqa: BLE001 - never take the process down
                pass
            self._wake.wait(timeout=300)
            self._wake.clear()

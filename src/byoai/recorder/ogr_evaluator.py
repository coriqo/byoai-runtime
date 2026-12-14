"""The OpenGuardrails evaluator for the request risk check (RS-3).

Checked on 2026-12-13 against the published OpenGuardrails runtime API (``POST {base}/v1/evaluate``, one
GuardEvent in, one Verdict out, ``Authorization: Bearer ogr_<key>``). What this adapter relies on:

* The event is closed: eight required fields and nothing else the runtime does not list. ``payload`` is the
  provider request body, untouched except for local masking when Settings says ``redacted``.
* The verdict has ``decision`` (``allow`` or ``block``, nothing else) and ``findings[]``. There is no
  verdict-level score: the risk score here is the highest finding ``score`` that is not ``fp`` or
  ``whitelisted``. A ``block`` decision counts as at least the block threshold.
* ``unjudged`` lists payload paths the runtime could not judge. A 200 does not mean "judged". Unless a
  finding already reaches the block threshold, an unjudged path makes the check *not evaluated*, so the
  agent's posture decides (``fail_closed`` refuses, ``fail_open`` flags). A request is never called clean
  on a partial look.
* ``429``, ``5xx``, a timeout or a network error follow the posture too. ``400``, ``401``, ``402`` and ``413``
  are configuration problems and are recorded with the status so an admin can find them.

What this adapter does not do: apply ``modifications.spans`` (proposed redactions) or ``continuation``
rendering; read ``step/response`` (response scoring is later); send ``sources`` (draft). Nothing is retried:
the runtime records every accepted event and has no de-duplication, and the request is waiting.

Etiquette toward the service (it is the customer's own, and still not ours to overwhelm): one shared client
with a connection cap, at most :data:`MAX_IN_FLIGHT` calls at once (the rest are *not evaluated*, not
queued), and a circuit breaker that stops calling for :data:`BREAKER_OPEN_S` seconds after
:data:`BREAKER_FAILURES` failures in a row. No redirects are followed. The address must be ``https``.

The key is never in Settings. Settings holds a secret *name*; the host holds the secret in the environment
variable ``CORIQO_SECRET_<NAME>`` (the name upper-cased, every character outside A-Z and 0-9 replaced by ``_``)
and the address it may be sent to in ``CORIQO_SECRET_<NAME>_ENDPOINT`` (one or more ``https://host[:port]``
origins, comma separated). Settings is edited in Coriqo, so it cannot be what decides where a host's key goes:
without the second variable, or with an address that is not listed, nothing is sent.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import metadata
from typing import Any
from urllib.parse import urlsplit

import httpx

from .redact import _luhn_valid, redact_free_text

log = logging.getLogger("byoai.recorder.ogr")

__all__ = ["MAX_IN_FLIGHT", "OgrClient", "OgrOutcome", "OgrRequest", "secret_env_name"]

MAX_IN_FLIGHT = 16
BREAKER_FAILURES = 5
BREAKER_OPEN_S = 30.0
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_VERDICT_BYTES = 1024 * 1024
MAX_FINDINGS = 200
PROTOCOLS = ("openai.chat", "openai.responses", "anthropic.messages")
_STEP_ID_MAX = 128


@dataclass(frozen=True, slots=True)
class OgrRequest:
    endpoint: str
    credential_ref: str
    send_full: bool
    timeout_ms: int
    block_threshold: float
    trace_id: str
    agent_id: str
    protocol: str
    body: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class OgrOutcome:
    """``status`` is evaluated | timeout | error. ``reason`` is set unless evaluated, one short sentence."""

    status: str
    score: float | None
    categories: tuple[str, ...]
    reason: str | None = None
    version: str | None = None


def secret_env_name(ref: str) -> str:
    return "CORIQO_SECRET_" + re.sub(r"[^A-Z0-9]", "_", ref.upper())


def _origin_allowed(url: str, listed: str) -> bool:
    try:
        parts = urlsplit(url)
        want = (parts.scheme, (parts.hostname or "").lower(), parts.port or 443)
    except ValueError:
        return False
    for item in listed.split(","):
        try:
            o = urlsplit(item.strip())
            if (o.scheme, (o.hostname or "").lower(), o.port or 443) == want and o.scheme == "https":
                return True
        except ValueError:
            continue
    return False


class _TooBig(Exception):
    pass


class _Slow(Exception):
    pass


class _TooDeep(Exception):
    """The request nests deeper than the masking walk reads."""


def _integration() -> str:
    try:
        return f"coriqo-byoai/{metadata.version('byoai-runtime')}"[:128]
    except metadata.PackageNotFoundError:
        return "coriqo-byoai/unknown"


_SPACED_CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def _mask_text(text: str) -> str:
    """The host's redaction, plus card numbers written with spaces or dashes, which it does not read."""
    text = _SPACED_CARD.sub(
        lambda m: "[REDACTED:credit_card]" if _luhn_valid(re.sub(r"\D", "", m.group(0))) else m.group(0), text)
    return redact_free_text(text)


def _mask(value: Any, depth: int = 0) -> Any:
    """``value`` with every string leaf, and every integer that is a card number, masked. Structure and keys are kept."""
    if depth > 64:
        raise _TooDeep
    if isinstance(value, str):
        return _mask_text(value)
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e19:
        # 4111111111111111.0 is the same card number as a float (NaN and infinity are not integral).
        value, was_float = int(value), True
    else:
        was_float = False
    if isinstance(value, int) and not isinstance(value, bool):
        # A card number sent as a JSON number (a tool input, say) has no string to scan.
        digits = str(abs(value))
        if was_float:
            return "[REDACTED:credit_card]" if 13 <= len(digits) <= 19 and _luhn_valid(digits) else float(value)
        return "[REDACTED:credit_card]" if 13 <= len(digits) <= 19 and _luhn_valid(digits) else value
    if isinstance(value, list):
        return [_mask(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _mask(v, depth + 1) for k, v in value.items()}
    return value


class OgrClient:
    """Calls one OpenGuardrails runtime. One per process, shared by every request and agent."""

    def __init__(self, client: httpx.Client | None = None, *, clock: Any = time.monotonic) -> None:
        self._client = client
        self._clock = clock
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_IN_FLIGHT)
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def _http(self) -> httpx.Client:
        with self._lock:
            if self._client is None:
                self._client = httpx.Client(
                    follow_redirects=False,
                    limits=httpx.Limits(max_connections=32, max_keepalive_connections=16))
            return self._client

    # -- breaker, per address ------------------------------------------------------------------------

    def _is_open(self, host: str) -> bool:
        with self._lock:
            until = self._open_until.get(host)
            if until is None:
                return False
            if self._clock() >= until:
                del self._open_until[host]
                self._failures[host] = BREAKER_FAILURES - 1  # one probe; a second failure reopens at once
                return False
            return True

    def _note(self, host: str, ok: bool) -> None:
        with self._lock:
            if ok:
                self._failures.pop(host, None)
                return
            n = self._failures.get(host, 0) + 1
            self._failures[host] = n
            if n >= BREAKER_FAILURES:
                self._open_until[host] = self._clock() + BREAKER_OPEN_S

    # -- one call ------------------------------------------------------------------------------------

    def evaluate(self, req: OgrRequest) -> OgrOutcome:
        """Never raises."""
        try:
            return self._evaluate(req)
        except Exception:  # noqa: BLE001 - a check must never break the request it is checking
            log.exception("coriqo: the OpenGuardrails check failed")
            return OgrOutcome("error", None, (), "the OpenGuardrails check raised an error")

    def _evaluate(self, req: OgrRequest) -> OgrOutcome:
        url, host = _endpoint(req.endpoint)
        if url is None:
            return OgrOutcome("error", None, (), "the OpenGuardrails address in Settings is missing or not https")
        if not req.credential_ref:
            return OgrOutcome("error", None, (), "no secret name is set for OpenGuardrails in Settings")
        key = os.environ.get(secret_env_name(req.credential_ref), "").strip()
        if not key:
            return OgrOutcome("error", None, (), "the OpenGuardrails secret is not set on this host")
        if req.protocol not in PROTOCOLS or len(req.trace_id) > _STEP_ID_MAX:
            return OgrOutcome("error", None, (), "this request cannot be sent to OpenGuardrails")
        allowed = os.environ.get(secret_env_name(req.credential_ref) + "_ENDPOINT", "").strip()
        if not _origin_allowed(url, allowed):
            return OgrOutcome("error", None, (), "this host does not allow its OpenGuardrails secret to go to that address")
        try:
            payload = dict(req.body) if req.send_full else _mask(dict(req.body))
        except _TooDeep:
            return OgrOutcome("error", None, (), "the request is nested too deeply to mask and check")
        event = {
            "kind": "step/request",
            "step_id": req.trace_id,
            "agent_id": req.agent_id[:128],
            "agent_type": "",
            "agent_workspace": "",
            "agent_user": "",
            "llm_protocol": req.protocol,
            "payload": payload,
            "integration": _integration(),
        }
        data = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
        if len(data) > MAX_EVENT_BYTES:
            return OgrOutcome("error", None, (), "the request is larger than this host sends to OpenGuardrails")
        if self._is_open(host):
            return OgrOutcome("error", None, (), "OpenGuardrails failed repeatedly; paused for 30 seconds")
        if not self._slots.acquire(blocking=False):
            return OgrOutcome("error", None, (), "too many OpenGuardrails checks are already running")
        try:
            return self._post(req, url, host, key, data)
        finally:
            self._slots.release()

    def _read_capped(self, resp: httpx.Response, started: float, seconds: float) -> bytes:
        """The body, read in chunks and abandoned once it passes the size cap or the overall time limit."""
        declared = resp.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_VERDICT_BYTES:
            raise _TooBig
        chunks, size = [], 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > MAX_VERDICT_BYTES:
                raise _TooBig
            if self._clock() - started > seconds:
                raise _Slow
            chunks.append(chunk)
        return b"".join(chunks)

    def _post(self, req: OgrRequest, url: str, host: str, key: str, data: bytes) -> OgrOutcome:
        seconds = req.timeout_ms / 1000
        started = self._clock()
        try:
            with self._http().stream(
                    "POST", url, content=data, timeout=httpx.Timeout(seconds),
                    headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}) as resp:
                code, body = resp.status_code, b""
                if code == 200:
                    body = self._read_capped(resp, started, seconds)
        except _TooBig:
            self._note(host, False)
            return OgrOutcome("error", None, (), "OpenGuardrails sent an answer larger than this host reads")
        except (httpx.TimeoutException, _Slow):
            self._note(host, False)
            return OgrOutcome("timeout", None, (), f"OpenGuardrails did not answer within {req.timeout_ms} ms")
        except httpx.HTTPError:
            self._note(host, False)
            return OgrOutcome("error", None, (), "OpenGuardrails could not be reached")
        if self._clock() - started > seconds:
            self._note(host, False)
            return OgrOutcome("timeout", None, (), f"OpenGuardrails did not answer within {req.timeout_ms} ms")
        if code == 429 or code >= 500:
            self._note(host, False)
            return OgrOutcome("error", None, (), f"OpenGuardrails answered {code}")
        if code != 200:
            # A request or key problem: the same call would fail again, so it is not a breaker failure.
            return OgrOutcome("error", None, (), f"OpenGuardrails refused the check ({code}); see Settings")
        self._note(host, True)
        return _read_verdict(body, req.block_threshold)


def _endpoint(raw: str) -> tuple[str | None, str]:
    try:
        parts = urlsplit((raw or "").strip())
        host = parts.hostname
    except ValueError:
        return None, ""
    if parts.scheme != "https" or not host or parts.username or parts.password or parts.query:
        return None, ""
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}/v1/evaluate", f"{host}:{parts.port or 443}"


def _read_verdict(body: bytes, block_threshold: float) -> OgrOutcome:
    try:
        verdict = json.loads(body)
    except (ValueError, RecursionError):
        return OgrOutcome("error", None, (), "OpenGuardrails sent an answer this host cannot read")
    if not isinstance(verdict, dict) or verdict.get("decision") not in ("allow", "block"):
        return OgrOutcome("error", None, (), "OpenGuardrails sent an answer this host cannot read")
    score, labels = 0.0, set()
    findings = verdict.get("findings")
    for finding in (findings if isinstance(findings, list) else [])[:MAX_FINDINGS]:
        if not isinstance(finding, dict) or finding.get("fp") is True or finding.get("whitelisted") is True:
            continue
        value, category = finding.get("score"), finding.get("category")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            continue
        score = max(score, float(value))
        if isinstance(category, str) and 0 < len(category) <= 64:
            labels.add(category)
    if verdict.get("decision") == "block":
        score = max(score, block_threshold)
    provider = verdict.get("provider")
    version = provider[:64] if isinstance(provider, str) and provider else None
    unjudged = verdict.get("unjudged")
    if isinstance(unjudged, list) and unjudged and score < block_threshold:
        return OgrOutcome("error", None, tuple(sorted(labels))[:16],
                          f"OpenGuardrails could not judge {len(unjudged)} part(s) of the request", version)
    return OgrOutcome("evaluated", round(score, 4), tuple(sorted(labels))[:16], None, version)

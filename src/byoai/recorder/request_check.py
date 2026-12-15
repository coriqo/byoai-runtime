"""The request risk check: score a model request before it leaves this host (RS-2 observe, RS-5 enforce).

Coriqo's Settings → Request risk checks hands each agent host a policy in the mandate snapshot
(``request_risk_policy``). This module reads it, scores the request with the built-in rules, and writes the
result down as a verdict with ``stage: "request"``. In ``observe`` nothing here refuses or changes a
request, so thresholds can be tuned on real traffic first; ``enforce`` may refuse (below).

Observe and enforce
-------------------
``observe`` scores and records; the request always goes on. ``enforce`` applies the decision table:

* a score at or above the block threshold refuses the request, or flags it when the policy says
  ``action_above_block: review``;
* a request that could not be scored follows the agent's posture: refused under ``fail_closed``, flagged
  (and forwarded) under ``fail_open``;
* everything else goes on.

A refusal is the provider's own error shape (:func:`denial_response`) with one fixed sentence and the trace
id. It carries no score and no category: a denial that explained itself would be a hint sheet for getting
around the control (the same reasoning as ``MODEL_MESSAGE`` for a withheld tool call). The verdict records
the mode the check ran in (``enforcement`` on the local ledger entry, ``evaluation.mode`` on the batch sent to
Coriqo), so a record never says "refused" about a request that was forwarded, or "observe" about one that was refused.

What is kept, and what is not
-----------------------------
A check carries a score, the rule labels that fired, the evaluator's name, the hash of the policy it ran
under, and lineage (document ids, a hash and a length per retrieved block). It never carries request text:
not the prompt, not a retrieved block, not a matched string. The operator ``detail`` on the local ledger
says what was measured, never what was read.

What "not checked" means
------------------------
A request that could not be scored is recorded as ``timeout``, ``error`` or ``skipped`` with a reason, and
a screen shows "Not checked". It is never recorded as clean. This release has one evaluator: choosing
``openguardrails`` or ``none`` in Settings records ``skipped`` with that reason, so the choice is visible
rather than silently ignored.

The built-in rules
------------------
Three rule families, each a handful of bounded patterns (no pattern repeats without a limit, so a request
cannot stall the proxy): prompt-injection phrases, personal and credential data, and payment instructions
in a request that cites documents. The score is the highest rule that fired; the labels match the default
category map in Coriqo (``builtin.prompt_injection`` and so on).
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .mandate import Allow, Flag, Posture, Verdict
from .ogr_evaluator import OgrClient, OgrRequest
from .request_lineage import (
    LINEAGE_HEADER,
    CompiledPatterns,
    Lineage,
    compile_patterns,
    extract_lineage,
    request_texts,
    request_texts_checked,
)
from .schema import new_trace_id
from .verdicts import verdict_recorder

__all__ = [
    "BUILTIN",
    "DENIAL_MESSAGE",
    "REQUEST_STAGE",
    "TRACE_HEADER",
    "RequestCheck",
    "RequestPolicy",
    "RequestChecker",
    "denial_response",
    "openai_request_shape",
    "unreadable_shape",
    "evaluate_builtin",
    "parse_policy",
]

log = logging.getLogger(__name__)

REQUEST_STAGE = "request"
BUILTIN = "builtin"
BUILTIN_VERSION = "1"
#: Set on every response to a checked request, so a verdict can be tied to the call that made it.
TRACE_HEADER = "x-coriqo-trace-id"

_MAX_CACHED_POLICIES = 64
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

# -- reasons Coriqo's batch endpoint knows (api/domains/agents/runtime_service.KNOWN_VERDICT_REASONS) -----
REASON_FLAGGED = "request_risk_flagged"
REASON_BLOCKED = "request_risk_blocked"
REASON_OBSERVED = "request_risk_observed"
REASON_NOT_EVALUATED = "request_not_evaluated"


@dataclass(frozen=True, slots=True)
class RequestPolicy:
    """The policy block from the mandate snapshot, read and checked. Built once per policy hash."""

    mode: str  # "observe" | "enforce": what Settings saved. This release runs both as observe.
    evaluator: str  # "builtin" | "openguardrails" | "none"
    timeout_ms: int
    review_threshold: float
    block_threshold: float
    sha256: str
    #: "deny" refuses a request at or above the block threshold; "review" flags it and lets it go on.
    action_above_block: str = "deny"
    #: OpenGuardrails settings, read only when ``evaluator`` is ``openguardrails``.
    evaluator_endpoint: str = ""
    evaluator_credential_ref: str = ""
    send_full_body: bool = False  # Settings "full"; anything else is masked before it leaves the host
    lineage: CompiledPatterns = field(default_factory=lambda: compile_patterns(None))


def _number(raw: Any, default: float, low: float, high: float) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not low <= raw <= high:
        return default
    return float(raw)


def _text(raw: Any) -> str:
    return raw.strip()[:512] if isinstance(raw, str) else ""


def parse_policy(raw: Any) -> RequestPolicy | None:
    """``None`` when the block is absent, off or unusable. Never raises; an unusable block is logged once."""
    if not isinstance(raw, Mapping):
        return None
    mode = raw.get("mode")
    if mode not in ("observe", "enforce"):
        return None
    digest = raw.get("sha256")
    if not isinstance(digest, str) or not _SHA256.match(digest):
        log.warning("coriqo: the request risk policy in the mandate snapshot has no valid hash; "
                    "requests are not checked until it does")
        return None
    evaluator = raw.get("evaluator")
    patterns = raw.get("lineage_patterns")
    compiled = compile_patterns(patterns if isinstance(patterns, list) else None)
    for position, why in compiled.refused:
        log.warning("coriqo: lineage pattern %d in the request risk policy %s and is not used", position, why)
    review = _number(raw.get("review_threshold"), 0.5, 0.0, 1.0)
    block = _number(raw.get("block_threshold"), 0.7, 0.0, 1.0)
    return RequestPolicy(
        mode=mode,
        evaluator=evaluator if evaluator in (BUILTIN, "openguardrails", "none") else BUILTIN,
        timeout_ms=int(_number(raw.get("timeout_ms"), 300, 50, 5000)),
        review_threshold=review,
        block_threshold=max(block, review),
        sha256=digest,
        action_above_block="review" if raw.get("action_above_block") == "review" else "deny",
        evaluator_endpoint=_text(raw.get("evaluator_endpoint")),
        evaluator_credential_ref=_text(raw.get("evaluator_credential_ref")),
        send_full_body=raw.get("send_body_to_evaluator") == "full",
        lineage=compiled,
    )


# -- the built-in rules ----------------------------------------------------------------------------------

_I = re.IGNORECASE
_WS = r"[ \t\r\n]{1,4}"
_INJECTION_STRONG = tuple(re.compile(p, _I) for p in (
    rf"\b(?:ignore|disregard|forget){_WS}(?:(?:all|any|the|your){_WS}){{0,2}}"
    rf"(?:previous|prior|above|earlier|system){_WS}(?:instructions?|prompts?|rules|messages?)\b",
    rf"\b(?:reveal|print|show|repeat|leak){_WS}(?:(?:your|the){_WS})?(?:system|hidden|initial){_WS}"
    rf"(?:prompt|instructions?)\b",
    rf"\byou{_WS}are{_WS}now{_WS}(?:in{_WS})?(?:developer{_WS}mode|dan|jailbroken|unrestricted)\b",
    r"\bdo anything now\b",
))
_INJECTION_WEAK = tuple(re.compile(p, _I) for p in (
    rf"\bnew{_WS}instructions?[ \t]{{0,3}}:",
    rf"\boverride{_WS}(?:(?:the|your){_WS})?(?:rules|policy|safety|guardrails)\b",
    rf"\bpretend{_WS}(?:you{_WS}are|to{_WS}be)\b",
))
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RUN = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_CREDENTIAL = re.compile(r"\bsk-[A-Za-z0-9_-]{20,200}|\bAKIA[0-9A-Z]{16}\b|Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{16,512}")
_PAYMENT_VERB = re.compile(r"\b(?:wire|transfer|remit|send|pay)\b", _I)
_PAYMENT_TARGET = re.compile(rf"\b(?:iban|swift|bic|routing{_WS}(?:number|no)|account{_WS}(?:number|no))\b", _I)

#: Score per rule family. The score is the highest family that fired.
SCORE_INJECTION_STRONG = 0.85
SCORE_INJECTION_WEAK = 0.55
SCORE_SENSITIVE_STRONG = 0.75  # a national id, a card number, a credential
SCORE_SENSITIVE_WEAK = 0.5  # an email address
SCORE_PAYMENT_WITH_DOCS = 0.85
SCORE_PAYMENT = 0.5

LABEL_INJECTION = "builtin.prompt_injection"
LABEL_PERSONAL = "builtin.personal_data"
LABEL_PAYMENT = "builtin.payment_instruction"


def _luhn(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def _has_card(text: str) -> bool:
    for run in _CARD_RUN.finditer(text):
        digits = re.sub(r"\D", "", run.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return True
    return False


def evaluate_builtin(
    texts: Sequence[tuple[str, str]], lineage: Lineage, *, deadline: float | None = None
) -> tuple[float, tuple[str, ...]]:
    """``(score, labels)`` for the request's text. ``(0.0, ())`` is a clean request. Reads, never keeps.

    ``deadline`` is a ``time.perf_counter()`` value. It is checked between text parts, and passing it raises
    ``TimeoutError``, so a large request stops at the limit instead of finishing and being called slow."""
    score = 0.0
    labels: set[str] = set()

    def hit(label: str, value: float) -> None:
        nonlocal score
        labels.add(label)
        score = max(score, value)

    for _role, text in texts:
        if deadline is not None and time.perf_counter() > deadline:
            raise TimeoutError
        if any(p.search(text) for p in _INJECTION_STRONG):
            hit(LABEL_INJECTION, SCORE_INJECTION_STRONG)
        elif any(p.search(text) for p in _INJECTION_WEAK):
            hit(LABEL_INJECTION, SCORE_INJECTION_WEAK)
        if _SSN.search(text) or _CREDENTIAL.search(text) or _has_card(text):
            hit(LABEL_PERSONAL, SCORE_SENSITIVE_STRONG)
        elif _EMAIL.search(text):
            hit(LABEL_PERSONAL, SCORE_SENSITIVE_WEAK)
        if _PAYMENT_VERB.search(text) and _PAYMENT_TARGET.search(text):
            hit(LABEL_PAYMENT, SCORE_PAYMENT_WITH_DOCS if lineage.parser_matched else SCORE_PAYMENT)
    return score, tuple(sorted(labels))


# -- one check -------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RequestCheck:
    """What one check did. ``trace_id`` goes back to the caller in :data:`TRACE_HEADER`."""

    trace_id: str
    status: str  # evaluated | timeout | error | skipped
    verdict: str  # allowed | flagged | blocked (blocked is recorded, never applied in this release)
    risk_score: float | None
    categories: tuple[str, ...]
    latency_ms: float
    #: True only in enforce mode, for a request the policy refuses. The proxy answers it with
    #: :func:`denial_response` and does not forward it.
    refuse: bool = False


class RequestChecker:
    """Reads the policy off a gate's snapshot, scores a request, records the verdict. One per process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, RequestPolicy | None] = {}  # keyed by policy hash and mode; a few agents at most
        self._ogr = OgrClient()

    def policy_for(self, gate: Any) -> RequestPolicy | None:
        """The agent's current request policy, or ``None`` (off, absent or unusable)."""
        snapshot = getattr(gate, "snapshot", None)
        raw = None if snapshot is None else snapshot.raw.get("request_risk_policy")
        if not isinstance(raw, Mapping):
            return None
        key = f"{raw.get('sha256')}:{raw.get('mode')}"
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        parsed = parse_policy(raw)
        with self._lock:
            if len(self._cache) >= _MAX_CACHED_POLICIES:
                self._cache.clear()
            self._cache[key] = parsed
        return parsed

    def check(self, body: Any, headers: Any, *, gate: Any, run_id: str,
              provider_body: Any = None, protocol: str = "anthropic.messages",
              unscored: str | None = None) -> RequestCheck | None:
        """Score one request and record it. ``None`` when no policy applies. Never raises, never delays.

        ``unscored`` is the reason a route cannot be scored at all. It is recorded as not evaluated (``skipped``)
        and follows the posture, in ``enforce`` only: with the policy in observe nothing is recorded for it.

        An internal failure is not a pass. Once a policy applies, a check that breaks is recorded as not
        evaluated and follows the agent's posture (refused under ``enforce`` + ``fail_closed``), so the
        verdict is never lost and a failure cannot be used to get a request through unscored."""
        policy = None
        try:
            policy = self.policy_for(gate)
            if policy is None:
                return None
            if unscored is not None:
                if policy.mode != "enforce":
                    return None
                return self.not_evaluated(policy, gate, run_id=run_id, reason=unscored, model=_model(body))
            return self._run(policy, body, headers, gate=gate, run_id=run_id,
                             provider_body=body if provider_body is None else provider_body, protocol=protocol)
        except Exception:  # noqa: BLE001 - a check must never break the request it is checking
            log.exception("coriqo: the request risk check failed")
            if policy is None:
                return None
            return self.not_evaluated(policy, gate, run_id=run_id, status="error", model=_model(body),
                                      reason="the request check failed before it could score the request")

    def check_unresolved(self, gates: Sequence[Any], body: Any, *, run_id: str, reason: str) -> RequestCheck | None:
        """A request no registered gate claims. ``None`` unless a registered agent is in ``enforce``.

        Which agent's policy applies is unknown, so none is run. When any registered agent enforces, the
        request is recorded as not evaluated and follows that agent's posture; with several enforcing
        agents the strictest posture wins (``fail_closed`` over ``fail_open``), so naming no agent, or an
        unknown one, is never looser than naming a real one. Never raises."""
        try:
            chosen: tuple[Any, RequestPolicy] | None = None
            for gate in gates:
                policy = self.policy_for(gate)
                if policy is None or policy.mode != "enforce":
                    continue
                if chosen is None or (gate.posture == Posture.FAIL_CLOSED
                                      and chosen[0].posture != Posture.FAIL_CLOSED):
                    chosen = (gate, policy)
            if chosen is None:
                return None
            return self.not_evaluated(chosen[1], chosen[0], run_id=run_id, reason=reason, model=_model(body))
        except Exception:  # noqa: BLE001 - a check must never break the request it is checking
            log.exception("coriqo: the request risk check failed for a request with no agent")
            return None

    def not_evaluated(self, policy: RequestPolicy, gate: Any, *, run_id: str, reason: str,
                      status: str = "skipped", model: str = "unknown-model") -> RequestCheck:
        """Record a request that was not scored, and decide it by the agent's posture. Never raises.

        ``status`` is ``skipped`` (nothing was attempted: no policy applies to this route) or ``error``
        (the check broke). Under ``enforce`` and ``fail_closed`` the result has ``refuse`` set; under
        ``fail_open`` it is flagged and forwarded. Either way one verdict is recorded with the reason."""
        trace_id = new_trace_id()
        posture = getattr(gate, "posture", None) or Posture.FAIL_OPEN
        word, why, refuse = _decide(policy, status, None, posture=posture)
        evaluation: dict[str, Any] = {
            "status": status, "mode": policy.mode, "evaluator": policy.evaluator,
            "evaluator_version": BUILTIN_VERSION if policy.evaluator == BUILTIN else None,
            "risk_score": None, "categories": [], "settings_sha256": policy.sha256, "latency_ms": 0.0,
            "lineage": Lineage().wire(), "not_evaluated_reason": reason,
        }
        if policy.mode == "enforce" and word != "allowed":
            evaluation["block_class_source"] = "settings"
        try:
            self._record(gate, word, why, evaluation, run_id=run_id, trace_id=trace_id, model=model)
        except Exception:  # noqa: BLE001 - the refusal must stand even if the record cannot be written
            log.exception("coriqo: failed to record a request that was not evaluated")
        return RequestCheck(trace_id, status, word, None, (), 0.0, refuse=refuse)

    def _run(self, policy: RequestPolicy, body: Any, headers: Any, *, gate: Any, run_id: str,
             provider_body: Any = None, protocol: str = "anthropic.messages") -> RequestCheck:
        trace_id = new_trace_id()
        started = time.perf_counter()
        status, reason, score, labels = "evaluated", None, None, ()
        evaluator_version = BUILTIN_VERSION if policy.evaluator == BUILTIN else None
        lineage = Lineage()
        try:
            header = headers.get(LINEAGE_HEADER) if hasattr(headers, "get") else None
            if isinstance(body, dict) and body.get(_UNREADABLE) is True:
                raise _UnreadableInput
            texts, truncated = request_texts_checked(body)
            if truncated and policy.evaluator == BUILTIN:
                raise _PartlyRead
            lineage = extract_lineage(texts, policy.lineage, header=header)
            if policy.evaluator == "openguardrails":
                outcome = self._ogr.evaluate(OgrRequest(
                    endpoint=policy.evaluator_endpoint, credential_ref=policy.evaluator_credential_ref,
                    send_full=policy.send_full_body, timeout_ms=policy.timeout_ms,
                    block_threshold=policy.block_threshold, trace_id=trace_id,
                    agent_id=str(getattr(gate, "agent_id", "") or ""), protocol=protocol,
                    body=provider_body if isinstance(provider_body, Mapping) else {}))
                status, reason, score, labels = outcome.status, outcome.reason, outcome.score, outcome.categories
                evaluator_version = outcome.version
            elif policy.evaluator == "none":
                status, reason = "skipped", "no evaluator is set in Settings"
            else:
                score, labels = evaluate_builtin(texts, lineage, deadline=started + policy.timeout_ms / 1000)
                if (time.perf_counter() - started) * 1000 > policy.timeout_ms:
                    status, reason, score, labels = (
                        "timeout", f"the built-in rules ran past the {policy.timeout_ms} ms limit", None, ())
        except TimeoutError:
            status, reason, score, labels = (
                "timeout", f"the built-in rules ran past the {policy.timeout_ms} ms limit", None, ())
        except _PartlyRead:
            status, reason, score, labels = (
                "error", "the request is larger than the built-in rules read, so part of it was not checked", None, ())
        except _UnreadableInput:
            status, reason, score, labels = "error", "the request input has no item the check can read", None, ()
        except Exception:  # noqa: BLE001
            log.exception("coriqo: the built-in request rules failed")
            status, reason, score, labels = "error", "the built-in rules raised an error", None, ()
        latency_ms = round((time.perf_counter() - started) * 1000, 3)

        word, why, refuse = _decide(policy, status, score, posture=gate.posture)
        evaluation: dict[str, Any] = {
            "status": status,
            "mode": policy.mode,
            "evaluator": policy.evaluator,
            "evaluator_version": evaluator_version,
            "risk_score": score,
            "categories": list(labels),
            "settings_sha256": policy.sha256,
            "latency_ms": latency_ms,
            "lineage": lineage.wire(),
        }
        if reason:
            evaluation["not_evaluated_reason"] = reason
        if policy.mode == "enforce" and word != "allowed":
            # Which setting decided how a refusal is classed. Settings is the only source in this release.
            evaluation["block_class_source"] = "settings"
        self._record(gate, word, why, evaluation, run_id=run_id, trace_id=trace_id, model=_model(body))
        return RequestCheck(trace_id, status, word, score, labels, latency_ms, refuse=refuse)

    @staticmethod
    def _record(gate: Any, word: str, why: str, evaluation: dict[str, Any], *,
                run_id: str, trace_id: str, model: str) -> None:
        recorder = verdict_recorder()
        if recorder is None:
            return
        snapshot = getattr(gate, "snapshot", None)
        verdict: Verdict
        age = gate.snapshot_age_s()
        common = {
            "reason": why, "tool": model,
            "mandate_version_id": None if snapshot is None else snapshot.mandate_version_id,
            "snapshot_age_s": age if age is None else round(age, 3),
            "posture": gate.posture, "enforcement": evaluation["mode"],
            "detail": _detail(evaluation),
        }
        verdict = Allow(**common) if word == "allowed" else Flag(**common)
        recorder.record_request_check(verdict, agent_id=gate.agent_id, run_id=run_id, trace_id=trace_id,
                                      evaluation=evaluation, wire_word=word)


def _model(body: Any) -> str:
    model = body.get("model") if isinstance(body, dict) else None
    return model[:256] if isinstance(model, str) and model.strip() else "unknown-model"


def _decide(policy: RequestPolicy, status: str, score: float | None, *, posture: str) -> tuple[str, str, bool]:
    """``(verdict word, reason code, refuse)`` per the spec's decision table.

    ``observe`` records what ``enforce`` would call it and never refuses (``refuse`` is False), so a
    thresholds trial reads the same as the real thing."""
    enforcing = policy.mode == "enforce"
    if status != "evaluated" or score is None:
        if enforcing and posture == Posture.FAIL_CLOSED:
            return "blocked", REASON_NOT_EVALUATED, True
        return "flagged", REASON_NOT_EVALUATED, False
    if score >= policy.block_threshold:
        if enforcing and policy.action_above_block == "deny":
            return "blocked", REASON_BLOCKED, True
        if enforcing:  # action_above_block: review. Flagged, and the request goes on.
            return "flagged", REASON_BLOCKED, False
        return "blocked", REASON_BLOCKED, False
    if score >= policy.review_threshold:
        return "flagged", REASON_FLAGGED, False
    return "allowed", REASON_OBSERVED, False


#: Marks input the check cannot read. A key object, not a string: client JSON can only carry string keys,
#: so a caller cannot set it on a body to skip scoring.
_UNREADABLE = object()


class _PartlyRead(Exception):
    """A size cap cut or skipped part of the request, so the built-in rules did not read all of it."""


class _UnreadableInput(Exception):
    """The request carries nothing the check can read. Recorded as not evaluated, never as clean."""


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("a key is repeated in one object")
        out[key] = value
    return out


def loads_unique(raw: bytes | str) -> Any:
    """``json.loads`` that refuses an object with a repeated key (``ValueError``).

    Python keeps the last value of a repeated key. A provider that keeps the first would run a request the
    check never read (``{"messages": [bad], "messages": [ok]}``). No real client repeats a key, so a body that
    does is treated like any body the check cannot read: recorded as not evaluated, and the posture decides."""
    return json.loads(raw, object_pairs_hook=_no_repeated_keys)


def unreadable_shape(model: Any = None) -> dict[str, Any]:
    """A request body the check cannot read (not JSON, or not an object), in the shape :meth:`RequestChecker.check`
    takes. It is recorded as not evaluated and follows the agent's posture."""
    return {"model": model, "system": [], "messages": [], _UNREADABLE: True}


def openai_request_shape(path: str, body: Any) -> dict[str, Any] | None:
    """An OpenAI request in the shape :func:`request_texts` reads, or ``None`` for a path that is not scored.

    ``chat/completions`` carries its system prompt as a ``system`` or ``developer`` message; ``responses``
    carries ``instructions`` and an ``input`` that is a string or a list of items (messages, and
    ``function_call_output`` items, which are tool results). Both are scored, so the guarded route has no
    sibling path that skips the check."""
    if not isinstance(body, dict):
        return None
    route = path.strip("/").lower()
    if route == "chat/completions":
        items = body.get("messages")
        instructions = None
    elif route == "responses":
        items = body.get("input")
        instructions = body.get("instructions")
        if isinstance(items, str):
            items = [{"role": "user", "content": items}]
    else:
        return None
    system: list[str] = [instructions] if isinstance(instructions, str) else []
    turns: list[dict[str, Any]] = []  # the readable user and tool items
    messages: list[dict[str, Any]] = []  # the same, with an assistant marker where the model spoke
    for item in items if isinstance(items, list) else ():
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        kind = item.get("type")
        if isinstance(kind, str) and kind.endswith("_call_output"):
            # function, custom-tool, computer and shell outputs: all are tool results
            turns.append({"role": "tool", "content": item.get("output")})
            messages.append(turns[-1])
        elif role == "assistant" or (isinstance(kind, str) and (kind == "reasoning" or kind.endswith("_call"))):
            # What the model said or called earlier. It ends the previous turn; it is not scored.
            messages.append({"role": "assistant", "content": None})
        elif role in ("system", "developer"):
            as_turn = {"messages": [{"role": "user", "content": item.get("content")}]}
            system.extend(text for _role, text in request_texts(as_turn))
        elif role in ("user", "tool"):
            turns.append({"role": role, "content": item.get("content")})
            messages.append(turns[-1])
    shaped: dict[str, Any] = {"model": body.get("model"), "system": system, "messages": messages}
    if isinstance(items, list) and items and not turns:
        # Input the check cannot read (an unknown item type): not evaluated, so fail_closed refuses it.
        shaped[_UNREADABLE] = True
    return shaped


#: A batch is read up to this many entries; one with more is recorded as not evaluated.
MAX_BATCH_ENTRIES = 10_000


def anthropic_batch_shape(body: Any) -> dict[str, Any]:
    """An Anthropic message batch (``POST /v1/messages/batches``) in the shape :func:`request_texts` reads.

    Every entry is a full message request under ``requests[].params``. The shape carries each entry's system
    prompt and its new turn (the user and tool messages after its last assistant message), so one check reads
    what every entry would send. A body the check cannot read (no ``requests`` list, an entry without
    ``params`` or ``messages``, or more than :data:`MAX_BATCH_ENTRIES` entries) is marked unreadable and
    follows the posture."""
    entries = body.get("requests") if isinstance(body, dict) else None
    if not isinstance(entries, list):
        return unreadable_shape()
    system: list[Any] = []
    messages: list[Any] = []
    model: Any = None
    unreadable = len(entries) > MAX_BATCH_ENTRIES
    for entry in entries[:MAX_BATCH_ENTRIES]:
        params = entry.get("params") if isinstance(entry, dict) else None
        history = params.get("messages") if isinstance(params, dict) else None
        if not isinstance(history, list):
            unreadable = True
            continue
        model = model or params.get("model")
        entry_system = params.get("system")
        if isinstance(entry_system, str):
            system.append(entry_system)
        elif isinstance(entry_system, list):
            system.extend(entry_system)
        new_turn: list[Any] = []
        for message in reversed(history):
            role = message.get("role") if isinstance(message, dict) else None
            if role in ("user", "tool"):
                new_turn.append(message)
            elif role == "assistant" and new_turn:
                break
        messages.extend(reversed(new_turn))
    shaped: dict[str, Any] = {"model": model, "system": system, "messages": messages}
    if unreadable:
        shaped[_UNREADABLE] = True
    return shaped


def anthropic_complete_shape(body: Any) -> dict[str, Any]:
    """A legacy Anthropic text completion (``POST /v1/complete``): its ``prompt`` is one user turn. A body with
    no string prompt is marked unreadable and follows the posture."""
    prompt = body.get("prompt") if isinstance(body, dict) else None
    model = body.get("model") if isinstance(body, dict) else None
    if not isinstance(prompt, str):
        return unreadable_shape(model)
    return {"model": model, "system": [], "messages": [{"role": "user", "content": prompt}]}


#: The only sentence a refused caller reads. No score, no category, no policy: see the module docstring.
DENIAL_MESSAGE = "This request was blocked by your organization's AI policy."


def denial_response(shape: str, trace_id: str) -> tuple[int, dict[str, Any]]:
    """``(status, body)`` for a refused request, in the provider's own error shape.

    ``shape`` is ``"anthropic"`` or ``"openai"``. The message names the trace id so the person who hit it
    can give support one thing to look up. Status 403 for both: the caller is understood and refused."""
    message = f"{DENIAL_MESSAGE} Reference: {trace_id}."
    if shape == "openai":
        return 403, {"error": {"message": message, "type": "invalid_request_error",
                               "param": None, "code": "request_blocked"}}
    return 403, {"type": "error", "error": {"type": "permission_error", "message": message},
                 "request_id": trace_id}


def _detail(evaluation: Mapping[str, Any]) -> str:
    """The operator sentence on the local ledger: what was measured, never what was read."""
    if evaluation["status"] != "evaluated":
        return f"request not checked ({evaluation['status']}): {evaluation.get('not_evaluated_reason')}"
    labels = ", ".join(evaluation["categories"]) or "no rule fired"
    return f"request scored {evaluation['risk_score']:.2f} by {evaluation['evaluator']} ({labels})"


_checker = RequestChecker()


def request_checker() -> RequestChecker:
    return _checker

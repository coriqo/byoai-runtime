"""Which documents a model request carries (request risk check, RS-2).

A retrieval-augmented request pastes retrieved text into the prompt. This module reads out *which*
documents, so a sealed verdict can say what content the model was given without storing the content:
ids, a SHA-256 per context block, and a length. Text never leaves this module.

Message content is untrusted, and so is a pattern a tenant typed into Settings. Two limits keep the proxy
from being stalled by either:

* **Bounded input.** At most :data:`MAX_PART_CHARS` characters of any one text part and
  :data:`MAX_TOTAL_CHARS` in all are scanned.
* **Linear patterns only.** The four default patterns run as hand-written scanners that never backtrack.
  A pattern a tenant adds is compiled only if it has no unbounded repeat, no nested repeat, no
  backreference and no lookaround (see :func:`check_pattern`), so each pattern costs at most the input
  size times a constant. A refused pattern is reported by position and never run.

Two request shapes are read: Anthropic Messages (``system`` plus ``messages`` with content blocks) and
OpenAI chat (``messages`` with string or content-part arrays). Content-part arrays are the common case in
current SDKs, so a body that only handled string content would find nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

try:  # Python 3.11+
    from re import _constants as _sre_constants  # type: ignore[attr-defined]
    from re import _parser as _sre_parse  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python 3.10
    import sre_constants as _sre_constants  # type: ignore[no-redef]
    import sre_parse as _sre_parse  # type: ignore[no-redef]

__all__ = [
    "DEFAULT_PATTERNS",
    "LINEAGE_HEADER",
    "Chunk",
    "CompiledPatterns",
    "Lineage",
    "check_pattern",
    "compile_patterns",
    "extract_lineage",
    "request_texts",
]

#: Same defaults Coriqo ships in `request_risk_policy.DEFAULT_LINEAGE_PATTERNS`.
DEFAULT_PATTERNS: tuple[str, ...] = (
    r"<context>(.*?)</context>",
    r"\[doc_id:\s*([^\]]+)\]",
    r"\[chunk_id:\s*([^\]]+)\]",
    r"\[source:\s*([^\]]+)\]",
)

#: An optional header carrying a JSON list of document ids. When valid it replaces pattern matching.
LINEAGE_HEADER = "x-coriqo-lineage"

MAX_PART_CHARS = 65_536
MAX_TOTAL_CHARS = 262_144
MAX_IDS = 50
MAX_ID_CHARS = 128
#: What a document id may look like. A captured value outside it is not sent: only a short hash of it is.
_ID_OK = re.compile(r"^[A-Za-z0-9._:/#~+=-]{1,128}$")
MAX_CHUNKS = 50
MAX_PATTERNS = 20
MAX_PATTERN_CHARS = 200
MAX_REPEAT_BOUND = 1_000
#: A pattern that runs past this is abandoned for the rest of the request.
TIME_BUDGET_S = 0.005

_CONTEXT_OPEN, _CONTEXT_CLOSE = "<context>", "</context>"
_MARKER_PATTERN = re.compile(r"^\\\[([a-z_]{1,32}):\\s\*\(\[\^\\\]\]\+\)\\\]$")
_MARKER_SPAN = 256  # the longest id a marker scan reads before giving up on that marker


@dataclass(frozen=True, slots=True)
class Chunk:
    """One retrieved block: a hash and a length, never the text."""

    sha256: str
    chars: int
    role: str | None


@dataclass(frozen=True, slots=True)
class Lineage:
    doc_ids: tuple[str, ...] = ()
    chunks: tuple[Chunk, ...] = ()
    parser_matched: bool = False

    def wire(self) -> dict[str, Any]:
        """The shape Coriqo's batch endpoint takes under ``evaluation.lineage``."""
        return {
            "doc_ids": list(self.doc_ids),
            "chunks": [{"sha256": c.sha256, "chars": c.chars, **({"role": c.role} if c.role else {})}
                       for c in self.chunks],
            "parser_matched": self.parser_matched,
        }


# -- reading the request -------------------------------------------------------


def _blocks(content: Any) -> Iterable[str]:
    """Text in one message's content: a string, or a list of parts/blocks (text and tool results)."""
    if isinstance(content, str):
        yield content
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, str):
                yield part
            elif isinstance(part, dict):
                text = part.get("text")
                if isinstance(text, str):
                    yield text
                inner = part.get("content")  # Anthropic tool_result
                if inner is not None and part.get("type") == "tool_result":
                    yield from _blocks(inner)


def request_texts(body: Any) -> list[tuple[str, str]]:
    """The texts of :func:`request_texts_checked`, without the truncation flag."""
    return request_texts_checked(body)[0]


def request_texts_checked(body: Any) -> tuple[list[tuple[str, str]], bool]:
    """``[(role, text)]`` for the system prompt and **every new turn**: the user and tool messages after the
    last assistant message.

    A turn can be several messages (a tool result per call the model made, or two user messages in a row), and
    a payload in any of them reaches the model, so all of them are read. Earlier turns were scored when they
    were sent, so a long chat is not re-read in full on every call. A final assistant message (a prefill) is
    skipped: the turn is the user and tool messages before it.
    Each part is cut at :data:`MAX_PART_CHARS` and the total at :data:`MAX_TOTAL_CHARS`; when the total runs out
    the newest turn has been read first, and the system prompt is read last. Never raises. The second value is
    ``True`` when any text was cut or skipped by those caps, so the caller can treat the request as only partly read.
    """
    if not isinstance(body, dict):
        return [], False
    # Collect in priority order, newest turn first and the system prompt last, so padding earlier messages
    # cannot use up the character budget before the final message is read. Then restore reading order.
    picked: list[tuple[int, str, str]] = []  # (reading position, role, text)
    total = 0
    truncated = False

    def add(role: str, text: str, pos: int) -> None:
        nonlocal total, truncated
        if not text:
            return
        if total >= MAX_TOTAL_CHARS:
            truncated = True
            return
        room = min(MAX_PART_CHARS, MAX_TOTAL_CHARS - total)
        if len(text) > room:
            truncated = True
        text = text[:room]
        total += len(text)
        picked.append((pos, role, text))

    messages = body.get("messages")
    if isinstance(messages, list):
        new_turns: list[dict[str, Any]] = []
        for message in reversed(messages):
            if not isinstance(message, dict):
                continue
            role = message.get("role")
            if role in ("user", "tool"):
                new_turns.append(message)
            elif role == "assistant" and new_turns:
                break
        for index, message in enumerate(new_turns):  # newest first
            for sub, text in enumerate(_blocks(message.get("content"))):
                add(str(message.get("role")), text, 1_000_000 - index * 1_000 + sub)
    system = body.get("system")
    for sub, text in enumerate(_blocks(system) if system is not None else ()):
        add("system", text, sub)
    picked.sort(key=lambda item: item[0])
    return [(role, text) for _, role, text in picked], truncated


# -- patterns ------------------------------------------------------------------


def check_pattern(pattern: Any) -> str | None:
    """Why ``pattern`` may not run, or ``None`` when it may. Names the rule, never echoes the pattern."""
    if not isinstance(pattern, str) or not pattern.strip():
        return "is empty"
    if len(pattern) > MAX_PATTERN_CHARS:
        return f"is longer than {MAX_PATTERN_CHARS} characters"
    try:
        tree = _sre_parse.parse(pattern)
        compiled = re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return "is not a valid regular expression"
    if compiled.groups < 1:
        return "has no capture group, so there is nothing to read out"
    return _walk(tree, in_repeat=False)


_REPEATS = (_sre_constants.MAX_REPEAT, _sre_constants.MIN_REPEAT)
_FORBIDDEN = {
    getattr(_sre_constants, name)
    for name in ("GROUPREF", "GROUPREF_EXISTS", "ASSERT", "ASSERT_NOT", "ATOMIC_GROUP", "POSSESSIVE_REPEAT")
    if hasattr(_sre_constants, name)
}


def _walk(items: Any, *, in_repeat: bool, repeats: list[int] | None = None) -> str | None:
    """One bounded repeat per pattern, and no alternation inside it: the cost is then at most the input size
    times :data:`MAX_REPEAT_BOUND`. Two repeats in sequence multiply (``a{1,1000}a{1,1000}b`` is cubic on a
    long run of ``a``) and an alternation inside a repeat can branch at every step."""
    repeats = [0] if repeats is None else repeats
    for op, arg in items:
        if op in _FORBIDDEN:
            return "uses a backreference, lookaround or atomic group"
        if op in _REPEATS:
            low, high, sub = arg
            del low
            if high >= _sre_constants.MAXREPEAT or high > MAX_REPEAT_BOUND:
                return f"repeats without a limit of at most {MAX_REPEAT_BOUND} (use {{1,{MAX_REPEAT_BOUND}}} rather than + or *)"
            repeats[0] += 1
            if in_repeat or repeats[0] > 1:
                return "has more than one repeat (a repeat inside a repeat, or two in a row)"
            found = _walk(sub, in_repeat=True, repeats=repeats)
            if found:
                return found
        elif op == _sre_constants.SUBPATTERN:
            found = _walk(arg[-1], in_repeat=in_repeat, repeats=repeats)
            if found:
                return found
        elif op == _sre_constants.BRANCH:
            if in_repeat:
                return "has an alternation inside a repeat"
            for branch in arg[1]:
                found = _walk(branch, in_repeat=in_repeat, repeats=repeats)
                if found:
                    return found
    return None


@dataclass(frozen=True, slots=True)
class _Matcher:
    kind: str  # "context" | "marker" | "regex"
    name: str = ""
    regex: re.Pattern[str] | None = None


@dataclass(frozen=True, slots=True)
class CompiledPatterns:
    matchers: tuple[_Matcher, ...]
    #: ``(position, reason)`` for each pattern that was refused. Positions, not patterns: a pattern can be long.
    refused: tuple[tuple[int, str], ...] = ()


_DEFAULT_COMPILED: CompiledPatterns | None = None


def compile_patterns(patterns: Sequence[Any] | None) -> CompiledPatterns:
    """Compile the tenant's list once, when the snapshot changes. ``None`` means Coriqo's defaults."""
    global _DEFAULT_COMPILED
    if patterns is None:
        if _DEFAULT_COMPILED is None:
            _DEFAULT_COMPILED = compile_patterns(DEFAULT_PATTERNS)
        return _DEFAULT_COMPILED
    matchers: list[_Matcher] = []
    refused: list[tuple[int, str]] = []
    for position, pattern in enumerate(list(patterns)[:MAX_PATTERNS], start=1):
        if pattern == DEFAULT_PATTERNS[0]:
            matchers.append(_Matcher("context"))
            continue
        marker = _MARKER_PATTERN.match(pattern) if isinstance(pattern, str) else None
        if marker:
            matchers.append(_Matcher("marker", name=marker.group(1)))
            continue
        problem = check_pattern(pattern)
        if problem:
            refused.append((position, problem))
            continue
        matchers.append(_Matcher("regex", regex=re.compile(pattern)))
    if len(patterns) > MAX_PATTERNS:
        refused.append((MAX_PATTERNS + 1, f"is past the {MAX_PATTERNS}-pattern limit"))
    return CompiledPatterns(tuple(matchers), tuple(refused))


# -- reading lineage out -------------------------------------------------------


def _clean_id(value: str) -> str:
    """The value if it looks like an id; otherwise ``unparsed:<12 hex of its SHA-256>``. A pattern a tenant
    wrote, or a bracket a user typed, can capture prose or personal data. Prose is not shipped, so a capture
    that is not an id leaves as a hash that still proves a reference was there."""
    value = value.strip()
    if _ID_OK.match(value):
        return value
    return "unparsed:" + _sha(value)[:12]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _context_blocks(text: str) -> Iterable[str]:
    """Text between ``<context>`` and ``</context>``. One forward pass: an opener with no closer ends it."""
    pos = 0
    while True:
        start = text.find(_CONTEXT_OPEN, pos)
        if start < 0:
            return
        start += len(_CONTEXT_OPEN)
        end = text.find(_CONTEXT_CLOSE, start)
        if end < 0:
            return
        yield text[start:end]
        pos = end + len(_CONTEXT_CLOSE)


def _marker_values(text: str, name: str) -> Iterable[str]:
    """Values of ``[name: value]``. A value is read up to ``]`` within :data:`_MARKER_SPAN` characters."""
    marker = f"[{name}:"
    pos = 0
    while True:
        start = text.find(marker, pos)
        if start < 0:
            return
        start += len(marker)
        end = text.find("]", start, start + _MARKER_SPAN + 1)
        pos = start
        if end > start:
            value = text[start:end].strip()
            if value:
                yield value
            pos = end


def _header_ids(raw: Any) -> tuple[str, ...] | None:
    """A valid ``x-coriqo-lineage`` header: a JSON list of 1 to 256 character ids. Otherwise ``None``."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 32_768:
        return None
    try:
        ids = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(ids, list) or not all(isinstance(i, str) and 0 < len(i.strip()) <= 1024 for i in ids):
        return None
    return tuple(dict.fromkeys(_clean_id(i) for i in ids))[:MAX_IDS]


def extract_lineage(
    texts: Sequence[tuple[str, str]],
    compiled: CompiledPatterns,
    *,
    header: str | None = None,
) -> Lineage:
    """Document ids and context-block hashes from the request's text. Never raises, never returns text."""
    from_header = _header_ids(header)
    if from_header is not None:
        return Lineage(doc_ids=from_header, chunks=_chunks(texts), parser_matched=True)
    ids: dict[str, None] = {}
    chunks: list[Chunk] = []
    started = time.perf_counter()
    for matcher in compiled.matchers:
        for role, text in texts:
            if time.perf_counter() - started > TIME_BUDGET_S:
                break
            if matcher.kind == "context":
                for block in _context_blocks(text):
                    if len(chunks) < MAX_CHUNKS:
                        chunks.append(Chunk(_sha(block), len(block), role))
            elif matcher.kind == "marker":
                for value in _marker_values(text, matcher.name):
                    ids.setdefault(_clean_id(value[:1024]), None)
            elif matcher.regex is not None:
                for found in matcher.regex.finditer(text):
                    value = (found.group(1) or "").strip()
                    if value:
                        ids.setdefault(_clean_id(value[:1024]), None)
                    if time.perf_counter() - started > TIME_BUDGET_S or len(ids) >= MAX_IDS:
                        break
    doc_ids = tuple(ids)[:MAX_IDS]
    return Lineage(doc_ids=doc_ids, chunks=tuple(chunks), parser_matched=bool(doc_ids or chunks))


def _chunks(texts: Sequence[tuple[str, str]]) -> tuple[Chunk, ...]:
    out: list[Chunk] = []
    for role, text in texts:
        for block in _context_blocks(text):
            if len(out) < MAX_CHUNKS:
                out.append(Chunk(_sha(block), len(block), role))
    return tuple(out)

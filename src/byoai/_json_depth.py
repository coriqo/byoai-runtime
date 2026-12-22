"""``json.loads`` with a nesting-depth cap that does not depend on the interpreter.

Up to Python 3.13 the stdlib parser raised ``RecursionError`` near 1,000 levels,
and callers leaned on that to refuse deeply nested input. Python 3.14+ parses far
deeper without raising, so a 100,000-level body would parse and then break the
recursive code that walks it. :func:`loads` counts the depth first and refuses
anything deeper than ``max_depth`` with :class:`JsonTooDeep`, a ``ValueError``,
so the existing ``except ValueError`` paths handle it the same on every version.

The pre-scan is linear in the input and uses no recursion; almost all of it runs
in C (an 800 KB chat body costs about a millisecond). Bodies with few brackets
skip it entirely.
"""

from __future__ import annotations

import json
import re
from itertools import accumulate
from typing import Any

MAX_JSON_DEPTH = 512

_NOT_BRACKET = re.compile(r"[^\[\]{}]+")
_STEP = {"[": 1, "{": 1, "]": -1, "}": -1}


class JsonTooDeep(ValueError):
    """The document nests deeper than the cap."""


def exceeds_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """True when ``text`` opens more than ``max_depth`` arrays/objects at once.

    Exact for valid JSON; brackets inside strings do not count. Malformed input
    is not judged here (the parser rejects it). All passes but the last run in C:
    escapes are dropped (``\\\\`` pairs first, so ``\\"`` is then always an
    escaped quote), the text outside strings is every other piece between
    quotes, and only its brackets reach the running sum."""
    if text.count("[") + text.count("{") <= max_depth:
        return False
    if "\\" in text:
        text = text.replace("\\\\", "").replace('\\"', "")
    outside = "".join(text.split('"')[0::2])
    brackets = _NOT_BRACKET.sub("", outside)
    if len(brackets) <= max_depth:
        return False
    return max(accumulate(map(_STEP.__getitem__, brackets))) > max_depth


def loads(data: str | bytes | bytearray, *, max_depth: int = MAX_JSON_DEPTH, **kwargs: Any) -> Any:
    """``json.loads(data, **kwargs)``, refusing more than ``max_depth`` levels.

    Bytes are decoded the way ``json.loads`` decodes them (UTF-8/16/32 by
    detection), so the depth is counted on the same text the parser reads.
    Raises ``ValueError`` (``JsonTooDeep``, ``UnicodeDecodeError`` or
    ``json.JSONDecodeError``) for anything it will not return."""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode(json.detect_encoding(data), "surrogatepass")
    if exceeds_depth(data, max_depth):
        raise JsonTooDeep(f"JSON nested deeper than {max_depth} levels")
    return json.loads(data, **kwargs)

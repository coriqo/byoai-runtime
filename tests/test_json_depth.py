from __future__ import annotations

import json
import random

import pytest

from byoai import _json_depth
from byoai._json_depth import MAX_JSON_DEPTH, JsonTooDeep, exceeds_depth, loads


def _depth(o) -> int:
    # Iterative: a recursive walk of a 512-deep document exceeds Python 3.10
    # and 3.11's recursion limit under pytest.
    deepest, stack = 0, [(o, 0)]
    while stack:
        node, d = stack.pop()
        if isinstance(node, dict):
            node = list(node.values())
        if isinstance(node, list):
            deepest = max(deepest, d + 1)
            stack.extend((child, d + 1) for child in node)
    return deepest


def _gen(rng: random.Random, d: int):
    def s():
        return "".join(rng.choice('[]{}"\\ab\né') for _ in range(rng.randint(0, 6)))
    if d == 0 or rng.random() < 0.2:
        return rng.choice([s(), 1, None, True])
    if rng.random() < 0.5:
        return [_gen(rng, d - 1) for _ in range(rng.randint(0, 3))]
    return {s(): _gen(rng, d - 1) for _ in range(rng.randint(0, 3))}


def test_depth_matches_the_parsed_document():
    rng = random.Random(7)
    for _ in range(3000):
        doc = _gen(rng, rng.randint(0, 9))
        text = json.dumps(doc, ensure_ascii=rng.random() < 0.5)
        d = _depth(doc)
        for cap in {0, 1, 2, max(d - 1, 0), d, d + 1}:
            assert exceeds_depth(text, cap) is (d > cap), (text, cap)


@pytest.mark.parametrize("text, cap, deep", [
    ("[[]]", 2, False),
    ("[[[]]]", 2, True),
    ('["[[[[[["]', 1, False),
    ('["\\"[[[["]', 1, False),
    ('["\\\\", [[]]]', 2, True),
    ('{"a\\\\\\"[[": [{}]}', 3, False),
])
def test_brackets_in_strings_do_not_count(text, cap, deep):
    assert exceeds_depth(text, cap) is deep


def test_loads_refuses_deep_input_as_a_value_error():
    deep = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(JsonTooDeep):
        loads(deep)
    with pytest.raises(ValueError):
        loads(deep.decode())
    nested = "[" * MAX_JSON_DEPTH + "]" * MAX_JSON_DEPTH
    assert _depth(loads(nested)) == MAX_JSON_DEPTH


def test_loads_matches_json_loads():
    assert loads(b'\xef\xbb\xbf{"a": [1]}') == {"a": [1]}
    assert loads('[1, "x"]'.encode("utf-16")) == [1, "x"]
    assert loads("[1.5]", parse_float=str) == ["1.5"]
    with pytest.raises(ValueError):
        loads(b"\xff\xfe\xfd")
    with pytest.raises(ValueError):
        loads("[1,")


def test_the_scan_is_linear_and_not_recursive():
    # A flat megabyte of brackets and a long run of escaped quotes both finish.
    assert not _json_depth.exceeds_depth("[]" * 500_000)
    assert not _json_depth.exceeds_depth('["' + '\\"' * 500_000 + '"]')
    assert _json_depth.exceeds_depth("[" * 500_000 + "]" * 500_000)

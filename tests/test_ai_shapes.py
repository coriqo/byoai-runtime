import json
from pathlib import Path

import pytest

from byoai.integrations.shield_ai_shapes import MAX_BODY_BYTES, detect_shape

CORPUS = Path(__file__).parent / "shield_shapes_corpus"
FILES = sorted(CORPUS.glob("*.json"))


def _run(case):
    raw = case.get("body_raw")
    body = raw.encode() if raw is not None else json.dumps(case.get("body")).encode()
    head = case.get("response_head")
    if head is not None:
        body = b""
    return detect_shape(case["method"], case["content_type"], body, response_head=head)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_corpus(path):
    case = json.loads(path.read_text())
    got = _run(case)
    if case["expect"] is None:
        assert got is None
    else:
        assert got is not None and got["shape"] == case["expect"]
        assert got["model"] is None or len(got["model"]) <= 64


def test_corpus_nonempty():
    assert sum(p.name.startswith("pos_") for p in FILES) >= 10
    assert sum(p.name.startswith("neg_") for p in FILES) >= 8


def test_model_only_identifier():
    body = json.dumps({"model": "ok-model:1", "messages": [{"role": "user", "content": "SECRET"}]}).encode()
    got = detect_shape("POST", "application/json", body)
    assert got == {"shape": "chat_messages", "model": "ok-model:1"}
    assert "SECRET" not in json.dumps(got)


@pytest.mark.parametrize(
    "body",
    [
        b"", b"not json", b"[]", b"null", b'{"messages": "x"}',
        b'{"messages": [1]}', b'{"contents": [{"parts": "x"}]}',
        b"[" * 5000 + b"]" * 5000,
        b'{"a":' * 100 + b"1" + b"}" * 100,
        b'{"messages":[' + b",".join([b"1"] * 20000) + b"]}",
        b"\xff\xfe",
    ],
)
def test_bad_input_none(body):
    assert detect_shape("POST", "application/json", body) is None


def test_oversize():
    pad = "a" * MAX_BODY_BYTES
    body = json.dumps({"model": "m", "prompt": pad}).encode()
    assert detect_shape("POST", "application/json", body) is None


@pytest.mark.parametrize("args", [(None, None, None), (1, 2, 3), ("POST", "application/json", "str"), ("POST", None, b"{}")])
def test_wrong_types(args):
    assert detect_shape(*args) is None
    assert detect_shape("POST", "application/json", b"{}", response_head=object()) is None


def test_bad_model_returns_none_model():
    body = json.dumps({"model": "x" * 80, "messages": [{"role": "user", "content": "a"}]}).encode()
    assert detect_shape("POST", "application/json", body) == {"shape": "chat_messages", "model": None}


def test_model_name_with_a_trailing_newline_is_refused():
    body = json.dumps({"model": "m-1\n", "prompt": "hi"}).encode()
    found = detect_shape("POST", "application/json", body)
    assert found is None or found["model"] is None


def test_nan_and_infinity_are_not_json():
    for raw in (b'{"messages": [{"role": "user", "content": "x"}], "t": NaN}',
                b'{"messages": [{"role": "user", "content": "x"}], "t": Infinity}'):
        assert detect_shape("POST", "application/json", raw) is None

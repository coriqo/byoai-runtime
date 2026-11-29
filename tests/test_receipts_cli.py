"""``coriqo-verify receipts`` / ``byoai-verify receipts``: ok or fail, exit 0 verified, 1 failed, 2 unreadable or bad usage, never raises."""

from __future__ import annotations

import base64
import json

from tests.test_receipts_verify import _chain, _key

from byoai.recorder.cli import main
from byoai.recorder.receipts_verify import receipt_hash


def _pub_hex(key) -> str:
    return base64.b64decode(key.public_key_b64).hex()


def _run(capsys, *argv):
    code = main(["receipts", *map(str, argv)])
    return code, capsys.readouterr().out


def test_ok_with_hex_and_base64_key(tmp_path, capsys):
    key = _key()
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_chain(key, 4)))
    code, out = _run(capsys, f, "--pub", _pub_hex(key))
    assert code == 0 and out.startswith("OK: 4 receipts")
    assert _run(capsys, f, "--pub", key.public_key_b64)[0] == 0
    rows = _chain(key, 4)
    g = tmp_path / "o.json"
    g.write_text(json.dumps({"receipts": rows}))
    assert _run(capsys, g, "--pub", _pub_hex(key), "--expect-head", receipt_hash(rows[-1]))[0] == 0


def test_tampered_row_names_the_seq(tmp_path, capsys):
    key = _key()
    rows = _chain(key, 4)
    rows[2]["chars"] = 1
    f = tmp_path / "r.json"
    f.write_text(json.dumps(rows))
    code, out = _run(capsys, f, "--pub", _pub_hex(key))
    assert code == 1 and out.startswith("FAIL: first failing seq 2 ")


def test_truncated_front_needs_expect_first_seq(tmp_path, capsys):
    key = _key()
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_chain(key, 3)[1:]))
    assert _run(capsys, f, "--pub", _pub_hex(key))[0] == 1
    assert _run(capsys, f, "--pub", _pub_hex(key), "--expect-first-seq", 1)[0] == 0


def test_wrong_key_and_bad_inputs_fail_closed(tmp_path, capsys):
    key = _key()
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_chain(key, 2)))
    assert _run(capsys, f, "--pub", _pub_hex(_key()))[0] == 1
    assert _run(capsys, f, "--pub", "zz")[0] == 2
    assert _run(capsys, tmp_path / "missing.json", "--pub", _pub_hex(key))[0] == 2
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert _run(capsys, bad, "--pub", _pub_hex(key))[0] == 2
    for text in ("[]", "5", '{"receipts": 3}', '[1, null]'):
        bad.write_text(text)
        code, out = _run(capsys, bad, "--pub", _pub_hex(key))
        assert code == 1 and out.startswith("FAIL")
    assert main(["receipts"]) == 2  # missing arguments: no traceback, never 0
    assert main(["receipts", "--help"]) == 2  # nothing verified, so not 0

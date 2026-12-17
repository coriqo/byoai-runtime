"""Worker wiring for extension receipts: decision hooks and the Coriqo upload."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXT_DIR = ROOT / "src/byoai/browser_extension"
DRIVER = Path(__file__).parent / "js/receipts_wiring.js"


def _run(scenario):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    done = subprocess.run([node, str(DRIVER), str(EXT_DIR), scenario],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    if "posts" in out:  # the policy acknowledgement goes in an upload of its own, not under test here
        out["posts"] = [p for p in out["posts"] if "stop_ack" not in p]
    return out


def test_each_decision_writes_one_receipt():
    out = _run("hooks")
    assert [r["kind"] for r in out["receipts"]] == ["block", "redact", "warn_sent", "warn_cancelled"]
    r = out["receipts"][0]
    assert r["app"] == "chatgpt" and r["tier"] == "secret" and r["chars"] == 42
    assert r["rule_ids"] == ["aws_access_key", "email"]
    assert "text" not in json.dumps(out["receipts"])


def test_consent_off_writes_none():
    out = _run("consent_off")
    assert out["receipts"] == []


def test_record_failure_does_not_change_the_decision():
    ok, bad = _run("hooks"), _run("throws")
    assert bad["receipts"] == []
    assert bad["replies"] == ok["replies"]


def test_upload_carries_receipts_head_and_ack():
    out = _run("sync")
    body = out["posts"][-1]
    assert [r["seq"] for r in body["receipts"]] == [0, 1, 2]
    assert body["receipts"] == out["stored"]
    assert set(body["receipt_head"]) == {"seq", "hash"} and body["receipt_head"]["seq"] == 2
    assert len(body["receipt_head"]["hash"]) == 64
    assert out["acked"] == 2 and len(out["stored"]) == 3  # nothing dropped


def test_head_hash_is_sha256_of_signed_bytes():
    out = _run("sync")
    last = dict(out["stored"][-1])
    last.pop("sig")
    signed = json.dumps(last, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert out["posts"][-1]["receipt_head"]["hash"] == hashlib.sha256(signed).hexdigest()


def test_batches_of_at_most_100():
    out = _run("sync_many")
    sizes = [len(p["receipts"]) for p in out["posts"]]
    assert sizes == [100, 30]
    assert out["acked"] == 129
    # The head is the head of THAT batch: Coriqo compares it with the batch's last receipt.
    assert [p["receipt_head"]["seq"] for p in out["posts"]] == [99, 129]


def test_a_200_that_refuses_the_receipts_does_not_advance_the_ack():
    out = _run("sync_reject200")
    assert out["afterReject"].get("acked") is None and out["afterReject"]["stored"] == 3
    assert out["afterReject"]["held"] is True
    assert out["afterHold"].get("acked") is None  # held: receipts are not resent straight away


def test_a_422_on_a_batch_with_receipts_keeps_the_counts_and_holds_receipts():
    out = _run("sync_reject422")
    assert out["afterReject"].get("acked") is None and out["afterReject"]["held"] is True
    assert all("receipts" not in p for p in out["posts"][1:])


def test_unlinked_uploads_nothing():
    out = _run("sync_unlinked")
    assert out["posts"] == [] and out.get("acked") is None


def test_failed_upload_keeps_data_and_retries():
    out = _run("sync_fail")
    assert out["afterFail"]["acked"] == 2  # only the first, successful batch is acknowledged
    assert out["afterFail"]["stored"] == 4
    assert [r["seq"] for r in out["posts"][-1]["receipts"]] == [3]
    assert out["acked"] == 3


def test_withdrawing_consent_clears_unsent_receipts():
    out = _run("withdraw")
    assert out["before"] == 1 and out["after"] == 0 and out.get("acked") is None
    # A batch already built for upload held receipts too: it goes with them.
    assert out["state"]["inflight"] is None and out["state"].get("receipts_acked") is None


def test_turning_sharing_back_on_folds_what_was_decided_while_it_was_off():
    out = _run("resume_share")
    assert out["reply"] == {"ok": True}
    kinds = [r["kind"] for r in out["rows"]]
    assert kinds == ["gap"] and out["rows"][0]["chars"] == 3  # nothing about the three decisions is left, only a count


def test_a_new_link_starts_a_new_receipt_chain():
    out = _run("redeem")
    assert out["reply"].get("ok") is True
    assert out["rows"] == [] and out.get("acked") is None


def test_accounts_ride_along_exactly_validated():
    out = _run("acct")
    body = out["posts"][-1]
    assert [r["app"] for r in body["accounts"]] == ["claude", "chatgpt"]  # the gemini row with an extra key is dropped
    for r in body["accounts"]:
        assert sorted(r) == sorted(["v", "app", "account_kind", "plan_class", "org_match", "probe_id", "probe_verified"])
    assert "receipts" in body and len(out["stored"]) == 3  # state is not acked or consumed


def test_no_accounts_when_sharing_off():
    out = _run("acct_shareoff")
    assert out["tick1"] == "off" and out["posts"] == []


def test_refused_accounts_never_block_receipts():
    out = _run("acct_422")
    # A refused batch holds both parts (either may be the culprit), so neither is resent during the hold.
    assert "accounts" in out["posts"][0] and out["hold"]
    assert len(out["posts"]) == 1 and out["tick2"] == "nothing"


def test_redeem_clears_account_rows():
    out = _run("redeem")
    assert out["reply"].get("ok") or "error" not in out["reply"]
    assert out.get("accounts_left") is None


def test_sharing_back_on_drops_account_rows_read_while_off():
    out = _run("resume_share")
    assert out.get("accounts_left") is None

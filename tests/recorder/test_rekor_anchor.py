"""Rekor anchoring of device checkpoints (seal-format §10.4): submit client,
key binding, offline verifier, and the Shield wiring."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from byoai.integrations.shield import SealChain, ShieldConfig
from byoai.integrations.shield_rekor import (
    ANCHOR_EVERY_S,
    RekorAnchorer,
    RekorClient,
    rekor_url_from_env,
)
from byoai.recorder.keys import load_or_create_device_key
from byoai.recorder.merkle import checkpoint_leaf_hash
from byoai.recorder.rekor_anchor import (
    ANCHOR_KEY_FILENAME,
    REKOR_PUBLIC_GOOD_PEM,
    anchored_bytes,
    load_or_create_anchor_key,
    make_binding,
    rotate_anchor_key,
    verify_binding,
    verify_rekor_anchor,
    verify_rekor_log_entry,
)
from byoai.recorder.verify import verify_bundle, verify_device_receipt

from .fake_rekor import FakeRekor

FIXTURE = Path(__file__).parent / "fixtures" / "rekor_public_good_entry_300000000.json"


def _checkpoint(key, height=3, root="ab" * 32):
    cp = {"kind": "byoai.shield.checkpoint.v1", "root_hex": root, "height": height,
          "ts": "2026-12-01T00:00:00Z", "device_id": key.device_id,
          "public_key_b64": key.public_key_b64}
    cp["sig"] = key.sign(checkpoint_leaf_hash(cp))
    return cp


@pytest.fixture
def rekor():
    return FakeRekor()


@pytest.fixture
def anchorer(tmp_path, rekor):
    key = load_or_create_device_key(tmp_path / "keys")
    clock = {"now": 1_000_000.0}
    a = RekorAnchorer(device_key=key, key_dir=tmp_path / "keys",
                      state_path=tmp_path / "sealchain.rekor.json",
                      client=RekorClient("https://fake.rekor.test", transport=rekor.transport()),
                      clock=lambda: clock["now"], background=False)
    a.clock_box = clock
    return a


@pytest.fixture
def good(anchorer):
    cp = _checkpoint(anchorer.device_key)
    anchorer.offer(cp)
    anchor = anchorer.run_once()
    assert anchor is not None
    return anchor


def _verify(anchor, rekor, **kw):
    return verify_rekor_anchor(anchor, rekor_public_key_pem=rekor.public_pem, **kw)


# -- submit client ----------------------------------------------------------


def test_request_carries_only_hash_signature_and_anchor_key(anchorer, rekor, good):
    (req,) = rekor.requests
    assert req == {"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": {
        "data": {"hash": {"algorithm": "sha256", "value": req["spec"]["data"]["hash"]["value"]}},
        "signature": {"content": req["spec"]["signature"]["content"],
                      "publicKey": {"content": req["spec"]["signature"]["publicKey"]["content"]}}}}
    cp = good["checkpoint"]
    assert req["spec"]["data"]["hash"]["value"] == hashlib.sha256(anchored_bytes(cp)).hexdigest()
    pem = base64.b64decode(req["spec"]["signature"]["publicKey"]["content"]).decode()
    assert pem == load_or_create_anchor_key(anchorer.key_dir).public_pem
    flat = json.dumps(req)
    for leaked in (cp["device_id"], cp["root_hex"], cp["public_key_b64"], '"height"'):
        assert leaked not in flat


def test_good_anchor_verifies_end_to_end(good, rekor):
    ok, problems = _verify(good, rekor)
    assert ok, problems


def test_anchor_state_file_is_private(anchorer, good):
    assert stat.S_IMODE(os.stat(anchorer.state_path).st_mode) == 0o600
    key = anchorer.key_dir / ANCHOR_KEY_FILENAME
    assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    saved = json.loads(anchorer.state_path.read_text())
    assert saved["anchors"][0]["rekor"]["inclusionProof"]["checkpoint"]
    assert saved["pending"] is None and saved["last_anchored_height"] == 3


def test_the_logs_retry_after_is_kept_and_retries_are_spread(anchorer):
    import httpx
    agents = []

    def busy(request):
        agents.append(request.headers["user-agent"])
        return httpx.Response(429, headers={"retry-after": "600"})
    anchorer.client = RekorClient("https://fake.rekor.test", transport=httpx.MockTransport(busy))
    anchorer.rand = lambda: 1.0
    anchorer.offer(_checkpoint(anchorer.device_key))
    now = anchorer.clock_box["now"]
    anchorer.run_once(now)
    assert anchorer.state["next_try_at"] == now + 900  # 600 asked for, plus half at most
    assert agents[0].startswith("byoai-runtime/")


def test_retry_with_backoff(anchorer, rekor):
    anchorer.rand = lambda: 0.0
    rekor.fail_next = 2
    anchorer.offer(_checkpoint(anchorer.device_key))
    now = anchorer.clock_box["now"]
    assert anchorer.run_once(now) is None
    assert anchorer.state["attempts"] == 1 and anchorer.state["next_try_at"] == now + 60
    assert anchorer.run_once(now + 30) is None          # not yet
    assert len(rekor.requests) == 1
    assert anchorer.run_once(now + 60) is None          # second failure
    assert anchorer.state["next_try_at"] == now + 60 + 120
    assert anchorer.run_once(now + 180) is not None
    assert anchorer.state["attempts"] == 0 and len(rekor.requests) == 3


def test_daily_and_height_gating(anchorer, rekor, good):
    now = anchorer.clock_box["now"]
    key = anchorer.device_key
    anchorer.offer(_checkpoint(key, height=3))           # same height: ignored
    assert anchorer.state["pending"] is None
    anchorer.offer(_checkpoint(key, height=2))           # lower: ignored
    assert anchorer.state["pending"] is None
    anchorer.offer(_checkpoint(key, height=9))
    assert anchorer.run_once(now + 3600) is None          # under a day since the last
    assert anchorer.run_once(now + ANCHOR_EVERY_S - 1) is None
    assert len(rekor.requests) == 1
    anchorer.offer(_checkpoint(key, height=12))          # newest replaces the queued one
    anchor = anchorer.run_once(now + ANCHOR_EVERY_S)
    assert anchor["checkpoint"]["height"] == 12 and len(rekor.requests) == 2


def test_off_switch_and_url(monkeypatch):
    assert rekor_url_from_env({}) == "https://rekor.sigstore.dev"
    assert rekor_url_from_env({"BYOAI_SHIELD_REKOR_URL": "https://r.example/"}) == "https://r.example"
    for off in ("off", "0", "false", "NO"):
        assert rekor_url_from_env({"BYOAI_SHIELD_REKOR": off}) is None


def test_off_means_no_anchorer(tmp_path):
    cfg = ShieldConfig(ledger=tmp_path / "c.jsonl", seal_path=tmp_path / "sealchain.json",
                       key_dir=tmp_path / "keys", sig_every=1)
    chain = SealChain(cfg)
    chain.stamp({"a": 1})
    assert chain.rekor is None and not chain.rekor_path.exists()


def test_sealing_never_waits_on_rekor(tmp_path, rekor):
    cfg = ShieldConfig(ledger=tmp_path / "c.jsonl", seal_path=tmp_path / "sealchain.json",
                       key_dir=tmp_path / "keys", sig_every=1, rekor_url="https://fake.rekor.test")
    chain = SealChain(cfg)
    chain.rekor.background = False
    chain.rekor.client = RekorClient("https://fake.rekor.test", transport=rekor.transport())
    chain.stamp({"a": 1})
    assert rekor.requests == []                         # queued only
    assert chain.rekor.state["pending"]["height"] == 1


def test_shield_receipt_carries_a_verifiable_anchor(tmp_path, rekor):
    cfg = ShieldConfig(ledger=tmp_path / "c.jsonl", seal_path=tmp_path / "sealchain.json",
                       key_dir=tmp_path / "keys", sig_every=1, rekor_url="https://fake.rekor.test")
    chain = SealChain(cfg)
    chain.rekor.background = False
    chain.rekor.client = RekorClient("https://fake.rekor.test", transport=rekor.transport())
    seals = [chain.stamp({"n": i}) for i in range(5)]
    assert chain.rekor.run_once() is not None
    chain.stamp({"n": 99})                              # chain grows past the anchor
    receipt = chain.receipt(seals[2])
    assert receipt["rekor"]["anchor"]["checkpoint"]["height"] == 5
    pub = chain._key.public_key_b64
    res = verify_device_receipt(receipt, pub, rekor_public_key_pem=rekor.public_pem,
                                require_rekor=True)
    assert res["ok"] and res["rekor"]["ok"], res
    # The shipped public-good key does not sign the fake log.
    res = verify_device_receipt(receipt, pub, require_rekor=True)
    assert not res["ok"] and res["checks"]["rekor"]["ok"] is False
    # Entry after the anchored height: no anchor; note by default, finding when required.
    late = chain.receipt(chain.entries[-1]["seal"])
    assert "rekor" not in late
    assert verify_device_receipt(late, pub)["ok"]
    assert verify_device_receipt(late, pub)["rekor"]["ok"] is None
    assert not verify_device_receipt(late, pub, require_rekor=True)["ok"]
    # A swapped-in proof for another entry does not pass.
    bad = copy.deepcopy(receipt)
    bad["rekor"]["proof"]["steps"][0]["sibling"] = "00" * 32
    assert not verify_device_receipt(bad, pub, rekor_public_key_pem=rekor.public_pem,
                                     require_rekor=True)["ok"]


# -- binding ----------------------------------------------------------------


def test_binding_good_and_bad(tmp_path):
    dev = load_or_create_device_key(tmp_path / "a")
    other = load_or_create_device_key(tmp_path / "b")
    ak = load_or_create_anchor_key(tmp_path / "a")
    ak2 = load_or_create_anchor_key(tmp_path / "b")
    b = make_binding(dev, ak)
    assert verify_binding(b, anchor_spki_der=ak.spki_der,
                          device_public_key_b64=dev.public_key_b64) is None
    assert "different device key" in verify_binding(
        b, anchor_spki_der=ak.spki_der, device_public_key_b64=other.public_key_b64)
    assert "different anchor key" in verify_binding(
        b, anchor_spki_der=ak2.spki_der, device_public_key_b64=dev.public_key_b64)
    assert "no key binding" in verify_binding(
        None, anchor_spki_der=ak.spki_der, device_public_key_b64=dev.public_key_b64)
    forged = dict(b, anchor_spki_sha256=ak2.spki_sha256)   # digest swapped, old sig
    assert "does not verify" in verify_binding(
        forged, anchor_spki_der=ak2.spki_der, device_public_key_b64=dev.public_key_b64)
    resigned = make_binding(other, ak)                        # signed by another device
    resigned["device_public_key_b64"] = dev.public_key_b64
    assert verify_binding(resigned, anchor_spki_der=ak.spki_der,
                          device_public_key_b64=dev.public_key_b64) is not None


def test_rotation_keeps_old_anchors_verifiable(anchorer, rekor, good):
    old_spki = load_or_create_anchor_key(anchorer.key_dir).spki_sha256
    new = rotate_anchor_key(anchorer.key_dir)
    assert new.spki_sha256 != old_spki
    assert (anchorer.key_dir / f".rotated-{old_spki[:16]}.{ANCHOR_KEY_FILENAME}").exists()
    anchorer.offer(_checkpoint(anchorer.device_key, height=20))
    second = anchorer.run_once(anchorer.clock_box["now"] + ANCHOR_EVERY_S)
    assert len(anchorer.state["bindings"]) == 2
    for a in (good, second):
        ok, problems = _verify(a, rekor)
        assert ok, problems


# -- verifier ---------------------------------------------------------------


def _body(anchor):
    return json.loads(base64.b64decode(anchor["rekor"]["body"]))


def _set_body(anchor, doc):
    anchor["rekor"]["body"] = base64.b64encode(
        json.dumps(doc, separators=(",", ":")).encode()).decode()


def _tamper(good, fn):
    a = copy.deepcopy(good)
    fn(a)
    return a


def _flip_hex(h):
    return ("0" if h[0] != "0" else "1") + h[1:]


TAMPERS = {
    "body hash": lambda a: _set_body(a, {**_body(a), "spec": {**_body(a)["spec"], "data": {
        "hash": {"algorithm": "sha256", "value": "00" * 32}}}}),
    "body extra field": lambda a: _set_body(a, {**_body(a), "spec": {**_body(a)["spec"], "data": {
        **_body(a)["spec"]["data"], "content": "aGk="}}}),
    "SET": lambda a: a["rekor"].update(signedEntryTimestamp=a["rekor"]["signedEntryTimestamp"][:-8] + "AAAAAAA="),
    "integratedTime": lambda a: a["rekor"].update(integratedTime=a["rekor"]["integratedTime"] + 1),
    "logIndex": lambda a: a["rekor"].update(logIndex=a["rekor"]["logIndex"] + 1),
    "proof hash": lambda a: a["rekor"]["inclusionProof"]["hashes"].__setitem__(
        0, _flip_hex(a["rekor"]["inclusionProof"]["hashes"][0])),
    "proof index": lambda a: a["rekor"]["inclusionProof"].update(
        logIndex=a["rekor"]["inclusionProof"]["logIndex"] + 1),
    "root": lambda a: a["rekor"]["inclusionProof"].update(
        rootHash=_flip_hex(a["rekor"]["inclusionProof"]["rootHash"])),
    "note": lambda a: a["rekor"]["inclusionProof"].update(
        checkpoint=a["rekor"]["inclusionProof"]["checkpoint"].replace("\n7\n", "\n8\n", 1)),
    "checkpoint (digest)": lambda a: a["checkpoint"].update(height=a["checkpoint"]["height"] + 1),
    "checkpoint sig": lambda a: a["checkpoint"].update(sig=a["checkpoint"]["sig"][:-6] + "AAAAA="),
    "binding missing": lambda a: a.pop("binding"),
    "binding sig": lambda a: a["binding"].update(sig=a["binding"]["sig"][:-6] + "AAAAA="),
    "type": lambda a: a.update(type="sigstore_rekor"),
}


@pytest.mark.parametrize("name", sorted(TAMPERS))
def test_tampered_anchor_fails(good, rekor, name):
    ok, problems = _verify(_tamper(good, TAMPERS[name]), rekor)
    assert not ok and problems, name


def test_entry_key_swapped_for_attacker_key(good, rekor, tmp_path):
    """An attacker re-signs the hash with their own anchor key and gets it
    logged; without a device binding for that key it must fail."""
    from byoai.recorder.rekor_anchor import build_hashedrekord_request

    evil = load_or_create_anchor_key(tmp_path / "evil")
    req = build_hashedrekord_request(evil, anchored_bytes(good["checkpoint"]))
    uuid, entry = rekor.add(req)
    from byoai.recorder.rekor_anchor import make_anchor
    forged = make_anchor(good["checkpoint"], good["binding"], uuid, entry)
    ok, problems = _verify(forged, rekor)
    assert not ok and any("different anchor key" in p for p in problems)


def test_checkpoint_from_another_device(good, rekor, tmp_path):
    other = load_or_create_device_key(tmp_path / "other")
    a = copy.deepcopy(good)
    a["checkpoint"] = _checkpoint(other)
    ok, problems = _verify(a, rekor)
    assert not ok


def test_pinned_device_key(good, rekor, tmp_path):
    other = load_or_create_device_key(tmp_path / "other")
    assert _verify(good, rekor, pinned_device_public_key_b64=good["checkpoint"]["public_key_b64"])[0]
    ok, problems = _verify(good, rekor, pinned_device_public_key_b64=other.public_key_b64)
    assert not ok and any("pinned" in p for p in problems)


def test_wrong_pinned_rekor_key(good, rekor):
    assert not verify_rekor_anchor(good)[0]               # default public-good key
    assert not verify_rekor_anchor(good, rekor_public_key_pem=FakeRekor().public_pem)[0]
    assert not verify_rekor_anchor(good, rekor_public_key_pem="not a key")[0]


GARBAGE = [None, 0, "x", [], {}, {"type": "rekor_hashedrekord_v1"},
           {"type": "rekor_hashedrekord_v1", "checkpoint": "x", "rekor": []},
           {"type": "rekor_hashedrekord_v1", "checkpoint": {"public_key_b64": 1}}]


@pytest.mark.parametrize("junk", GARBAGE)
def test_garbage_never_raises(junk, rekor):
    ok, problems = verify_rekor_anchor(junk, rekor_public_key_pem=rekor.public_pem)
    assert ok is False and problems


def test_field_garbage_never_raises(good, rekor):
    """Every leaf field of a good anchor replaced by junk values: never raises,
    never passes."""
    def paths(node, prefix=()):
        if isinstance(node, dict):
            for k, v in node.items():
                yield from paths(v, (*prefix, k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from paths(v, (*prefix, i))
        yield prefix

    for p in list(paths(good)):
        if not p:
            continue
        for junk in (None, -1, 2**70, "", "zz", [], {}, True, "—\n\n"):
            a = copy.deepcopy(good)
            node = a
            for k in p[:-1]:
                node = node[k]
            if node[p[-1]] == junk:
                continue
            node[p[-1]] = junk
            ok, problems = _verify(a, rekor)
            if p in (("rekor", "uuid"),):
                continue                                 # uuid is informational
            assert ok is False, (p, junk)


# -- real public-good entry (read-only fixture) -----------------------------


def test_real_public_good_entry_log_checks():
    """Rekor log index 300000000 (a hashedrekord, fetched read-only): the SET,
    RFC 6962 inclusion and the signed log checkpoint verify with the shipped
    public-good key, and any tamper breaks them."""
    from byoai.recorder.rekor_anchor import make_anchor

    uuid, entry = next(iter(json.loads(FIXTURE.read_text()).items()))
    rekor = make_anchor({}, {}, uuid, entry)["rekor"]
    assert verify_rekor_log_entry(rekor, REKOR_PUBLIC_GOOD_PEM) == []
    assert verify_rekor_log_entry(rekor, FakeRekor().public_pem)
    for field in ("integratedTime", "logIndex"):
        bad = dict(rekor, **{field: rekor[field] + 1})
        assert verify_rekor_log_entry(bad, REKOR_PUBLIC_GOOD_PEM)
    bad = copy.deepcopy(rekor)
    bad["inclusionProof"]["hashes"][3] = _flip_hex(bad["inclusionProof"]["hashes"][3])
    assert verify_rekor_log_entry(bad, REKOR_PUBLIC_GOOD_PEM)
    # As a whole anchor it is not ours: its key is a certificate, not a bound key.
    ok, _ = verify_rekor_anchor({"type": "rekor_hashedrekord_v1", "rekor": rekor},
                                b"\x00" * 32, device_public_key_b64="AAAA")
    assert not ok


# -- bundle path (_verify_anchor) -------------------------------------------


def _bundle_with_epoch_anchor(tmp_path, rekor, anchor_type="rekor_hashedrekord_v1"):
    from byoai.recorder.rekor_anchor import build_hashedrekord_request, make_anchor

    dev = load_or_create_device_key(tmp_path / "keys")
    root = hashlib.sha256(b"epoch").digest()
    epoch = {"epoch_index": 0, "root": root.hex(), "anchor": {"type": "none"}}
    if anchor_type == "rekor_hashedrekord_v1":
        ak = load_or_create_anchor_key(tmp_path / "keys")
        uuid, entry = rekor.add(build_hashedrekord_request(ak, root))
        receipt = make_anchor({}, make_binding(dev, ak), uuid, entry)
        receipt.pop("checkpoint")
        epoch["anchor"] = {"type": anchor_type, "receipt": receipt}
    return {"device": {"public_key_b64": dev.public_key_b64}, "entries": [],
            "checkpoints": [], "epochs": [epoch]}, dev


def test_bundle_epoch_rekor_anchor(tmp_path, rekor):
    bundle, dev = _bundle_with_epoch_anchor(tmp_path, rekor)
    rep = verify_bundle(bundle, rekor_public_key_pem=rekor.public_pem, require_rekor=True)
    assert rep.anchors_checked == 1 and rep.bad_anchors == [], rep.notes
    # wrong Rekor key, wrong pinned device key
    rep = verify_bundle(bundle, require_rekor=True)
    assert rep.bad_anchors == [0] and not rep.ok
    other = load_or_create_device_key(tmp_path / "other")
    rep = verify_bundle(bundle, rekor_public_key_pem=rekor.public_pem,
                        pinned_device_public_key_b64=other.public_key_b64)
    assert 0 in rep.bad_anchors
    # a tampered epoch root
    bundle["epochs"][0]["root"] = "11" * 32
    rep = verify_bundle(bundle, rekor_public_key_pem=rekor.public_pem)
    assert rep.bad_anchors == [0]


def test_bundle_missing_rekor_with_and_without_require(tmp_path, rekor):
    bundle, _ = _bundle_with_epoch_anchor(tmp_path, rekor, anchor_type="none")
    rep = verify_bundle(bundle)
    assert rep.bad_anchors == []
    rep = verify_bundle(bundle, require_rekor=True)
    assert rep.bad_anchors == [0] and not rep.ok


def test_require_rekor_cannot_be_switched_off_by_deleting_data(tmp_path, rekor):
    # Adversarial review: an empty bundle, or one whose epochs were stripped, used to
    # pass require_rekor because the check only ran inside the per-epoch loop.
    dev = load_or_create_device_key(tmp_path / "keys")
    empty = {"device": {"public_key_b64": dev.public_key_b64}, "entries": [],
             "checkpoints": [], "epochs": []}
    rep = verify_bundle(empty, require_rekor=True)
    assert not rep.ok and rep.rekor_unanchored
    assert verify_bundle(empty).rekor_unanchored == []  # only when asked
    # an anchored epoch alone does not cover a bundle with no checkpoints
    bundle, _ = _bundle_with_epoch_anchor(tmp_path / "b", rekor)
    rep = verify_bundle(bundle, rekor_public_key_pem=rekor.public_pem, require_rekor=True)
    assert not rep.ok and rep.rekor_unanchored


def test_receipt_verifier_never_raises_on_deep_nesting(tmp_path):
    pk = load_or_create_device_key(tmp_path / "k").public_key_b64
    deep: list = []
    d = deep
    for _ in range(100_000):
        n: list = []
        d.append(n)
        d = n
    for rec in ({"kind": "byoai.receipt.v2", "payload": {"x": deep}},
                {"kind": "byoai.receipt.v2", "payload": {"a": 1},
                 "merkle": {"checkpoint": {"sig": "x", "x": deep}}}):
        assert verify_device_receipt(rec, pk, require_rekor=True)["ok"] is False


# -- 409 Conflict: the log already holds this entry --------------------------


def _preload(anchorer, rekor, cp):
    """The log already holds this checkpoint's entry (e.g. an earlier submit
    reached the log but its answer was lost)."""
    from byoai.recorder.rekor_anchor import build_hashedrekord_request

    key = load_or_create_anchor_key(anchorer.key_dir)
    req = build_hashedrekord_request(key, anchored_bytes(cp))
    uuid, _ = rekor.add(req)
    rekor.by_key[rekor.entry_key(req)] = uuid
    return uuid


def test_conflict_fetches_and_stores_existing_entry(anchorer, rekor):
    rekor.conflict_on_duplicate = True
    cp = _checkpoint(anchorer.device_key)
    uuid = _preload(anchorer, rekor, cp)
    anchorer.offer(cp)
    anchor = anchorer.run_once()
    assert anchor is not None and anchor["rekor"]["uuid"] == uuid
    assert anchorer.state["last_anchored_height"] == 3 and anchorer.state["pending"] is None
    ok, problems = _verify(anchor, rekor)
    assert ok, problems


def test_conflict_with_someone_elses_entry_is_retried(anchorer, rekor):
    from byoai.recorder.rekor_anchor import build_hashedrekord_request

    rekor.conflict_on_duplicate = True
    cp = _checkpoint(anchorer.device_key)
    uuid = _preload(anchorer, rekor, cp)
    other = _checkpoint(anchorer.device_key, root="cd" * 32)
    _, wrong = rekor.add(build_hashedrekord_request(
        load_or_create_anchor_key(anchorer.key_dir), anchored_bytes(other)))
    rekor.answer_for[uuid] = wrong
    anchorer.offer(cp)
    assert anchorer.run_once() is None
    assert "not this anchor's entry" in anchorer.state["last_error"]
    assert anchorer.state["attempts"] == 1 and anchorer.state["anchors"] == []


def test_conflict_without_location_is_an_error():
    import httpx

    from byoai.integrations.shield_rekor import RekorError

    def handler(request):
        return httpx.Response(409, json={"code": 409})

    client = RekorClient("https://fake.rekor.test", transport=httpx.MockTransport(handler))
    with pytest.raises(RekorError, match="location"):
        client.submit({"spec": {}})

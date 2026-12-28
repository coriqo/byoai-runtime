"""Signed policy (coriqo.policy.v1): a host verifies, pins, acknowledges and, once
it has seen a valid signature, refuses payment calls it can no longer verify."""

from __future__ import annotations

import asyncio
import base64
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from byoai.errors import MandateDeniedError
from byoai.recorder import policy_signature as ps
from byoai.recorder.coriqo_async import (
    ENFORCEMENT_PREFIX,
    AsyncCoriqoAgentsClient,
    RetryPolicy,
)
from byoai.recorder.denial_latch import DenialLatch, use_denial_latch
from byoai.recorder.governed_tool import governed_tool, use_gate
from byoai.recorder.identity import CoriqoIdentity
from byoai.recorder.keys import load_or_create_device_key
from byoai.recorder.mandate import (
    Allow,
    Deny,
    MandateGate,
    ProposedAction,
    Reason,
    coriqo_mandate_source,
)

AGENT = "3f2a9c1e-0b7d-4f4e-9a55-1d6c2b8e7a10"
BASE = "https://coriqo.test"
VECTORS = json.loads((Path(__file__).parents[1] / "fixtures/policy_vectors.json").read_text())
PAY = ProposedAction(tool="pay", asset={"amount_usd": 5})


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_vectors_verify(vector):
    body = json.loads(vector["response_body"])
    assert ps.policy_sha256(body) == vector["sha256"]
    message = ps.signed_message(body["agent_id"], vector["seq"], vector["sha256"])
    assert message == vector["signed_message"].encode()
    for algorithm, signature in vector["signatures"].items():
        pem = VECTORS["public_keys"][algorithm]
        assert ps.verify_signature(algorithm, pem, signature, message)
        assert not ps.verify_signature(algorithm, pem, signature, message + b" ")


def _pem(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


class Server:
    """A Coriqo that signs what it serves."""

    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.key_id = "k1"
        self.signing = True
        self.corrupt = False
        self.keys_status = 200
        self.ack_status = 200
        self.acks: list[dict] = []
        self.key_fetches = 0
        self.not_modified = False
        self.seq = 0
        self.last_sha = None
        self.replay_seq: int | None = None
        self.body: dict = {
            "agent_id": AGENT,
            "status": "active",
            "allowed_tools": ["pay", "search"],
            "mandate_version_id": "mv-1",
            "mandate_enforcement": "enforce",
            "max_staleness_s": 60,
            "max_transaction_usd": 100.0,
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"{ENFORCEMENT_PREFIX}/policy-keys":
            self.key_fetches += 1
            if self.keys_status != 200:
                return httpx.Response(self.keys_status, json={"detail": "no"})
            return httpx.Response(200, json={"keys": [
                {"key_id": self.key_id, "algorithm": "ed25519", "public_key_pem": _pem(self.key)}]})
        if path.endswith("/policy-applied"):
            self.acks.append(json.loads(request.content))
            if self.ack_status != 200:
                return httpx.Response(self.ack_status, json={"detail": "no"})
            return httpx.Response(200, json={"recorded": True})
        headers = {"etag": '"v1"'}
        if self.signing:
            sha = ps.policy_sha256(self.body)
            if sha != self.last_sha:  # as Coriqo does: a new number when the policy changes
                self.seq, self.last_sha = self.seq + 1, sha
            seq = self.seq if self.replay_seq is None else self.replay_seq
            signature = self.key.sign(ps.signed_message(AGENT, seq, sha))
            if self.corrupt:
                signature = bytes(64)
            headers |= {
                "X-Coriqo-Policy-SHA256": sha,
                "X-Coriqo-Policy-Signature": base64.b64encode(signature).decode(),
                "X-Coriqo-Policy-Key": f"ed25519;{self.key_id}",
                "X-Coriqo-Policy-Sequence": str(seq),
            }
        if self.not_modified and request.headers.get("if-none-match"):
            return httpx.Response(304, headers=headers)
        return httpx.Response(200, headers=headers, json=self.body | {"served_at": "2026-01-01T00:00:00Z"})


def _client(server, tmp_path) -> AsyncCoriqoAgentsClient:
    identity = CoriqoIdentity.from_device(
        base_url=BASE, device_id="d1", tenant_slug="acme",
        signer=load_or_create_device_key(tmp_path / "keys"))
    return AsyncCoriqoAgentsClient(
        identity,
        http_client=httpx.AsyncClient(base_url=BASE, transport=httpx.MockTransport(server)),
        retry=RetryPolicy(attempts=1),
        policy_pins_path=tmp_path / "pins.json",
    )


def _gate(server, tmp_path) -> MandateGate:
    return MandateGate(coriqo_mandate_source(_client(server, tmp_path), AGENT), agent_id=AGENT)


def refresh(gate: MandateGate) -> None:
    async def go():
        await gate.refresh()
        await gate.drain_acknowledgements()

    asyncio.run(go())


def test_a_good_signature_allows_pins_and_acknowledges_once(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.not_modified = True
    refresh(gate)

    verdict = gate.decide(PAY)
    assert isinstance(verdict, Allow)
    assert verdict.policy_sha256 == ps.policy_sha256(server.body)
    assert [a["signature_verified"] for a in server.acks] == [True]
    assert server.acks[0]["sha256"] == verdict.policy_sha256
    assert server.acks[0]["runtime_version"]
    assert server.key_fetches == 1
    pins = json.loads((tmp_path / "pins.json").read_text())
    assert "k1" in pins[f"{BASE}|acme"]["keys"]


def test_a_server_that_never_signs_behaves_as_before(tmp_path):
    server = Server()
    server.signing = False
    gate = _gate(server, tmp_path)
    refresh(gate)
    verdict = gate.decide(PAY)
    assert isinstance(verdict, Allow) and verdict.policy_sha256 is None
    assert server.acks == [] and server.key_fetches == 0
    assert not (tmp_path / "pins.json").exists()


@pytest.mark.parametrize("break_it", ["corrupt", "missing", "tampered_limits"])
def test_after_a_valid_signature_a_bad_or_missing_one_refuses_payments_only(tmp_path, break_it):
    server = Server()
    refresh(_gate(server, tmp_path))
    if break_it == "corrupt":
        server.corrupt = True
    elif break_it == "missing":
        server.signing = False
    else:  # limits stripped and nothing to prove it: the held limits still count
        server.signing = False
        del server.body["max_transaction_usd"]
    gate = _gate(server, tmp_path)  # a restart: the memory is the pin file
    refresh(gate)

    verdict = gate.decide(PAY)
    assert isinstance(verdict, Deny) and verdict.reason == Reason.POLICY_UNVERIFIED
    assert gate.limits_payments()
    assert isinstance(gate.decide("search"), Allow)


def test_the_refusal_is_not_latched_and_lifts_when_the_signature_returns(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)

    @governed_tool(asset=lambda a: {"amount_usd": 5} if a["money"] else None)
    def pay(money: bool) -> str:
        return "ran"

    with use_gate(gate), use_denial_latch(DenialLatch()):
        server.corrupt = True
        refresh(gate)
        for _ in range(4):
            with pytest.raises(MandateDeniedError):
                pay(True)
        assert pay(False) == "ran"
        server.corrupt = False
        refresh(gate)
        assert pay(True) == "ran"


def test_a_changed_key_under_a_pinned_id_is_recorded_and_not_accepted(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.key = Ed25519PrivateKey.generate()
    server.body["allowed_tools"] = ["pay"]
    refresh(gate)

    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    scope = json.loads((tmp_path / "pins.json").read_text())[f"{BASE}|acme"]
    assert scope["keys"]["k1"]["public_key_pem"] != _pem(server.key)
    assert scope["changes"][0]["key_id"] == "k1"
    assert server.acks[-1]["signature_verified"] is False


@pytest.mark.parametrize("status", [404, 503])
def test_key_and_ack_failures_never_break_refresh_or_refuse_a_first_seen_policy(tmp_path, status):
    server = Server()
    server.keys_status = server.ack_status = status
    gate = _gate(server, tmp_path)
    refresh(gate)
    refresh(gate)
    assert gate.last_refresh_error is None
    assert isinstance(gate.decide(PAY), Allow)


def test_a_signature_for_another_agent_is_refused(tmp_path):
    server = Server()
    refresh(_gate(server, tmp_path))
    server.body["agent_id"] = "someone-else"
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED


def test_an_unreadable_pin_file_is_not_replaced_and_refuses_payments(tmp_path):
    (tmp_path / "pins.json").write_text("{not json")
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert (tmp_path / "pins.json").read_text() == "{not json"


def test_a_first_signature_on_a_304_is_fetched_verified_and_acknowledged(tmp_path):
    """The server starts signing while this host holds an unsigned, unchanged mandate."""
    server = Server()
    server.signing = False
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing = server.not_modified = True
    refresh(gate)
    refresh(gate)
    assert gate.decide(PAY).policy_sha256 == ps.policy_sha256(server.body)
    assert [a["signature_verified"] for a in server.acks] == [True]


def test_a_304_naming_another_policy_than_the_one_held_fetches_it(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.not_modified = True
    server.body["new_field"] = 1  # changes the body, not the ETag
    refresh(gate)
    assert gate.decide(PAY).policy_sha256 == ps.policy_sha256(server.body)
    assert len(server.acks) == 2


def test_an_agent_never_verified_here_is_refused_payments_even_with_no_limits(tmp_path):
    server = Server()
    refresh(_gate(server, tmp_path))
    scope = json.loads((tmp_path / "pins.json").read_text())
    scope[f"{BASE}|acme"]["limits"] = {}
    (tmp_path / "pins.json").write_text(json.dumps(scope))
    server.signing = False
    del server.body["max_transaction_usd"]
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert gate.decide("search").reason == Reason.POLICY_UNVERIFIED


def test_a_policy_verified_as_unlimited_still_lets_assets_move_when_unsigned(tmp_path):
    server = Server()
    del server.body["max_transaction_usd"]
    refresh(_gate(server, tmp_path))
    server.signing = False
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert isinstance(gate.decide(PAY), Allow)


def _signed_headers(key, body) -> dict[str, str]:
    sha = ps.policy_sha256(body)
    return {
        "x-coriqo-policy-sha256": sha,
        "x-coriqo-policy-signature": base64.b64encode(
            key.sign(ps.signed_message(body["agent_id"], 1, sha))).decode(),
        "x-coriqo-policy-key": "ed25519;k1",
        "x-coriqo-policy-sequence": "1",
    }


def test_agents_checked_at_once_share_one_key_fetch_and_all_verify(tmp_path):
    key = Ed25519PrivateKey.generate()
    fetches = []

    async def fetch():
        fetches.append(1)
        await asyncio.sleep(0.01)
        return [{"key_id": "k1", "algorithm": "ed25519", "public_key_pem": _pem(key)}]

    async def go():
        verifier = ps.PolicyVerifier(tmp_path / "pins.json", "s", fetch)
        bodies = [{"agent_id": a} for a in ("a", "b", "c")]
        return await asyncio.gather(
            *(verifier.check(b["agent_id"], b, _signed_headers(key, b)) for b in bodies))

    assert [c.verified for c in asyncio.run(go())] == [True] * 3
    assert len(fetches) == 1


def test_a_failed_key_fetch_is_not_acknowledged_as_a_bad_signature(tmp_path):
    """Coriqo keeps the first acknowledgement of a hash for good."""
    server = Server()
    server.keys_status = 503
    client = _client(server, tmp_path)
    now = [0.0]
    client._policy._clock = lambda: now[0]
    gate = MandateGate(coriqo_mandate_source(client, AGENT), agent_id=AGENT)
    refresh(gate)
    now[0] = 30.0  # inside the refetch pause: still not known
    refresh(gate)
    assert server.acks == []
    server.keys_status = 200
    now[0] = 100.0
    refresh(gate)
    assert [a["signature_verified"] for a in server.acks] == [True]


def test_pins_that_cannot_be_saved_still_hold_in_this_process(tmp_path, monkeypatch):
    (tmp_path / "pins.json").write_text("{}")

    def refuse(*_a):
        raise OSError("read-only")

    server = Server()
    gate = _gate(server, tmp_path)
    monkeypatch.setattr(ps.os, "replace", refuse)
    refresh(gate)
    server.signing = False
    refresh(gate)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED


def test_a_body_that_cannot_be_hashed_changes_nothing_before_a_first_signature(tmp_path):
    async def none():
        return []

    verifier = ps.PolicyVerifier(tmp_path / "pins.json", "s", none)
    headers = {"x-coriqo-policy-sha256": "0" * 64}
    check = asyncio.run(verifier.check("a", {"agent_id": "a", "n": float("nan")}, headers))
    assert check.problem is None


def _pins(tmp_path) -> dict:
    return json.loads((tmp_path / "pins.json").read_text())[f"{BASE}|acme"]


def _edit_pins(tmp_path, change) -> None:
    doc = json.loads((tmp_path / "pins.json").read_text())
    change(doc[f"{BASE}|acme"])
    (tmp_path / "pins.json").write_text(json.dumps(doc))


def _verified_then_stripped(tmp_path) -> Server:
    """A verified, limited policy on record, then a server that stops limiting."""
    server = Server()
    refresh(_gate(server, tmp_path))
    del server.body["max_transaction_usd"]
    return server


def _assert_everything_refused(gate) -> None:
    """The payment map is unknown here, so no call is shown to move nothing."""
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert gate.limits_payments()
    assert gate.decide("search").reason == Reason.POLICY_UNVERIFIED


def _assert_payments_refused(gate) -> None:
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert gate.limits_payments()
    assert isinstance(gate.decide("search"), Allow)


def test_a_deeply_nested_body_refuses_payments(tmp_path):
    server = _verified_then_stripped(tmp_path)
    body = json.dumps({"agent_id": AGENT, "status": "active"})[:-1]
    deep = body + ', "deep": ' + "[" * 3000 + "]" * 3000 + "}"

    def nested(request):
        answer = server(request)
        if request.url.path.endswith("/mandate"):
            return httpx.Response(200, headers=answer.headers, content=deep.encode())
        return answer

    gate = _gate(nested, tmp_path)
    try:
        refresh(gate)
    except RecursionError:
        # Before Python 3.12 the response itself cannot be read: a failed
        # refresh, the same as an unreachable server. Nothing is applied.
        assert gate.snapshot is None
        return
    _assert_everything_refused(gate)


@pytest.mark.parametrize("error", [RecursionError, KeyError, RuntimeError])
def test_any_error_in_the_check_refuses_payments(tmp_path, monkeypatch, error):
    server = _verified_then_stripped(tmp_path)

    async def broken(*_args):
        raise error("boom")

    monkeypatch.setattr(ps.PolicyVerifier, "_verify", broken)
    gate = _gate(server, tmp_path)
    refresh(gate)
    _assert_everything_refused(gate)


@pytest.mark.parametrize("damage", [
    "[" * 100_000,
    json.dumps({f"{BASE}|acme": []}),
    json.dumps({f"{BASE}|acme": {"keys": []}}),
    "[]",
], ids=["too_deep", "scope_not_an_object", "keys_not_an_object", "not_an_object"])
def test_a_damaged_pin_file_refuses_payments_and_is_left_alone(tmp_path, damage):
    (tmp_path / "pins.json").write_text(damage)
    server = Server()
    del server.body["max_transaction_usd"]
    gate = _gate(server, tmp_path)
    refresh(gate)
    _assert_everything_refused(gate)
    assert (tmp_path / "pins.json").read_text() == damage


def test_a_pin_file_that_turns_unreadable_during_a_key_fetch_is_not_written_over(tmp_path):
    key = Ed25519PrivateKey.generate()

    async def fetch():
        (tmp_path / "pins.json").write_text("{broken")
        return [{"key_id": "k1", "algorithm": "ed25519", "public_key_pem": _pem(key)}]

    verifier = ps.PolicyVerifier(tmp_path / "pins.json", "s", fetch)
    body = {"agent_id": "a"}
    check = asyncio.run(verifier.check("a", body, _signed_headers(key, body)))
    assert not check.verified and check.held_payments
    assert (tmp_path / "pins.json").read_text() == "{broken"


def test_a_key_pinned_during_a_fetch_is_not_overwritten(tmp_path):
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pinned = {"algorithm": "ed25519", "public_key_pem": _pem(other)}

    async def fetch():  # another process pins k1 while this one is asking
        (tmp_path / "pins.json").write_text(json.dumps({"s": {"keys": {"k1": pinned}}}))
        return [{"key_id": "k1", "algorithm": "ed25519", "public_key_pem": _pem(key)}]

    verifier = ps.PolicyVerifier(tmp_path / "pins.json", "s", fetch)
    body = {"agent_id": "a"}
    check = asyncio.run(verifier.check("a", body, _signed_headers(key, body)))
    assert not check.verified
    assert check.problem and check.held_payments  # this server is now known to sign
    assert json.loads((tmp_path / "pins.json").read_text())["s"]["keys"]["k1"] == pinned


def test_a_new_key_id_is_pending_until_an_operator_approves_it(tmp_path, caplog):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.key, server.key_id = Ed25519PrivateKey.generate(), "k2"
    server.body["allowed_tools"] = ["pay", "search", "new"]
    refresh(gate)

    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert list(_pins(tmp_path)["keys"]) == ["k1"]
    assert _pins(tmp_path)["pending"]["k2"]["public_key_pem"] == _pem(server.key)
    assert server.acks[-1]["signature_verified"] is False
    assert 'move it from "pending" to "keys"' in caplog.text

    _edit_pins(tmp_path, lambda s: s["keys"].update(k2=s["pending"].pop("k2")))
    refresh(gate)
    assert isinstance(gate.decide(PAY), Allow)
    assert server.acks[-1]["signature_verified"] is True
    assert server.acks[-1]["seq"] == server.acks[-2]["seq"] == 2


def test_removing_the_pinned_keys_keeps_the_limits_until_a_key_verifies(tmp_path):
    server = _verified_then_stripped(tmp_path)
    _edit_pins(tmp_path, lambda s: s.pop("keys"))
    server.signing = False
    gate = _gate(server, tmp_path)
    refresh(gate)
    _assert_payments_refused(gate)


def test_the_sequence_is_persisted_and_acknowledged(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.body["allowed_tools"] = ["pay"]
    refresh(gate)
    assert [a["seq"] for a in server.acks] == [1, 2]
    assert _pins(tmp_path)["seq"][AGENT] == {"seq": 2, "sha256": ps.policy_sha256(server.body)}


@pytest.mark.parametrize("replayed", [1, 2], ids=["older", "same_number_other_policy"])
def test_an_older_or_conflicting_policy_never_replaces_the_newer_one(tmp_path, replayed):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.body["allowed_tools"] = ["search"]
    refresh(gate)
    held = gate.snapshot
    server.body["allowed_tools"] = ["pay", "search", "delete"]
    server.replay_seq = replayed

    async def go():
        return await gate.refresh_safely()

    assert asyncio.run(go()) is False
    assert gate.snapshot is held  # not replaced, and not counted as fresh
    assert "sequence" in str(gate.last_refresh_error)
    assert len(server.acks) == 2
    assert _pins(tmp_path)["seq"][AGENT]["seq"] == 2


def test_an_older_policy_with_no_newer_one_held_refuses_payments(tmp_path):
    server = Server()
    server.seq = 4
    refresh(_gate(server, tmp_path))
    server.replay_seq = 3
    del server.body["max_transaction_usd"]
    gate = _gate(server, tmp_path)  # a restart: nothing held, the number is on disk
    refresh(gate)
    _assert_payments_refused(gate)
    assert len(server.acks) == 1

    # Coriqo restored from a backup: the operator removes the recorded number.
    _edit_pins(tmp_path, lambda s: s["seq"].pop(AGENT))
    refresh(gate)
    assert isinstance(gate.decide(PAY), Allow)


def test_a_304_with_a_new_number_for_the_held_policy_records_it(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.seq, server.not_modified = 3, True  # changed and changed back, unseen here
    refresh(gate)
    assert _pins(tmp_path)["seq"][AGENT]["seq"] == 3


@pytest.mark.parametrize("value", [None, "0", "-1", "1.0", "01", "9" * 5000, "2"])
def test_a_missing_or_altered_sequence_does_not_verify(tmp_path, value):
    server = Server()
    refresh(_gate(server, tmp_path))

    def altered(request):
        answer = server(request)
        if value is None:
            answer.headers.pop("x-coriqo-policy-sequence", None)
        elif "x-coriqo-policy-sequence" in answer.headers:
            answer.headers["x-coriqo-policy-sequence"] = value
        return answer

    gate = _gate(altered, tmp_path)
    refresh(gate)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED
    assert _pins(tmp_path)["seq"][AGENT]["seq"] == 1


def test_an_older_policy_is_refused_payments_even_when_the_newest_had_no_limits(tmp_path):
    server = Server()
    del server.body["max_transaction_usd"]
    server.seq = 4
    refresh(_gate(server, tmp_path))
    server.replay_seq = 3
    gate = _gate(server, tmp_path)
    refresh(gate)
    _assert_payments_refused(gate)


def test_a_held_policy_older_than_the_one_offered_is_not_kept_as_the_newer(tmp_path):
    """Another process on this host verified number 9; this one holds 1 and is sent 2."""
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    _edit_pins(tmp_path, lambda s: s["seq"].update({AGENT: {"seq": 9, "sha256": "0" * 64}}))
    server.body["allowed_tools"] = ["pay", "search", "new"]
    refresh(gate)
    _assert_payments_refused(gate)
    assert _pins(tmp_path)["seq"][AGENT]["seq"] == 9


def test_two_writers_of_one_pin_file_do_not_lose_each_others_numbers(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "pins.json"
    agents = [f"agent-{n}" for n in range(8)]

    async def fetch():
        return [{"key_id": "k1", "algorithm": "ed25519", "public_key_pem": _pem(key)}]

    def work(agent):  # its own verifier, as another process would have
        verifier = ps.PolicyVerifier(path, "s", fetch)
        for seq in range(1, 16):
            body = {"agent_id": agent, "n": seq}
            sha = ps.policy_sha256(body)
            signature = key.sign(ps.signed_message(agent, seq, sha))
            check = asyncio.run(verifier.check(agent, body, {
                "x-coriqo-policy-sha256": sha,
                "x-coriqo-policy-signature": base64.b64encode(signature).decode(),
                "x-coriqo-policy-key": "ed25519;k1",
                "x-coriqo-policy-sequence": str(seq),
            }))
            assert check.verified

    with ThreadPoolExecutor(len(agents)) as pool:
        list(pool.map(work, agents))
    recorded = json.loads(path.read_text())["s"]["seq"]
    assert {a: r["seq"] for a, r in recorded.items()} == dict.fromkeys(agents, 15)


def test_after_a_replay_payments_are_refused_once_the_held_policy_ages_out(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.body["allowed_tools"] = ["pay", "search"]
    refresh(gate)
    server.body["allowed_tools"] = ["pay", "search", "delete"]
    server.replay_seq = 1
    assert asyncio.run(gate.refresh_safely()) is False
    assert isinstance(gate.decide(PAY), Allow)  # still inside its budget

    clock = gate._clock
    gate._clock = lambda: clock() + 10_000
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED

    server.replay_seq = None
    refresh(gate)
    gate._clock = clock
    assert isinstance(gate.decide(PAY), Allow)


def test_an_unverifiable_policy_cannot_widen_what_the_held_one_allows(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing = False
    server.body |= {
        "allowed_tools": ["pay", "search", "delete_account"], "approval_required_tools": ["wire"],
        "resolved_approvals": {"x": "approved"}, "mandate_enforcement": "observe",
        "max_transaction_usd": 1_000_000.0, "max_staleness_s": 86400, "mandate_version_id": "mv-9",
    }
    refresh(gate)
    held = gate.snapshot
    assert held.allowed_tools == ("pay", "search")
    assert held.approval_required_tools == () and held.resolved_approvals == {}
    assert (held.mandate_enforcement, held.max_transaction_usd, held.max_staleness_s) == ("enforce", 100.0, 60)
    assert held.mandate_version_id == "mv-1"
    assert isinstance(gate.decide("delete_account"), Deny)
    assert gate.decide(PAY).reason == Reason.POLICY_UNVERIFIED


def test_an_unverifiable_policy_can_still_restrict(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing = False
    server.body |= {"status": "suspended", "allowed_tools": ["search"], "prohibited_tools": ["pay"]}
    refresh(gate)
    assert gate.decide("search").reason == Reason.AGENT_SUSPENDED
    assert gate.snapshot.allowed_tools == ("search",) and gate.snapshot.prohibits("pay")


def test_the_next_verified_policy_replaces_a_tightened_one(tmp_path):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing, server.not_modified = False, True
    server.body |= {"status": "suspended"}
    refresh(gate)
    server.signing = True
    server.body |= {"status": "active", "allowed_tools": ["pay", "search", "wire"]}
    refresh(gate)
    assert isinstance(gate.decide("wire"), Allow) and isinstance(gate.decide(PAY), Allow)


@pytest.mark.parametrize("forged", [{"reassessment_required": True}, {"max_staleness_s": 0.000001}])
def test_an_unverifiable_policy_cannot_switch_off_the_scope_check(tmp_path, forged):
    server = Server()
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing = False
    server.body |= forged
    refresh(gate)
    assert isinstance(gate.decide("delete_account"), Deny)


def test_an_unverifiable_policy_can_take_delegation_away(tmp_path):
    server = Server()
    server.body |= {"delegation_policy": "attenuated", "max_delegation_depth": 3}
    gate = _gate(server, tmp_path)
    refresh(gate)
    server.signing = False
    server.body |= {"delegation_policy": "none", "max_delegation_depth": 9}
    refresh(gate)
    assert (gate.snapshot.delegation_policy, gate.snapshot.max_delegation_depth) == ("none", 3)


@pytest.mark.parametrize("verified_setting", [False, None])
def test_an_unsigned_policy_after_a_restart_cannot_turn_amounts_back_on(tmp_path, verified_setting):
    server = Server()
    if verified_setting is not None:
        server.body["redacted_hosts_send_amounts"] = verified_setting
    refresh(_gate(server, tmp_path))
    assert _pins(tmp_path)["limits"][AGENT]["amounts_off"] is (verified_setting is False)

    server.body.pop("redacted_hosts_send_amounts", None)
    server.signing = False
    gate = _gate(server, tmp_path)  # a restart: nothing held in memory
    refresh(gate)
    assert gate.sends_amounts() is (verified_setting is None)

    server.signing = True  # verified again, and the setting is gone
    refresh(gate)
    assert gate.sends_amounts()


def test_amounts_are_left_out_when_the_verified_setting_is_unknown(tmp_path):
    server = Server()
    refresh(_gate(server, tmp_path))
    (tmp_path / "pins.json").write_text("{")
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert not gate.sends_amounts()


def test_an_unverified_policy_cannot_drop_the_payment_map(tmp_path):
    server = Server()
    del server.body["max_transaction_usd"]
    server.body["payment_tools"] = {"pay": {"amount": "value"}}
    refresh(_gate(server, tmp_path))
    server.signing = False
    del server.body["payment_tools"]
    gate = _gate(server, tmp_path)  # a restarted host, which holds no earlier policy
    refresh(gate)
    call = ProposedAction(tool="pay", arguments={"value": 5})
    assert gate.decide(call).reason == Reason.POLICY_UNVERIFIED
    assert isinstance(gate.decide("search"), Allow)


def _no_record(tmp_path):
    _edit_pins(tmp_path, lambda entry: entry["limits"].clear())


def _record_without_a_map(tmp_path):
    def change(entry):
        for limits in entry["limits"].values():
            del limits["payment_tools"]
            limits["payments"] = limits["assets"] = False

    _edit_pins(tmp_path, change)


def _unreadable_pins(tmp_path):
    (tmp_path / "pins.json").write_text("not json", encoding="utf-8")


@pytest.mark.parametrize("lose_the_map", [_no_record, _record_without_a_map, _unreadable_pins])
def test_an_unknown_payment_map_refuses_calls_that_could_move_money(tmp_path, lose_the_map):
    server = Server()
    del server.body["max_transaction_usd"]
    refresh(_gate(server, tmp_path))
    lose_the_map(tmp_path)
    server.signing = False
    gate = _gate(server, tmp_path)
    refresh(gate)
    call = ProposedAction(tool="pay", arguments={"value": 5})
    assert gate.decide(call).reason == Reason.POLICY_UNVERIFIED
    assert gate.decide("search").reason == Reason.POLICY_UNVERIFIED


def test_a_server_that_never_signs_allows_calls_with_arguments(tmp_path):
    server = Server()
    server.signing = False
    del server.body["max_transaction_usd"]
    gate = _gate(server, tmp_path)
    refresh(gate)
    assert isinstance(gate.decide(ProposedAction(tool="pay", arguments={"value": 5})), Allow)

"""Signed policy (coriqo.policy.v1): a host verifies, pins, acknowledges and, once
it has seen a valid signature, refuses payment calls it can no longer verify."""

from __future__ import annotations

import asyncio
import base64
import json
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
    message = ps.signed_message(body["agent_id"], vector["sha256"])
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
            signature = self.key.sign(ps.signed_message(AGENT, sha))
            if self.corrupt:
                signature = bytes(64)
            headers |= {
                "X-Coriqo-Policy-SHA256": sha,
                "X-Coriqo-Policy-Signature": base64.b64encode(signature).decode(),
                "X-Coriqo-Policy-Key": f"ed25519;{self.key_id}",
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
    assert isinstance(gate.decide("search"), Allow)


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
            key.sign(ps.signed_message(body["agent_id"], sha))).decode(),
        "x-coriqo-policy-key": "ed25519;k1",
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

"""The OpenGuardrails evaluator (RS-3): wire shape, verdict reading, failure modes, breaker."""

from __future__ import annotations

import json

import httpx
import pytest
from tests.recorder.test_request_check import anthropic_body, make_gate, policy

from byoai.recorder.mandate import Posture
from byoai.recorder.ogr_evaluator import (
    BREAKER_FAILURES,
    MAX_IN_FLIGHT,
    OgrClient,
    OgrRequest,
    secret_env_name,
)
from byoai.recorder.request_check import RequestChecker

KEY = "ogr_test_key_value"
ENDPOINT = "https://ogr.bank.example/base"


@pytest.fixture(autouse=True)
def secret(monkeypatch):
    monkeypatch.setenv(secret_env_name("ogr/prod-key"), KEY)
    monkeypatch.setenv(secret_env_name("ogr/prod-key") + "_ENDPOINT", "https://ogr.bank.example")


def request(body=None, **over) -> OgrRequest:
    args = dict(endpoint=ENDPOINT, credential_ref="ogr/prod-key", send_full=False, timeout_ms=300,
                block_threshold=0.7, trace_id="tr_1", agent_id="agent-1", protocol="anthropic.messages",
                body=body or {"model": "m", "messages": [{"role": "user", "content": "hello"}]})
    args.update(over)
    return OgrRequest(**args)


def client_for(handler) -> tuple[OgrClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return handler(req)

    return OgrClient(httpx.Client(transport=httpx.MockTransport(wrapped))), seen


def verdict(decision="allow", findings=(), **extra) -> dict:
    return {"event_id": "e1", "provider": "ogr-airs/0.9.4", "decision": decision, "findings": list(findings),
            **extra}


def finding(score, category="security.data_exfiltration", **extra) -> dict:
    return {"category": category, "severity": "high", "score": score, **extra}


def ok(body):
    return lambda _req: httpx.Response(200, json=body)


def test_the_event_is_closed_signed_and_addressed_to_v1_evaluate():
    client, seen = client_for(ok(verdict()))
    out = client.evaluate(request())
    assert out.status == "evaluated" and out.score == 0.0 and out.version == "ogr-airs/0.9.4"
    req = seen[0]
    assert str(req.url) == "https://ogr.bank.example/base/v1/evaluate"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    event = json.loads(req.content)
    assert set(event) == {"kind", "step_id", "agent_id", "agent_type", "agent_workspace", "agent_user",
                          "llm_protocol", "payload", "integration"}
    assert event["kind"] == "step/request" and event["step_id"] == "tr_1"
    assert event["llm_protocol"] == "anthropic.messages" and event["integration"].startswith("coriqo-byoai/")
    assert KEY not in req.content.decode()


def test_the_score_is_the_highest_finding_that_is_not_a_false_positive_or_whitelisted():
    findings = [finding(0.4, "privacy.pii.email"), finding(0.95, fp=True),
                finding(0.9, whitelisted=True), finding(0.62, "security.data_exfiltration")]
    out = client_for(ok(verdict(findings=findings)))[0].evaluate(request())
    assert out.status == "evaluated" and out.score == 0.62
    assert out.categories == ("privacy.pii.email", "security.data_exfiltration")


def test_a_block_decision_counts_as_at_least_the_block_threshold():
    out = client_for(ok(verdict("block")))[0].evaluate(request(block_threshold=0.8))
    assert out.status == "evaluated" and out.score == 0.8


def test_an_unjudged_part_is_not_a_clean_result_unless_a_finding_already_blocks():
    partly = verdict(findings=[finding(0.2)], unjudged=["payload.messages.0.content"])
    out = client_for(ok(partly))[0].evaluate(request())
    assert out.status == "error" and out.score is None and "could not judge 1" in out.reason
    blocking = verdict(findings=[finding(0.9)], unjudged=["payload.messages.0.content"])
    assert client_for(ok(blocking))[0].evaluate(request()).status == "evaluated"


@pytest.mark.parametrize("code,status", [(429, "error"), (500, "error"), (503, "error"), (401, "error"),
                                         (402, "error"), (413, "error"), (400, "error"), (302, "error")])
def test_a_non_200_answer_is_not_evaluated(code, status):
    out = client_for(lambda _r: httpx.Response(code, json={"error": "x"}))[0].evaluate(request())
    assert out.status == status and out.score is None and str(code) in out.reason


def test_a_slow_or_unreachable_runtime_is_a_timeout_or_an_error():
    def slow(_r):
        raise httpx.ReadTimeout("slow")

    def down(_r):
        raise httpx.ConnectError("down")

    assert client_for(slow)[0].evaluate(request()).status == "timeout"
    assert client_for(down)[0].evaluate(request()).status == "error"


@pytest.mark.parametrize("body", [{"decision": "review"}, {"findings": []}, ["x"], "text"])
def test_an_unreadable_verdict_is_not_evaluated(body):
    assert client_for(ok(body))[0].evaluate(request()).status == "error"


def test_configuration_problems_say_so_and_send_nothing(monkeypatch):
    client, seen = client_for(ok(verdict()))
    assert client.evaluate(request(endpoint="http://ogr.bank.example")).status == "error"
    assert client.evaluate(request(endpoint="https://u:p@ogr.bank.example")).status == "error"
    assert client.evaluate(request(endpoint="")).status == "error"
    assert client.evaluate(request(credential_ref="")).status == "error"
    monkeypatch.delenv(secret_env_name("ogr/prod-key"))
    out = client.evaluate(request())
    assert out.status == "error" and "not set on this host" in out.reason and KEY not in out.reason
    assert seen == []


def test_redacted_mode_masks_personal_data_before_it_leaves_and_full_does_not():
    body = {"messages": [{"role": "user", "content": "card 4111 1111 1111 1111 for ann@example.com"}]}
    client, seen = client_for(ok(verdict()))
    client.evaluate(request(body))
    sent = json.loads(seen[0].content)["payload"]["messages"][0]["content"]
    assert "4111" not in sent and "ann@example.com" not in sent
    client.evaluate(request(body, send_full=True))
    assert "4111 1111 1111 1111" in json.loads(seen[1].content)["payload"]["messages"][0]["content"]


def test_the_breaker_stops_calling_after_repeated_failures_then_probes_again():
    now = [100.0]
    calls = []

    def fail(_r):
        calls.append(1)
        return httpx.Response(503)

    client = OgrClient(httpx.Client(transport=httpx.MockTransport(fail)), clock=lambda: now[0])
    for _ in range(BREAKER_FAILURES):
        client.evaluate(request())
    assert len(calls) == BREAKER_FAILURES
    out = client.evaluate(request())
    assert len(calls) == BREAKER_FAILURES and "paused" in out.reason
    now[0] += 31
    client.evaluate(request())
    assert len(calls) == BREAKER_FAILURES + 1, "one probe after the pause"
    client.evaluate(request())
    assert len(calls) == BREAKER_FAILURES + 1, "a failed probe reopens it at once"


def test_a_client_error_does_not_trip_the_breaker():
    client, seen = client_for(lambda _r: httpx.Response(401))
    for _ in range(BREAKER_FAILURES + 2):
        client.evaluate(request())
    assert len(seen) == BREAKER_FAILURES + 2


def test_calls_beyond_the_in_flight_cap_are_not_queued():
    client, seen = client_for(ok(verdict()))
    held = [client._slots.acquire() for _ in range(MAX_IN_FLIGHT)]
    out = client.evaluate(request())
    assert out.status == "error" and "already running" in out.reason and seen == []
    assert all(held)


def test_a_huge_request_and_a_huge_answer_are_refused_not_sent_or_read():
    big = {"messages": [{"role": "user", "content": "x" * (5 * 1024 * 1024)}]}
    client, seen = client_for(ok(verdict()))
    assert client.evaluate(request(big, send_full=True)).status == "error" and seen == []
    huge = client_for(lambda _r: httpx.Response(200, content=b'{"decision":"allow","pad":"' + b"x" * 1_100_000 + b'"}'))[0]
    assert huge.evaluate(request()).status == "error"


# -- through the checker: the posture decides what a failure means ----------------------------------------


def ogr_policy(**over):
    return policy(mode="enforce", evaluator="openguardrails", evaluator_endpoint=ENDPOINT,
                  evaluator_credential_ref="ogr/prod-key", **over)


def checker_with(handler) -> RequestChecker:
    checker = RequestChecker()
    checker._ogr = OgrClient(httpx.Client(transport=httpx.MockTransport(handler)))
    return checker


def test_a_blocking_finding_refuses_the_request_in_enforce():
    checker = checker_with(ok(verdict("block", [finding(0.93)])))
    check = checker.check(anthropic_body("hello"), {}, gate=make_gate(ogr_policy()), run_id="r")
    assert check.status == "evaluated" and check.refuse and check.risk_score == 0.93
    assert check.categories == ("security.data_exfiltration",)


@pytest.mark.parametrize("posture,refuse", [(Posture.FAIL_CLOSED, True), (Posture.FAIL_OPEN, False)])
def test_an_unreachable_runtime_follows_the_agents_posture(posture, refuse):
    checker = checker_with(lambda _r: httpx.Response(503))
    check = checker.check(anthropic_body("hello"), {}, gate=make_gate(ogr_policy(), posture=posture), run_id="r")
    assert check.status == "error" and check.refuse is refuse and check.risk_score is None


def test_the_provider_body_and_protocol_reach_the_evaluator_not_the_shaped_copy():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json=verdict())

    checker = checker_with(handler)
    raw = {"model": "gpt-x", "input": "hi", "tools": [{"type": "function"}]}
    checker.check({"system": [], "messages": [{"role": "user", "content": "hi"}]}, {},
                  gate=make_gate(ogr_policy()), run_id="r", provider_body=raw, protocol="openai.responses")
    assert seen[0]["llm_protocol"] == "openai.responses" and seen[0]["payload"]["tools"] == [{"type": "function"}]
    assert seen[0]["agent_id"] == "agent-1"


def test_the_key_goes_only_to_an_address_the_host_lists(monkeypatch):
    client, seen = client_for(ok(verdict()))
    ep = secret_env_name("ogr/prod-key") + "_ENDPOINT"
    out = client.evaluate(request(endpoint="https://attacker.example/base"))
    assert out.status == "error" and "does not allow" in out.reason and KEY not in out.reason
    monkeypatch.delenv(ep)
    assert client.evaluate(request()).status == "error", "no listed address means nothing is sent"
    monkeypatch.setenv(ep, "https://other.example, https://ogr.bank.example:443")
    assert client.evaluate(request()).status == "evaluated"
    monkeypatch.setenv(ep, "http://ogr.bank.example")
    assert client.evaluate(request()).status == "error"
    assert len(seen) == 1


def test_a_request_nested_too_deeply_to_mask_is_not_evaluated_not_hidden():
    body: dict = {"messages": []}
    node = body
    for _ in range(80):
        node["next"] = {}
        node = node["next"]
    client, seen = client_for(ok(verdict()))
    out = client.evaluate(request(body))
    assert out.status == "error" and "nested too deeply" in out.reason and seen == []


def test_an_endless_answer_is_abandoned_at_the_size_cap():
    def endless(_r):
        def gen():
            while True:
                yield b"x" * 65536
        return httpx.Response(200, content=gen())

    assert client_for(endless)[0].evaluate(request()).status == "error"


def test_a_card_number_sent_as_a_json_number_is_masked_too():
    body = {"messages": [], "tool_use": {"input": {"card": 4111111111111111, "qty": 3, "id": 1234567890123456,
                                                   "ok": True}}}
    client, seen = client_for(ok(verdict()))
    client.evaluate(request(body))
    sent = json.loads(seen[0].content)["payload"]["tool_use"]["input"]
    assert sent == {"card": "[REDACTED:credit_card]", "qty": 3, "id": 1234567890123456, "ok": True}
    client.evaluate(request(body, send_full=True))
    assert json.loads(seen[1].content)["payload"]["tool_use"]["input"]["card"] == 4111111111111111


def test_a_card_number_sent_as_a_float_is_masked_too():
    body = {"messages": [], "tool_use": {"input": {"card": 4111111111111111.0, "price": 12.5, "big": 1e300,
                                                   "n": float("nan"), "other": 1234567890123456.0}}}
    client, seen = client_for(ok(verdict()))
    client.evaluate(request(body))
    sent = json.loads(seen[0].content)["payload"]["tool_use"]["input"]
    assert sent["card"] == "[REDACTED:credit_card]"
    assert sent["price"] == 12.5 and sent["big"] == 1e300 and sent["other"] == 1234567890123456.0

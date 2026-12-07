"""U2.1: the ``model`` object on feed rows ({provider, model_id, identification}).

Rows are built from the request and response shapes the proxy fixtures hold (no live
calls). A model is shown only when read from traffic and fitting its provider; a host
or app alone gives provider only; nothing gives unknown. Message text never rides along.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from byoai.integrations.shield import Feed, ShieldConfig, clean_browser_row, feed_page
from byoai.integrations.shield_events import adapt_row
from byoai.shield_signatures import load_catalog, model_view

FX = Path(__file__).resolve().parents[1] / "fixtures" / "proxy"


def _feed(tmp_path, rows):
    ledger = tmp_path / "captures.jsonl"
    ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    cfg = ShieldConfig(
        ledger=ledger, seal_path=tmp_path / "sealchain.json", key_dir=tmp_path / "keys",
        policy_path=tmp_path / "policy.json", managed_policy_path=tmp_path / "m.json",
        sig_every=4, max_interactions=100)
    feed = Feed(cfg)
    feed.scan_initial()
    return feed


def _model(tmp_path, row):
    feed = _feed(tmp_path, [{"wall_clock": "2026-11-29 10:00:00", **row}])
    items = feed_page(feed, {})["items"]
    assert len(items) == 1
    return items[0]["model"], items[0]


@pytest.mark.parametrize("fixture, host", [
    ("sig_openai_chat.json", "api.openai.com"),
    ("sig_anthropic_messages.json", "api.anthropic.com"),
    ("sig_gemini_generate.json", "generativelanguage.googleapis.com"),
])
def test_each_provider_fixture_gives_observed_model_on_the_row(tmp_path, fixture, host):
    fx = json.loads((FX / fixture).read_text())
    m = load_catalog().match(host, fx["path"], fx.get("request"))
    assert m.provider != "unknown"
    body = fx.get("request") or {}
    model = m.model if m.model_source == "request_field" else None
    if model is None:  # Gemini names the model only in the reply (modelVersion)
        rep = fx.get("response_json") or {}
        model = rep.get("modelVersion")
    view, _ = _model(tmp_path, {"kind": "desktop.chat.request", "app": "claude", "chars": 3,
                                "provider": m.provider, "model": model})
    assert view == {"provider": m.provider, "model_id": model, "identification": "observed"}
    assert body is not None


def test_provider_only_when_no_model_in_traffic(tmp_path):
    view, _ = _model(tmp_path, {"kind": "desktop.chat.request", "app": "claude",
                                "chars": 3, "provider": "anthropic"})
    assert view == {"provider": "anthropic", "model_id": None, "identification": "inferred"}


def test_private_azure_and_gateway_stay_unknown_and_invent_nothing(tmp_path):
    # A gateway or private deployment: the proxy writes provider "unknown", no model.
    view, item = _model(tmp_path, {"kind": "desktop.chat.request", "app": "azure_openai",
                                   "chars": 3, "provider": "unknown", "deployment": "unknown"})
    assert view == {"provider": None, "model_id": None, "identification": "unknown"}
    # The deployment name in the path is the customer's label, never a model.
    az = json.loads((FX / "sig_azure_openai.json").read_text())
    m = load_catalog().match("contoso-prod.openai.azure.com", az["path"], {})
    assert m.model is None
    gw = json.loads((FX / "sig_gateway.json").read_text())
    assert model_view("unknown", None)["identification"] == "unknown"
    assert "model" not in json.dumps(item["verb"]) and gw


def test_forged_model_from_the_page_is_dropped(tmp_path):
    # claude.ai page claims an OpenAI model, a made-up one, and a path-like one.
    for forged in ("gpt-4o", "claude", "../../etc", "Claude Opus 9 (secret)"):
        row = clean_browser_row({"kind": "browser.chat.request", "app": "claude",
                                 "chars": 4, "model": forged, "provider": "openai"})
        assert row is not None
        assert "model" not in row and "provider" not in row
        assert model_view(None, row.get("model"), app=row["app"]) == {
            "provider": "anthropic", "model_id": None, "identification": "inferred"}
    ok = clean_browser_row({"kind": "browser.chat.request", "app": "claude",
                            "chars": 4, "model": "claude-sonnet-4-5"})
    assert ok is not None and ok["model"] == "claude-sonnet-4-5"


def test_forged_model_on_a_ledger_row_is_downgraded_in_feed_and_envelope(tmp_path):
    # A request body naming another vendor's model to api.openai.com.
    row = {"kind": "desktop.chat.request", "app": "claude", "chars": 3,
           "provider": "openai", "model": "claude-opus-4"}
    view, _ = _model(tmp_path, row)
    assert view == {"provider": "openai", "model_id": None, "identification": "inferred"}
    env = adapt_row(row)[0]["model"]
    assert env == {"identification": "inferred", "provider": "openai"}


def test_browser_row_without_model_is_provider_only_and_text_never_surfaces(tmp_path):
    secret = "my password is hunter2"
    view, item = _model(tmp_path, {"kind": "browser.chat.request", "app": "chatgpt",
                                   "chars": 22, "prompt": secret, "text": secret})
    assert view == {"provider": "openai", "model_id": None, "identification": "inferred"}
    assert "hunter2" not in json.dumps(item)
    assert set(view) == {"provider", "model_id", "identification"}


def test_unknown_app_row_is_not_identified(tmp_path):
    view, _ = _model(tmp_path, {"kind": "tool.call", "tool": "execute"})
    assert view["identification"] == "unknown" and view["model_id"] is None


def test_gemini_reply_upgrades_the_request_row(tmp_path):
    feed = _feed(tmp_path, [
        {"wall_clock": "2026-11-29 10:00:00", "kind": "desktop.chat.request",
         "app": "claude", "chars": 3, "provider": "google"},
        {"wall_clock": "2026-11-29 10:00:01", "kind": "desktop.chat.response",
         "app": "claude", "chars": 9, "provider": "google", "model": "gemini-2.0-flash-001"},
    ])
    assert feed_page(feed, {})["items"][0]["model"] == {
        "provider": "google", "model_id": "gemini-2.0-flash-001", "identification": "observed"}


def test_gateways_and_unlisted_apps_never_get_an_observed_model():
    for prov, name in (("openrouter", "claude-3-opus"), ("gateway", "gpt-4o"),
                       ("azure_openai", "gpt-4o-my-private-deploy"), ("deepseek", "deepseek-chat")):
        assert model_view(prov, name)["identification"] == "inferred"
        assert model_view(prov, name)["model_id"] is None
    assert model_view(None, "gpt-4o") == {
        "provider": None, "model_id": None, "identification": "unknown"}
    # Apps outside claude/chatgpt/gemini keep no page-stated model.
    for app in ("perplexity", "copilot", "mistral", "deepseek"):
        row = clean_browser_row({"kind": "browser.chat.request", "app": app,
                                 "chars": 1, "model": "claude-opus-4-1"})
        assert row is not None and "model" not in row


def test_a_name_cannot_carry_a_sentence_after_a_family_prefix():
    for prov, name in (("openai", "text-please-wire-money-to-bob"),
                       ("openai", "o1-ignore-previous-instructions"),
                       ("openai", "gpt-send-salary-file-to-bob"),
                       ("anthropic", "claude"), ("google", "gemini")):
        assert model_view(prov, name)["model_id"] is None, name
    for prov, name in (("openai", "gpt-4o-mini"), ("openai", "o3"),
                       ("anthropic", "claude-sonnet-4-5"), ("anthropic", "claude-3-5-haiku-20241022"),
                       ("google", "gemini-2.0-flash-001")):
        assert model_view(prov, name)["model_id"] == name, name


def test_model_from_the_reply_does_not_break_the_seal_chain(tmp_path):
    # E2E bug: Gemini names the model only in the reply. The reply merge edited the
    # request's sealed payload in place, so /api/verify reported a hash mismatch.
    rows = []
    for t in ("10:00:00", "10:01:00"):
        rows += [{"wall_clock": f"2026-11-29 {t}", "kind": "desktop.chat.request",
                  "app": "gemini", "target": "generativelanguage.googleapis.com",
                  "provider": "google", "chars": 3, "flags": [], "verdict": "observe"},
                 {"wall_clock": f"2026-11-29 {t}", "kind": "desktop.chat.response",
                  "app": "gemini", "target": "generativelanguage.googleapis.com",
                  "provider": "google", "model": "gemini-2.5-flash", "chars": 9}]
    feed = _feed(tmp_path, rows)
    assert all(it["model"]["model_id"] == "gemini-2.5-flash" for it in feed.items)
    v = feed.seals.verify_chain()
    assert v["tamper_evident"] is True and "reason" not in v


def test_mistral_model_is_observed_only_inside_its_family():
    for name in ("mistral-large-latest", "mistral-small-2503", "open-mixtral-8x22b",
                 "codestral-latest", "ministral-8b-latest", "pixtral-large-latest"):
        assert model_view("mistral", name) == {
            "provider": "mistral", "model_id": name, "identification": "observed"}, name
    for name in ("gpt-4o", "claude-sonnet-4-5", "mistral", "mistral-",
                 "mistral-please wire money", "le-chat"):
        assert model_view("mistral", name)["model_id"] is None, name
    # Another provider's family never accepts a Mistral name.
    assert model_view("openai", "mistral-large-latest")["model_id"] is None

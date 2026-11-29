"""Growth of the public base catalog: format, uniqueness, wildcard scope, false positives."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from byoai.integrations.shield_apps_view import build_apps, classify
from byoai.shield_signatures import (
    load_app_catalog,
    load_catalog,
    load_local_catalog,
    model_host_entry,
)

jsonschema = pytest.importorskip("jsonschema")
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "byoai"
FILES = ["shield_catalog_apps.json", "shield_catalog_models.json", "shield_catalog_local.json"]
SCHEMA = json.loads((SRC / "shield_signatures.schema.json").read_text())
CAT = load_app_catalog()
#: Wildcard parents that are allowed. Anything else needs review against the public suffix list.
ALLOWED_WILDCARDS = {"*.openai.azure.com", "*.cognitiveservices.azure.com", "*.services.ai.azure.com"}
PUBLIC_SUFFIXES = {"co.uk", "github.io", "amazonaws.com", "azure.com", "googleapis.com", "vercel.app",
                   "herokuapp.com", "cloudfront.net", "azurewebsites.net", "com", "org", "net", "io", "ai"}


def docs():
    return [json.loads((SRC / f).read_text()) for f in FILES]


@pytest.mark.parametrize("name", FILES)
def test_whole_file_validates(name):
    jsonschema.validate(json.loads((SRC / name).read_text()), SCHEMA)


def test_no_duplicate_ids_or_hosts_across_files():
    ids, hosts = [], []
    for d in docs():
        for s in d["signatures"]:
            ids.append(s["id"])
            hosts += s["match"].get("hosts", [])
    assert len(ids) == len(set(ids))
    dup = {h for h in hosts if hosts.count(h) > 1}
    assert not dup, dup


def test_wildcards_are_scoped():
    for d in docs():
        for s in d["signatures"]:
            for h in s["match"].get("hosts", []):
                assert not re.search(r"[A-Z]|xn--", h), h
                if "*" in h:
                    assert h in ALLOWED_WILDCARDS, h
                    assert h.startswith("*.") and "*" not in h[2:]
                    assert h[2:] not in PUBLIC_SUFFIXES


def test_new_entries_have_a_vendor_doc_source_and_dates():
    new = [s for s in json.loads((SRC / FILES[0]).read_text())["signatures"]
           if s["source"]["licence"] == "LicenseRef-Vendor-Public-Info"]
    assert len(new) >= 6
    for s in new:
        assert s["source"]["url"].startswith("https://")
        assert s["first_seen"] <= s["last_verified"] <= s["expires_at"]
        assert s["false_positive_notes"].strip()
        assert s["confidence"] != "confirmed"
    for s in json.loads((SRC / FILES[2]).read_text())["signatures"]:
        assert s["source"]["url"].startswith("https://") and s["confidence"] != "confirmed"


def test_local_catalog_loads_and_has_no_absolute_paths():
    c = load_local_catalog()
    assert c.error is None and {e["type"] for e in c.entries} == {"mcp_config_path", "local_runtime"}
    for e in c.entries:
        for paths in e["match"].get("config_paths", {}).values():
            assert all(p.startswith(("~/", "%APPDATA%/", "$")) and ".." not in p for p in paths)


@pytest.mark.parametrize("tag,host,vendor", [
    ("azure_openai", None, "Azure OpenAI"),
    (None, "contoso.openai.azure.com", "Azure OpenAI"),
    ("gemini_api", "generativelanguage.googleapis.com", "Google"),
    ("gemini_api", None, "Google"),
    (None, "api.openai.com", "OpenAI"),
    (None, "api.anthropic.com", "Anthropic"),
    (None, "api.x.ai", "xAI"),
    (None, "openrouter.ai", "OpenRouter"),
    (None, "api.together.ai", "Together AI"),
    (None, "aistudio.google.com", "Google"),
])
def test_applications_view_classifies_new_entries(tag, host, vendor):
    e = classify(CAT, tag, host)
    assert e is not None and e.vendor == vendor
    assert e.tier == "listed" and e.confidence != "confirmed"


def test_azure_and_gateways_report_no_model_and_no_trust():
    from byoai.shield_signatures import model_view

    assert model_view("azure_openai", "gpt-4o")["model_id"] is None
    assert model_view("openrouter", "gpt-4o")["model_id"] is None
    e = classify(CAT, "azure_openai", None)
    assert e.confidence != "confirmed" and e.tier != "approved"


def test_apps_view_groups_azure_and_gemini_api_not_unclassified():
    rows = [{"kind": "desktop.chat.request", "wall_clock": "2026-11-29 10:00:00", "app": "azure_openai",
             "target": "contoso.openai.azure.com"},
            {"kind": "desktop.chat.request", "wall_clock": "2026-11-29 10:00:00", "app": "gemini_api",
             "target": "generativelanguage.googleapis.com"}]
    out = build_apps(rows, CAT)
    names = {a["catalog_id"] for a in out["apps"]}
    assert "model.azure-openai.chat" in names and "model.google.generate-content" in names
    assert not out["unclassified"]
    assert all(a["approval"] != "approved" for a in out["apps"])


# Ordinary non-AI hosts and look-alikes: none may classify as an AI app.
NOT_AI = """example.com www.google.com google.com github.com raw.githubusercontent.com
githubusercontent.com api.github.com openai.azure.com azure.com portal.azure.com
microsoft.com www.microsoft.com amazonaws.com s3.amazonaws.com bedrock.amazonaws.com
googleapis.com storage.googleapis.com www.googleapis.com aiplatform.googleapis.com.evil.io
evil-openai.com api.openai.com.attacker.io openai.com.evil.io x.ai.evil.io apixai.com
foo.bar.openai.azure.com contoso.openai.azure.com.evil.io openrouter.ai.evil.io
api.together.ai.evil.io notopenrouter.ai xn--pnai-ola.com cloudfront.net slack.com zoom.us
stackoverflow.com wikipedia.org youtube.com localhost 127.0.0.1""".split()


@pytest.mark.parametrize("host", NOT_AI)
def test_non_ai_hosts_stay_unclassified(host):
    assert classify(CAT, None, host) is None
    assert model_host_entry(host) is None or host in {"aiplatform.googleapis.com"}


def test_wildcard_is_one_label_deep():
    assert model_host_entry("a.openai.azure.com") is not None
    assert model_host_entry("a.b.openai.azure.com") is None
    assert model_host_entry("openai.azure.com") is None


# --- analyst submission path: unknown stays unknown, a template is never loaded ---------

TEMPLATE = json.loads((ROOT / "docs" / "shield-catalog-submission-template.json").read_text())


def test_template_is_a_valid_entry_but_not_in_any_list():
    entry = {k: v for k, v in TEMPLATE.items() if k != "$comment"}
    item = SCHEMA["properties"]["signatures"]["items"]
    jsonschema.validate(entry, {**item, "$defs": SCHEMA.get("$defs", {})})
    host = entry["match"]["hosts"][0]
    assert all(host not in s["match"].get("hosts", []) for d in docs() for s in d["signatures"])
    assert all(entry["id"] != s["id"] for d in docs() for s in d["signatures"])


def test_unknown_domain_in_traffic_is_unclassified_and_never_promoted():
    before = (SRC / FILES[0]).read_bytes()
    rows = [{"kind": "desktop.chat.request", "wall_clock": "2026-11-29 10:00:00", "app": "newai",
             "target": "chat.brand-new-ai.example"}]
    out = build_apps(rows, CAT)
    assert not out["apps"] and [a["key"] for a in out["unclassified"]] == ["unclassified:newai"]
    assert out["unclassified"][0]["approval"] != "approved"
    assert classify(CAT, None, "chat.brand-new-ai.example") is None
    assert (SRC / FILES[0]).read_bytes() == before  # read only
    assert load_catalog().error is None


# --- review fixes: per-tenant grouping, tag never rescues a junk host, importer version ---

def _row(tag, host):
    return {"kind": "desktop.chat.request", "wall_clock": "2026-11-29 10:00:00", "app": tag, "target": host}


def test_one_azure_approval_does_not_cover_other_tenants():
    rows = [_row(None, "personal-tenant.openai.azure.com"), _row(None, "speech1.cognitiveservices.azure.com"),
            _row(None, "api.openai.com")]
    out = build_apps(rows, CAT, approvals={"azure_openai": "approved", "openai": "approved"})
    assert len(out["apps"]) == 3
    assert all(a["approval"] != "approved" for a in out["apps"])


@pytest.mark.parametrize("tag,host", [("azure_openai", "[::1]"), ("azure_openai", "x:99999"),
                                      ("gemini_api", "not a host!")])
def test_tag_does_not_classify_a_junk_host(tag, host):
    assert model_host_entry(host, tag) is None


def test_importer_keeps_file_version_in_step():
    text = (ROOT / "scripts" / "import_shield_catalog.py").read_text()
    v = json.loads((SRC / FILES[0]).read_text())["file_version"]
    assert text.count(f'"file_version": {v}') == 2

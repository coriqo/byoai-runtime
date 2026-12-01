"""The popup names a known AI tool Shield does not check yet: ai-domains.js + ai_domains.json."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[2] / "src" / "byoai" / "browser_extension"
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs node")


def _run(js: str):
    src = (
        f"const D = require({json.dumps(str(EXT / 'ai-domains.js'))});\n"
        f"const LIST = require({json.dumps(str(EXT / 'ai_domains.json'))}).sites;\n{js}"
    )
    out = subprocess.run(["node", "-e", src], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_exact_and_subdomain_match_lookalikes_do_not():
    got = _run("""
      const hosts = ['perplexity.ai', 'www.perplexity.ai', 'PERPLEXITY.AI.', 'perplexity.ai.evil.com',
        'notperplexity.ai', 'evilpoe.com', 'poe.com', '', 'example.com']
      console.log(JSON.stringify(hosts.map((h) => D.knownAiTool(h, LIST))))
    """)
    assert got == ["Perplexity", "Perplexity", "Perplexity", None, None, None, "Poe", None, None]


def test_covered_and_optional_hosts_are_not_in_the_list():
    sites = json.loads((EXT / "sites.json").read_text())["sites"]
    covered = {h for s in sites for h in s["hosts"]}
    optional = {s["host"] for s in json.loads((EXT / "optional_sites.json").read_text())["sites"]}
    listed = [s["host"] for s in json.loads((EXT / "ai_domains.json").read_text())["sites"]]
    got = _run(f"console.log(JSON.stringify({json.dumps(sorted(covered | optional))}.map((h) => D.knownAiTool(h, LIST))))")
    assert all(g is None for g in got)
    assert not (set(listed) & (covered | optional))
    assert len(listed) == len(set(listed))


def test_optional_site_lookup_and_bad_input():
    got = _run("""
      const opt = [{ host: 'chat.mistral.ai', app: 'mistral_web', vendor: 'Mistral AI (Le Chat)' }]
      console.log(JSON.stringify([D.optionalSite('chat.mistral.ai', opt)?.app, D.optionalSite('chat.mistral.ai.evil.com', opt),
        D.knownAiTool('poe.com', null), D.knownAiTool('poe.com', [null, { host: 'poe.com' }])]))
    """)
    assert got == ["mistral_web", None, None, None]


def test_popup_loads_the_helper_and_ships_the_list():
    assert '<script src="ai-domains.js"></script>' in (EXT / "popup.html").read_text()
    popup = (EXT / "popup.js").read_text()
    assert "D.loadAiDomains()" in popup
    assert "chrome.runtime.getURL('ai_domains.json')" in (EXT / "ai-domains.js").read_text()
    assert "is an AI tool Shield doesn't check yet." in popup
    pkg = (EXT.parents[2] / "scripts" / "package_extension.py").read_text()
    assert '".json"' in pkg
    perms = json.loads((EXT / "manifest.json").read_text()).get("permissions", [])
    assert "tabs" not in perms

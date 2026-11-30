"""The popup leads with what Shield did: last-message line helpers in shield-stats.js."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXT = Path(__file__).resolve().parents[2] / "src" / "byoai" / "browser_extension"
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs node")


def _run(js: str):
    src = f"const S = require({json.dumps(str(EXT / 'shield-stats.js'))});\n{js}"
    out = subprocess.run(["node", "-e", src], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_last_for_picks_the_newest_entry_for_that_app_only():
    got = _run("""
      const now = Date.now()
      const log = { v: 1, entries: [
        { at: now - 3000, app: 'claude', chars: 5, outcome: 'checked', rules: [] },
        { at: now - 2000, app: 'chatgpt', chars: 5, outcome: 'replaced', rules: [{ rule: 'email', tier: 'pii' }] },
        { at: now - 1000, app: 'claude', chars: 5, outcome: 'stopped', rules: [{ rule: 'aws_key', tier: 'secret' }] },
      ] }
      console.log(JSON.stringify([S.lastFor(log, 'claude', now).outcome, S.lastFor(log, 'gemini', now), S.lastFor(undefined, 'claude', now)]))
    """)
    assert got == ["stopped", None, None]


def test_outcome_line_names_rules_and_never_text():
    got = _run("""
      const e = (outcome, rules) => ({ at: 0, app: 'claude', chars: 9, outcome, rules })
      console.log(JSON.stringify([
        S.outcomeLine(e('stopped', [{ rule: 'aws_key', tier: 'secret' }])),
        S.outcomeLine(e('replaced', [{ rule: 'email', tier: 'pii' }, { rule: 'phone_number', tier: 'pii' }])),
        S.outcomeLine(e('replaced', 'abcd'.split('').map((c) => ({ rule: 'r' + c, tier: 'pii' })))),
        S.outcomeLine(e('checked', [])),
        S.outcomeLine(null),
      ]))
    """)
    assert got == [
        "stopped before sending: aws key.",
        "email and phone number replaced before sending.",
        "ra, rb, rc and 1 more replaced before sending.",
        "checked, nothing to change.",
        "",
    ]


def test_the_popup_reads_counts_and_log_in_every_state():
    popup = (EXT / "popup.js").read_text()
    assert "chrome.storage.local.get([S.KEY, S.LOG_KEY])" in popup
    assert 'id="stats"' in (EXT / "popup.html").read_text()

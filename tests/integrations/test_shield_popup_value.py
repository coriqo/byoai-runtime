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


def test_badge_count_is_todays_catches_capped():
    got = _run("""
      const now = Date.now()
      const day = S.dayKey(now)
      const st = (secrets, personal) => ({ v: 1, days: { [day]: { claude: { checked: 5, secrets, personal, warned: 0, rules: {} } } } })
      console.log(JSON.stringify([S.badgeCount(st(0, 0), now), S.badgeCount(st(1, 2), now), S.badgeCount(st(60, 60), now), S.badgeCount(undefined, now)]))
    """)
    assert got == ["", "3", "99+", ""]


def test_the_badge_respects_the_settings_toggle_and_uncovered_tabs_offer_a_try():
    bg = (EXT / "background.js").read_text()
    assert "v.badge_count === false ? ''" in bg
    assert 'id="badge-count"' in (EXT / "options.html").read_text()
    assert "Try it on ChatGPT" in (EXT / "popup.js").read_text()


def test_a_pause_row_keeps_only_app_and_minutes():
    from byoai.integrations.shield import clean_browser_row
    row = clean_browser_row({"kind": "browser.health.paused", "app": "chatgpt", "minutes": 60, "note": "x"})
    assert row["kind"] == "browser.health.paused" and row["app"] == "chatgpt" and row["minutes"] == 60
    assert "note" not in row
    for bad in (61, -1, True, "60"):
        assert "minutes" not in clean_browser_row({"kind": "browser.health.paused", "app": "chatgpt", "minutes": bad})
    # minutes is only kept on a pause row
    assert "minutes" not in clean_browser_row({"kind": "browser.health.unmatched", "app": "chatgpt", "minutes": 5})


def test_pause_is_popup_only_personal_only_and_recorded():
    bg = (EXT / "background.js").read_text()
    i = bg.index("msg?.type === 'agent.pauseApp'")
    assert "isExtensionPage(sender)" in bg[i:i + 300], "only the popup may pause"
    assert "return !Object.keys(raw).length" in bg, "no pause on a managed install"
    assert "(!st.allowed || linked)" in (EXT / "popup.js").read_text(), "no pause offered on a workspace-linked browser"
    assert "kind: 'browser.health.paused'" in bg, "each pause is queued as a row"
    relay = (EXT / "content-relay.js").read_text()
    # the page gets a paused list; null apps (govern everything) is never rewritten
    assert "paused: activePaused()" in relay and "pausedApps" not in relay
    assert "!cfg.paused.includes(gateApp)" in relay
    # a pause is ignored in a managed or workspace-linked browser, even one started earlier
    assert "pauseBlocked = Object.keys(managed).length > 0 || !!link" in relay
    page = (EXT / "content.js").read_text()
    assert page.count("!config.paused.includes(app)") == 2
    # a pause row survives the queue cap
    assert "r.kind !== 'browser.health.paused'" in bg

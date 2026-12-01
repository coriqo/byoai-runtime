"""site_profiles: extra selectors and send paths for covered apps, adds only."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from byoai.integrations.shield import _validate_managed_policy, merge_policy
from byoai.integrations.shield_site_profiles import clean_site_profiles, validate_site_profiles
from byoai.shield_server.policy import LOCKABLE_KEYS

EXT = Path(__file__).resolve().parents[2] / "src" / "byoai" / "browser_extension"
GOOD = {"chatgpt": {"compose": ["textarea#mobile-composer-prompt"], "send": ["button[type=submit]"],
                    "chat_paths": ["/backend-anon/f/conversation"]}}


def test_a_good_profile_is_kept():
    assert validate_site_profiles(GOOD) == GOOD
    assert merge_policy({"site_profiles": GOOD})["site_profiles"] == GOOD
    assert merge_policy({})["site_profiles"] == {}


@pytest.mark.parametrize("bad", [
    [],                                                     # not an object
    {"evil.example": {"compose": ["textarea"]}},            # a new app or host: never
    {"chatgpt": {"hosts": ["evil.example"]}},               # no other keys
    {"chatgpt": {"compose": ["a"] * 6}},                    # too many
    {"chatgpt": {"compose": ["x{}"]}},                      # not plain CSS
    {"chatgpt": {"compose": ["<script>"]}},
    {"chatgpt": {"chat_paths": ["https://evil.example/x"]}},  # a path, never a URL
    {"chatgpt": {"chat_paths": ["/a?b=1"]}},                # no query
    {"chatgpt": {"chat_paths": ["relative"]}},
    {"chatgpt": {"send": ["button"]}},                      # too generic: must name an #id or [attribute]
])
def test_bad_profiles_are_refused(bad):
    with pytest.raises(ValueError):
        validate_site_profiles(bad)
    with pytest.raises(ValueError):
        _validate_managed_policy({"site_profiles": bad})


def test_a_stored_bad_app_is_dropped_not_fatal():
    assert clean_site_profiles({"chatgpt": GOOD["chatgpt"], "evil": {"compose": ["x"]}}) == GOOD
    assert clean_site_profiles("nope") == {}


def test_lockable_by_a_managed_policy():
    assert "site_profiles" in LOCKABLE_KEYS


PARITY_CASES = [
    GOOD,
    {"chatgpt": {"compose": [" textarea#x ", "a{b}", "button", "[role=textbox]"],
                 "send": ["button"], "chat_paths": ["/a?x", "/backend-anon/f/conversation", "https://x/y"]}},
    {"evil": {"compose": ["#x"]}, "claude": {"compose": ["#a", "#a", "#b", "#c", "#d", "#e", "#f"]}},
    {"chatgpt": "nope"}, None, [], {"gemini": {"chat_paths": ["/" + "a" * 90]}},
    # second review: lists, negation and odd whitespace must never get through
    {"chatgpt": {"send": ["button, #x", "button:not([a])", "*:not(#a)", "\x1c#send", "\u0085#s",
                          "button[data-testid=send-button]", "#a > [b]",
                          'form[data-chatgpt-composer] [data-composer-markdown][contenteditable="true"]'],
                 "chat_paths": ["/backend-api/memories", "/backend-api/files/chat", "/backend-anon/f/conversation"]}},
]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_extension_cleaner_gives_the_same_result_as_shield():
    js = f"""
      const SP = require({json.dumps(str(EXT / 'site-profiles.js'))});
      const cases = {json.dumps(PARITY_CASES)};
      const strip = (o) => Object.fromEntries(Object.entries(o).map(([a, e]) =>
        [a, Object.fromEntries(Object.entries(e).filter(([, v]) => v.length))]))
      console.log(JSON.stringify(cases.map((c) => strip(SP.clean(c)))))
    """
    out = json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
    assert out == [clean_site_profiles(c) for c in PARITY_CASES]
    # bare selectors and prefixes never survive; at most 5 kept
    assert out[1] == {"chatgpt": {"compose": ["textarea#x", "[role=textbox]"],
                                  "chat_paths": ["/backend-anon/f/conversation"]}}
    assert out[2] == {"claude": {"compose": ["#a", "#b", "#c", "#d", "#e"]}}
    assert out[-1] == {"chatgpt": {
        "send": ["button[data-testid=send-button]", "#a > [b]",
                 'form[data-chatgpt-composer] [data-composer-markdown][contenteditable="true"]'],
        "chat_paths": ["/backend-anon/f/conversation"]}}


def test_profiles_only_add_and_paths_match_whole():
    relay = (EXT / "content-relay.js").read_text()
    assert "...baseCompose, ...prof.compose" in relay and "...baseSend, ...prof.send" in relay
    assert "globalThis.ShieldSiteProfiles" in relay
    page = (EXT / "content.js").read_text()
    assert "config.chat_paths.includes(String(path).split('?')[0])" in page
    assert "startsWith(p)" not in page
    manifest = json.loads((EXT / "manifest.json").read_text())
    iso = next(cs["js"] for cs in manifest["content_scripts"] if "content-relay.js" in cs["js"])
    assert iso.index("site-profiles.js") < iso.index("content-relay.js")


def test_the_policy_write_api_and_the_signed_policy_accept_and_refuse():
    from byoai.integrations.shield import apply_policy_update, default_policy
    from byoai.shield_server.policy import PolicyValidationError
    from byoai.shield_server.policy import validate_policy as server_validate
    assert apply_policy_update(default_policy(), {"site_profiles": GOOD})["site_profiles"] == GOOD
    with pytest.raises(ValueError):
        apply_policy_update(default_policy(), {"site_profiles": {"evil": {}}})
    base = {"mode": "redact", "apps": {"chatgpt": True}, "keep_text": False, "retention_days": 30, "notice": True}
    assert server_validate({**base, "site_profiles": GOOD})["site_profiles"] == GOOD
    assert "site_profiles" not in server_validate(base)  # old policies sign to the same document
    with pytest.raises(PolicyValidationError):
        server_validate({**base, "site_profiles": {"chatgpt": {"chat_paths": ["x"]}}})

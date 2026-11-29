"""U3.1: one message seen by the extension and the proxy becomes one finding."""

from __future__ import annotations

import pytest

from byoai.integrations.shield_dedupe import dedupe, strongest

A = "hmac-sha256:" + "a" * 64
B = "hmac-sha256:" + "b" * 64


def _browser(t="2026-11-28 10:00:00", mac=A, device="dev-1", level="observed"):
    return {"kind": "browser.chat.request", "collector": "browser_extension",
            "device_id": device, "wall_clock": t, "text_hmac": mac, "evidence_level": level}


def _desktop(t="2026-11-28 10:00:01", mac=A, device="dev-1", level="observed"):
    return {"kind": "desktop.chat.request", "collector": "desktop_proxy",
            "device_id": device, "wall_clock": t, "text_hmac": mac, "evidence_level": level}


def test_same_device_same_hash_in_window_is_one_finding_with_both_collectors():
    [f] = dedupe([_browser(), _desktop()])
    assert f["collectors"] == ["browser_extension", "desktop_proxy"]
    assert f["text_hmac"] == A and f["device_id"] == "dev-1"
    assert (f["first_seen"], f["last_seen"]) == ("2026-11-28 10:00:00", "2026-11-28 10:00:01")
    assert len(f["events"]) == 2


def test_same_second_different_hash_never_merges():
    found = dedupe([_browser(t="2026-11-28 10:00:00", mac=A),
                    _desktop(t="2026-11-28 10:00:00", mac=B)])
    assert len(found) == 2


@pytest.mark.parametrize("mac", [None, "", "not-a-hash"])
def test_time_alone_never_merges(mac):
    found = dedupe([_browser(mac=mac), _desktop(t="2026-11-28 10:00:00", mac=mac)])
    assert len(found) == 2 and all(len(f["collectors"]) == 1 for f in found)


def test_missing_hash_on_one_side_never_merges():
    assert len(dedupe([_browser(mac=None), _desktop()])) == 2


def test_outside_the_window_is_two_findings():
    assert len(dedupe([_browser(), _desktop(t="2026-11-28 10:00:30")])) == 2
    assert len(dedupe([_browser(), _desktop(t="2026-11-28 10:00:30")], window_s=60)) == 1


def test_other_device_never_merges():
    assert len(dedupe([_browser(), _desktop(device="dev-2")])) == 2


def test_one_collector_twice_is_two_sends():
    found = dedupe([_browser(), _browser(t="2026-11-28 10:00:01"), _desktop()])
    # the proxy row (t=1) joins the closer send (t=1), not the first one
    assert [f["collectors"] for f in found] == [["browser_extension"],
                                                ["browser_extension", "desktop_proxy"]]


def test_only_request_rows_merge():
    reply = {**_desktop(), "kind": "desktop.chat.response"}
    assert len(dedupe([_browser(), reply])) == 2


@pytest.mark.parametrize("levels,expected", [
    (("observed", "inferred"), "observed"),
    (("inferred", "inferred"), "inferred"),
    (("observed_requested", "inferred"), "observed_requested"),
    (("observed", "observed"), "observed"),      # agreement is not promoted to verified
])
def test_merged_level_is_never_stronger_than_the_strongest_input(levels, expected):
    [f] = dedupe([_browser(level=levels[0]), _desktop(level=levels[1])])
    assert f["evidence_level"] == expected


def test_unknown_levels_are_weakest_but_never_dropped():
    assert strongest(["made_up", "inferred"]) == "inferred"
    assert strongest(["unattested", "made_up"]) == "unattested"
    assert strongest(["made_up"]) == "made_up"
    [f] = dedupe([_browser(level="made_up"), _desktop(level="made_up")])
    assert f["evidence_level"] == "made_up"


def test_proxy_joins_the_closest_send_not_the_first():
    """Review repro: browser at t=0 and t=3, proxy at t=3.5 -> joins the t=3 send."""
    found = dedupe([_browser(t="2026-11-28 10:00:00", level="inferred"),
                    _browser(t="2026-11-28 10:00:03", level="inferred"),
                    _desktop(t="2026-11-28 10:00:04", level="observed")])
    # wall_clock has whole seconds, so 3.5 s is written as 4 s: 1 s from the t=3
    # send, 4 s from the t=0 one (both inside the 5 s window)
    by_first = {f["first_seen"]: f for f in found}
    assert by_first["2026-11-28 10:00:03"]["collectors"] == ["browser_extension", "desktop_proxy"]
    assert by_first["2026-11-28 10:00:00"]["collectors"] == ["browser_extension"]
    # the t=0 send is not upgraded by the proxy's level for a different send
    assert by_first["2026-11-28 10:00:00"]["evidence_level"] == "inferred"
    assert by_first["2026-11-28 10:00:03"]["evidence_level"] == "observed"


def test_strength_order_is_the_schema_vocabulary():
    import json
    from pathlib import Path

    from byoai.integrations.shield_events import EVIDENCE_STRENGTH
    schema = json.loads((Path(__file__).resolve().parents[2] / "src" / "byoai"
                         / "shield_envelope.schema.json").read_text())
    assert set(EVIDENCE_STRENGTH) == set(schema["properties"]["evidence_level"]["enum"])


def test_inputs_are_not_mutated_and_order_is_stable():
    rows = [_desktop(t="2026-11-28 10:00:05", mac=B), _browser(), _desktop()]
    snapshot = [dict(r) for r in rows]
    found = dedupe(rows)
    assert rows == snapshot
    assert [f["text_hmac"] for f in found] == [A, B]


def test_negative_window_is_refused():
    with pytest.raises(ValueError):
        dedupe([], window_s=-1)

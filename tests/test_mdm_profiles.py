"""The shipped MDM files parse and point at what Shield actually reads."""
from __future__ import annotations

import plistlib
import xml.etree.ElementTree as ET
from pathlib import Path

from byoai.integrations import shield_enrol

MDM = Path(__file__).resolve().parents[1] / "packaging" / "mdm"
EXT = "jmfkiapbjoeaacihimbafjpogjajgmdn"  # the Chrome Web Store ID: force-install pulls from the store


def _profiles():
    return {p.name: plistlib.loads(p.read_bytes()) for p in (MDM / "macos").glob("*.mobileconfig")}


def test_every_profile_is_a_valid_configuration_with_unique_uuids():
    seen = set()
    for name, prof in _profiles().items():
        assert prof["PayloadType"] == "Configuration", name
        for item in [prof, *prof["PayloadContent"]]:
            assert item["PayloadUUID"] not in seen
            seen.add(item["PayloadUUID"])


def test_enrolment_profile_uses_shields_domain_and_keys():
    prof = _profiles()["coriqo-shield-enrolment.mobileconfig"]
    shield = next(p for p in prof["PayloadContent"] if p["PayloadType"] == shield_enrol.PLIST_DOMAIN)
    assert {"EnrolToken", "ServerUrl"} <= shield.keys()
    assert shield["RequireAccount"] is False  # offered, and off until an administrator turns it on


def test_login_items_cover_every_launch_agent_the_pkg_installs():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "build_shield_standalone", MDM.parents[1] / "scripts" / "build_shield_standalone.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    prof = _profiles()["coriqo-shield-login-items.mobileconfig"]
    rules = prof["PayloadContent"][0]["Rules"]
    labels = {r["RuleValue"] for r in rules if r["RuleType"] == "Label"}
    assert set(build.launch_agents()) <= labels


def test_extension_profile_force_installs_the_official_id():
    prof = _profiles()["coriqo-shield-browser-extension.mobileconfig"]
    for payload in prof["PayloadContent"]:
        assert payload["ExtensionSettings"][EXT]["installation_mode"] == "force_installed"


def test_admx_writes_the_registry_values_enrol_reads():
    ns = {"p": "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"}
    root = ET.parse(MDM / "windows" / "Coriqo.admx").getroot()
    adml = ET.parse(MDM / "windows" / "en-US" / "Coriqo.adml").getroot()
    strings = {s.get("id") for s in adml.iter(f"{{{ns['p']}}}string")}
    values = set()
    for pol in root.iter(f"{{{ns['p']}}}policy"):
        assert pol.get("key") == shield_enrol.REGISTRY_KEY
        assert pol.get("displayName")[len("$(string."):-1] in strings
        values |= {t.get("valueName") for t in pol.iter(f"{{{ns['p']}}}text")}
    assert values == {"EnrolToken", "ServerUrl"}
    need = next(p for p in root.iter(f"{{{ns['p']}}}policy") if p.get("name") == "RequireAccount")
    assert need.get("valueName") == "RequireAccount"
    on, off = (need.find(f"p:{tag}/p:decimal", ns).get("value") for tag in ("enabledValue", "disabledValue"))
    for value, required in ((on, True), (off, False)):
        got = shield_enrol.read_account_requirement(platform="win32", registry=lambda v=value: {"RequireAccount": int(v)})
        assert got.required is required and got.problem is None

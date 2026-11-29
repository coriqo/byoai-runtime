"""The coverage matrix script: exit 0, every scenario row present, never a pass for a pinned host."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "coverage_matrix.py"
CELLS = {"pass", "honest-gap", "fail"}


def _load():
    spec = importlib.util.spec_from_file_location("coverage_matrix", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["coverage_matrix"] = mod
    spec.loader.exec_module(mod)
    return mod


def _run() -> str:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _host_rows(out: str) -> list[list[str]]:
    rows = []
    for line in out.splitlines():
        if not line.startswith("| "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 9 and cells[1] in {"browser", "proxy", "pinned"}:
            rows.append(cells)
    return rows


def test_script_exits_zero_and_has_every_scenario_row():
    out = _run()
    mod = _load()
    for _, label in mod.SCENARIOS:
        assert any(line.startswith(f"| {label} |") for line in out.splitlines()), label


def test_every_cell_is_one_of_three_values():
    rows = _host_rows(_run())
    assert rows, "no host rows printed"
    for cells in rows:
        # columns: Host, Kind, App, five scenarios, Basis
        for value in cells[3:8]:
            assert value in {"pass", "honest-gap", "fail"}, cells


def test_no_pass_for_pinned_app():
    mod = _load()
    out = _run()
    for entry in mod.NOT_COVERED:
        rows = [r for r in _host_rows(out) if r[0] == entry["host"]]
        assert rows, entry["host"]
        for cells in rows:
            assert cells[1] == "pinned"
            assert "pass" not in cells[3:8], cells


def test_pinned_app_names_present_and_basis_is_by_code():
    out = _run()
    for name in ("Cursor", "Codeium", "Windsurf", "Perplexity"):
        assert any(f"| {name} |" in line for line in out.splitlines()), name
    assert "tested live" not in out


def test_unverified_proxy_host_is_never_pass():
    mod = _load()
    subs = [s for s in mod.subjects() if s.kind == "proxy" and not s.verified]
    assert subs
    for s in subs:
        for key, _ in mod.SCENARIOS:
            assert mod.cell(key, s, mod.browser_apps()) == mod.GAP


def test_native_desktop_and_auditor_never_pass():
    mod = _load()
    for s in mod.subjects():
        for key in ("native_desktop", "auditor_proof"):
            assert mod.cell(key, s, mod.browser_apps()) != mod.PASS, (s.host, key)


def test_mcp_and_personal_chat_are_never_pass_on_proxy_hosts():
    # Nothing in the code ties a proxy host to the MCP path or to a chat site, so these stay honest-gap.
    for cells in _host_rows(_run()):
        if cells[1] == "proxy":
            assert cells[3] != "pass" and cells[5] != "pass", cells


def test_a_host_matching_a_pinned_pattern_never_passes():
    mod = _load()
    sub = mod.Subject(kind="browser", host="api.cursor.sh", app="X", gate_ready=True)
    if mod.is_pinned("api.cursor.sh"):
        assert mod.cell("pasted_details", sub, set()) == "fail"

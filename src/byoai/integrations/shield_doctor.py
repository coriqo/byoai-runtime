"""``byoai-shield doctor``: what is wrong with this computer's Shield, in one read.

Meant for an IT admin (or an MDM script) before anyone opens a ticket. Each
check prints OK, WARN or FAIL and, when not OK, the one thing to do next.
It never prints the enrolment token: only which kind it is and where it came
from. Exit status is 0 when nothing FAILs.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

from byoai.integrations import shield_enrol

OK, WARN, FAIL = "OK", "WARN", "FAIL"
LOGIN_AGENT = Path("/Library/LaunchAgents/com.coriqo.shield.enrol.plist")


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""


def token_kind(token: str) -> str:
    for prefix, kind in (("cik_key_", "reusable enrolment key"), ("cik_live_", "single-use token")):
        if token.startswith(prefix):
            return kind
    return "unrecognised token format"


def check_managed(**managed_kw) -> tuple[Check, shield_enrol.ManagedEnrolment | None]:
    try:
        m = shield_enrol.read_managed(**managed_kw)
    except shield_enrol.EnrolInputError as exc:
        return Check("managed settings", FAIL, str(exc), "Fix the file or profile your MDM pushes."), None
    if m is None:
        return Check("managed settings", WARN, "No EnrolToken pushed by device management.",
                     "Fine for a manual install. For zero-touch, push EnrolToken and ServerUrl "
                     "(docs/msp-zero-touch.md)."), None
    kind = token_kind(m.token)
    status = WARN if kind == "unrecognised token format" else OK
    return Check("managed settings", status, f"{kind} from {m.source}",
                 "" if status == OK else "Check the token was copied whole from Coriqo."), m


def check_account_required(enrolled: bool, **managed_kw) -> Check | None:
    """Only when an administrator set it: on, or set in a way Shield will not follow."""
    r = shield_enrol.read_account_requirement(**managed_kw)
    if r.problem:
        return Check("account required", WARN, r.problem, "Until this is fixed, nobody is asked to connect.")
    if not r.required:
        return None
    return Check("account required", OK if enrolled else WARN, f"yes, from {r.source}",
                 "" if enrolled else "Open Shield's Coriqo page (/coriqo/connect) and sign in.")


def check_server(url: str | None, client: httpx.Client) -> list[Check]:
    if not url:
        return [Check("server address", WARN, "No server address known.",
                      "Push ServerUrl next to the token, or pass --server to enrol.")]
    try:
        url = shield_enrol.check_server_url(url)
    except shield_enrol.EnrolInputError as exc:
        return [Check("server address", FAIL, str(exc), "Set ServerUrl to the https:// address on the Enrol tab.")]
    checks = [Check("server address", OK, url)]
    try:
        r = client.get(url, timeout=8.0)
        checks.append(Check("server reachable", OK, f"HTTP {r.status_code}"))
    except httpx.ConnectError as exc:
        text = str(exc)
        if "CERTIFICATE" in text.upper() or "SSL" in text.upper():
            checks.append(Check("server reachable", FAIL, f"TLS failed: {text[:160]}",
                                "A proxy or firewall is replacing the certificate; allow this host through "
                                "TLS inspection."))
        else:
            checks.append(Check("server reachable", FAIL, f"cannot connect: {text[:160]}",
                                "Check DNS, firewall and proxy rules allow this host on port 443."))
    except httpx.HTTPError as exc:
        checks.append(Check("server reachable", FAIL, f"{type(exc).__name__}: {str(exc)[:160]}",
                            "Check network access to the server."))
    return checks


def check_enrolled(key_dir: Path):
    from byoai.recorder.enroll import EnrollmentError, load_enrollment_state
    try:
        st = load_enrollment_state(key_dir)
    except EnrollmentError as exc:
        return Check("enrolment", FAIL, f"enrolment state unreadable: {exc}",
                     "Run: byoai-shield enrol --force"), None
    if st is None:
        return Check("enrolment", FAIL, "This computer is not enrolled.",
                     "Run: byoai-shield enrol (or log out and in, so the login agent runs it)."), None
    tenant = st.tenant_slug or "unknown workspace"
    return Check("enrolment", OK, f"device {st.device_id} in {tenant}, since {st.enrolled_at}"), st


def check_service(port: int, connect: Callable[[tuple[str, int]], object]) -> Check:
    try:
        s = connect(("127.0.0.1", port))
        close = getattr(s, "close", None)
        if close:
            close()
    except OSError:
        return Check("local service", FAIL, f"nothing listening on 127.0.0.1:{port}",
                     "Start it: log out and in, or run "
                     "launchctl kickstart gui/$(id -u)/com.coriqo.shield (macOS).")
    return Check("local service", OK, f"listening on 127.0.0.1:{port}")


def check_login_agent(platform: str, agent: Path = LOGIN_AGENT) -> Check | None:
    if platform != "darwin":
        return None  # Windows enrols from the HKLM Run key the installer writes
    if agent.exists():
        return Check("login enrol agent", OK, str(agent))
    return Check("login enrol agent", WARN, f"{agent} is missing",
                 "Reinstall the Shield .pkg so new users enrol at login.")


def _connected_url(data_dir: Path) -> str | None:
    """The Coriqo address picked on the connect page (coriqo.json), if any."""
    try:
        url = json.loads((data_dir / "coriqo.json").read_text()).get("coriqo_url")
    except (OSError, ValueError, AttributeError):
        return None
    return url if isinstance(url, str) and url.strip() else None


def run_doctor(*, key_dir: Path, port: int, server: str | None = None,
               platform: str | None = None, client: httpx.Client | None = None,
               connect: Callable | None = None, login_agent: Path = LOGIN_AGENT,
               **managed_kw) -> list[Check]:
    platform = platform or sys.platform
    connect = connect or (lambda addr: socket.create_connection(addr, timeout=2.0))
    managed_check, managed = check_managed(platform=platform, **managed_kw)
    checks = [managed_check]
    enrol_check, state = check_enrolled(key_dir)
    url = (server or (state.coriqo_base_url if state else None) or (managed.server_url if managed else None)
           or _connected_url(key_dir.parent))
    own = client is None
    client = client or httpx.Client(follow_redirects=False)
    try:
        checks += check_server(url, client)
    finally:
        if own:
            client.close()
    checks += [enrol_check, check_service(port, connect)]
    required = check_account_required(state is not None, platform=platform, **managed_kw)
    if required:
        checks.append(required)
    agent = check_login_agent(platform, login_agent)
    if agent:
        checks.append(agent)
    return checks


def main(argv: list[str] | None = None, *, out=None, **kw) -> int:
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="byoai-shield doctor",
                                 description="Check this computer's Shield setup and say what to fix.")
    ap.add_argument("--server", help="server address to test (default: the enrolled or managed one)")
    ap.add_argument("--json", action="store_true", help="print the results as JSON, for MDM scripts")
    args = ap.parse_args(argv)
    if "key_dir" not in kw or "port" not in kw:
        from byoai.integrations.shield import DATA_DIR, DEFAULT_PORT, default_paths
        kw.setdefault("key_dir", default_paths(str(DATA_DIR / "captures.jsonl")).key_dir)
        kw.setdefault("port", DEFAULT_PORT)
    checks = run_doctor(server=args.server, **kw)
    failed = any(c.status == FAIL for c in checks)
    if args.json:
        json.dump({"ok": not failed, "checks": [asdict(c) for c in checks]}, out, indent=2)
        out.write("\n")
    else:
        for c in checks:
            out.write(f"{c.status:<4}  {c.name}: {c.detail}\n")
            if c.fix:
                out.write(f"      -> {c.fix}\n")
        out.write("\nAll good.\n" if not failed else "\nFix the FAIL lines above, then run doctor again.\n")
    return 1 if failed else 0

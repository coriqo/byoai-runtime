#!/usr/bin/env python3
"""Coriqo Shield MDM test lab: everything a real Jamf or Intune push does, on one Mac.

    python lab/mdm/lab.py init                       # lab CA, TLS cert, device identity, API key
    python lab/mdm/lab.py profiles --token-file T    # Shield's real profiles, filled in for the lab
    python lab/mdm/lab.py level1 --token-file T      # no MDM: the managed plist on this Mac, then enrol
    python lab/mdm/lab.py devices                    # Macs enrolled in the lab's NanoMDM
    python lab/mdm/lab.py push UDID FILE.mobileconfig   # InstallProfile, as Jamf would
    python lab/mdm/lab.py push-pkg UDID              # InstallEnterpriseApplication for the Shield .pkg

Everything it writes goes to lab/mdm/out/ (git-ignored). The lab CA is made here and
trusted only inside the VMs, through the CA profile; nothing is added to this Mac's
keychain. The enrolment token is read from a file, never from the command line, and is
never printed.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import plistlib
import secrets
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import NoReturn

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
OUT = HERE / "out"
PROFILES_SRC = REPO / "packaging" / "mdm" / "macos"
# UTM's "Shared Network" puts this Mac at 192.168.64.1 for every VM.
DEFAULT_HOST_IP = "192.168.64.1"
PORT = 8443


def die(msg: str) -> NoReturn:
    print(f"lab: {msg}", file=sys.stderr)
    sys.exit(1)


def _crypto():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import pkcs12
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        die("needs `cryptography`: pip install 'byoai-runtime[shield]'")
    return x509, hashes, serialization, rsa, pkcs12, ExtendedKeyUsageOID, NameOID


def _uuid(name: str) -> str:
    """Stable payload UUIDs, so pushing a profile again replaces it instead of adding one."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"coriqo-shield-lab/{name}")).upper()


def _cfg() -> dict:
    p = OUT / "lab.json"
    if not p.exists():
        die("run `python lab/mdm/lab.py init` first")
    return json.loads(p.read_text())


def _read_token(path: str | None) -> str:
    if not path:
        die("pass --token-file: a file holding only the enrolment token (cik_live_…)")
    p = Path(path).expanduser()
    tok = p.read_text().strip()
    if not tok:
        die(f"{p} is empty")
    return tok


# -- init ---------------------------------------------------------------------------------

def cmd_init(a) -> None:
    x509, hashes, serialization, rsa, pkcs12, EKU, NameOID = _crypto()
    OUT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT, 0o700)
    (OUT / ".gitignore").write_text("*\n")
    now = dt.datetime.now(dt.timezone.utc)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Coriqo Shield MDM lab")])

    ca_key = key()
    ca = (x509.CertificateBuilder().subject_name(name("Coriqo Shield lab CA")).issuer_name(name("Coriqo Shield lab CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=397))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA384()))

    def leaf(cn, eku, sans=None):
        k = key()
        b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(ca.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
             .not_valid_after(now + dt.timedelta(days=397))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return k, b.sign(ca_key, hashes.SHA384())

    ips = {a.host_ip, "127.0.0.1"}
    sans = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]
    tls_key, tls = leaf(a.host_ip, EKU.SERVER_AUTH, sans)
    dev_key, dev = leaf("Coriqo Shield lab device", EKU.CLIENT_AUTH)

    pem = serialization.Encoding.PEM
    nokey = serialization.NoEncryption()
    pk = serialization.PrivateFormat.TraditionalOpenSSL
    (OUT / "ca.pem").write_bytes(ca.public_bytes(pem))
    (OUT / "ca.key").write_bytes(ca_key.private_bytes(pem, pk, nokey))
    (OUT / "tls.pem").write_bytes(tls.public_bytes(pem) + ca.public_bytes(pem))
    (OUT / "tls.key").write_bytes(tls_key.private_bytes(pem, pk, nokey))
    p12_pass = secrets.token_urlsafe(12)
    (OUT / "device.p12").write_bytes(pkcs12.serialize_key_and_certificates(
        b"lab-device", dev_key, dev, None, serialization.BestAvailableEncryption(p12_pass.encode())))
    for f in ("ca.key", "tls.key", "device.p12"):
        os.chmod(OUT / f, 0o600)
    cfg = {"host_ip": a.host_ip, "port": PORT, "base": f"https://{a.host_ip}:{PORT}",
           "api_key": secrets.token_urlsafe(24), "p12_pass": p12_pass, "push_topic": a.push_topic or ""}
    (OUT / "lab.json").write_text(json.dumps(cfg, indent=2))
    os.chmod(OUT / "lab.json", 0o600)
    (OUT / "nanomdm.env").write_text(f"NANOMDM_API_KEY={cfg['api_key']}\n")
    os.chmod(OUT / "nanomdm.env", 0o600)
    print(f"lab CA, TLS cert for {a.host_ip}, device identity and API key written to {OUT}")
    if not a.push_topic:
        print("no APNs push topic yet: add it later with `init --push-topic com.apple.mgmt.External.…` "
              "(see README, 'APNs push certificate'). Level 1 needs none.")


def cmd_topic(a) -> None:
    cfg = _cfg()
    cfg["push_topic"] = a.topic
    (OUT / "lab.json").write_text(json.dumps(cfg, indent=2))
    print("push topic saved; run `profiles` again so the MDM enrolment profile carries it")


# -- profiles -----------------------------------------------------------------------------

def _wrap(ident: str, display: str, content: list[dict]) -> bytes:
    return plistlib.dumps({
        "PayloadContent": content, "PayloadDisplayName": display, "PayloadIdentifier": ident,
        "PayloadOrganization": "Coriqo Shield MDM lab", "PayloadScope": "System",
        "PayloadType": "Configuration", "PayloadUUID": _uuid(ident), "PayloadVersion": 1,
    })


def cmd_profiles(a) -> None:
    cfg = _cfg()
    token = _read_token(a.token_file)
    server = a.server or f"{cfg['base']}"
    dest = OUT / "profiles"
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dest, 0o700)
    ca_der = base64.b64decode("".join(
        line for line in (OUT / "ca.pem").read_text().splitlines() if "-----" not in line))

    # 1. The lab CA, so the VM trusts the lab's https (Coriqo via Caddy, and NanoMDM).
    (dest / "00-lab-ca.mobileconfig").write_bytes(_wrap("com.coriqo.shield.lab.ca", "Coriqo Shield lab CA", [{
        "PayloadType": "com.apple.security.root", "PayloadIdentifier": "com.coriqo.shield.lab.ca.cert",
        "PayloadUUID": _uuid("ca.cert"), "PayloadVersion": 1, "PayloadDisplayName": "Coriqo Shield lab CA",
        "PayloadContent": ca_der}]))

    # 2. MDM enrolment: the CA, the device identity and the MDM payload in one profile.
    if cfg.get("push_topic"):
        ident_uuid = _uuid("device.identity")
        (dest / "01-mdm-enrol.mobileconfig").write_bytes(_wrap("com.coriqo.shield.lab.mdm", "Coriqo Shield lab MDM", [
            {"PayloadType": "com.apple.security.root", "PayloadIdentifier": "com.coriqo.shield.lab.mdm.ca",
             "PayloadUUID": _uuid("mdm.ca"), "PayloadVersion": 1, "PayloadContent": ca_der},
            {"PayloadType": "com.apple.security.pkcs12", "PayloadIdentifier": "com.coriqo.shield.lab.mdm.identity",
             "PayloadUUID": ident_uuid, "PayloadVersion": 1, "Password": cfg["p12_pass"],
             "PayloadContent": (OUT / "device.p12").read_bytes()},
            {"PayloadType": "com.apple.mdm", "PayloadIdentifier": "com.coriqo.shield.lab.mdm.mdm",
             "PayloadUUID": _uuid("mdm.mdm"), "PayloadVersion": 1, "IdentityCertificateUUID": ident_uuid,
             "Topic": cfg["push_topic"], "ServerURL": f"{cfg['base']}/mdm", "CheckInURL": f"{cfg['base']}/mdm",
             "SignMessage": True, "AccessRights": 8191, "CheckOutWhenRemoved": True,
             "ServerCapabilities": ["com.apple.mdm.per-user-connections", "com.apple.mdm.bootstraptoken"]},
        ]))
        os.chmod(dest / "01-mdm-enrol.mobileconfig", 0o600)
    else:
        print("skipped 01-mdm-enrol (no push topic yet); the other profiles are ready")

    # 3. Shield's own shipped profiles, filled in exactly as an admin would.
    for src in sorted(PROFILES_SRC.glob("*.mobileconfig")):
        doc = plistlib.loads(src.read_bytes())
        for p in doc.get("PayloadContent", []):
            if p.get("PayloadType") == "com.coriqo.shield":
                p["EnrolToken"], p["ServerUrl"] = token, server
        out = dest / f"10-{src.name}"
        out.write_bytes(plistlib.dumps(doc))
        os.chmod(out, 0o600)
    print(f"profiles in {dest} (ServerUrl {server}); they hold the token, so keep them in the lab")


# -- level 1 ------------------------------------------------------------------------------

def cmd_level1(a) -> None:
    """The managed preference an MDM would leave, written by hand on this Mac, then `enrol`."""
    token = _read_token(a.token_file)
    server = a.server or "http://localhost:5173"
    plist = plistlib.dumps({"EnrolToken": token, "ServerUrl": server})
    target = "/Library/Managed Preferences/com.coriqo.shield.plist"
    staged = OUT / "level1.plist"
    OUT.mkdir(mode=0o700, exist_ok=True)
    os.chmod(OUT, 0o700)
    staged.write_bytes(plist)
    os.chmod(staged, 0o600)
    print("Writing the managed preference needs root (an MDM writes it as root). Run:\n")
    print(f'  sudo install -o root -g wheel -m 644 "{staged}" "{target}" && rm "{staged}"\n')
    print("then, as yourself (Shield's key is per user):\n")
    print("  byoai-shield enrol           # reads the managed preference; already-enrolled counts as success")
    print("  byoai-shield enrol --force   # to enrol again after revoking the device in Coriqo\n")
    print(f'Clean up afterwards:  sudo rm "{target}"')


# -- NanoMDM ------------------------------------------------------------------------------

def _api(path: str, body: bytes | None = None, method: str = "PUT"):
    cfg = _cfg()
    req = urllib.request.Request(f"https://127.0.0.1:{cfg['port']}/api/v1/{path}", data=body, method=method)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"nanomdm:{cfg['api_key']}".encode()).decode())
    import ssl
    ctx = ssl.create_default_context(cafile=str(OUT / "ca.pem"))
    with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
        return r.status, r.read().decode()


def cmd_devices(a) -> None:
    # NanoMDM's filekv store keeps one entry per enrolment; their names are the device UDIDs.
    import re
    root = HERE / "state" / "nanomdm"
    udid = re.compile(r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$|^[0-9A-F]{8}-[0-9A-F]{16}$")
    ids = sorted({p.name for p in root.rglob("*") if udid.match(p.name)}) if root.exists() else []
    print("\n".join(ids) if ids else "no devices yet: install 01-mdm-enrol.mobileconfig in a VM")


def _enqueue(udid: str, command: dict) -> None:
    uid = str(uuid.uuid4()).upper()
    body = plistlib.dumps({"CommandUUID": uid, "Command": command})
    status, out = _api(f"enqueue/{udid}", body)
    print(f"queued {command['RequestType']} {uid} → HTTP {status}\n{out}")


def cmd_push(a) -> None:
    data = Path(a.file).read_bytes()
    _enqueue(a.udid, {"RequestType": "InstallProfile", "Payload": data})


def cmd_push_pkg(a) -> None:
    cfg = _cfg()
    pkg = Path(a.pkg)
    if not pkg.exists():
        die(f"{pkg} not found: build it (shield-standalone workflow) and copy it into lab/mdm/state/www/")
    # Apple's manifest format requires MD5 here; it is a download check, not a signature.
    md5 = hashlib.md5(pkg.read_bytes(), usedforsecurity=False).hexdigest()
    url = f"{cfg['base']}/pkg/{pkg.name}"
    manifest = {"items": [{"assets": [{"kind": "software-package", "md5-size": pkg.stat().st_size,
                                       "md5s": [md5], "url": url}],
                           "metadata": {"bundle-identifier": "com.coriqo.shield", "bundle-version": "0",
                                        "kind": "software", "title": "Coriqo Shield"}}]}
    _enqueue(a.udid, {"RequestType": "InstallEnterpriseApplication", "Manifest": manifest})
    print("macOS only installs a signed distribution package this way: an unsigned build failing here "
          "is the signing gap, not a lab fault.")


def cmd_mint_token(a) -> None:
    """Mint a single-use Shield enrolment token on the local Coriqo and save it to a file.
    You type the admin sign-in; the token goes to the file and is never printed."""
    import getpass

    def call(path: str, body: dict, bearer: str | None = None) -> dict:
        req = urllib.request.Request(a.coriqo.rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {bearer}"} if bearer else {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            die(f"{path}: HTTP {e.code} {e.read()[:300].decode(errors='replace')}")

    user = input(f"Coriqo admin username at {a.coriqo}: ").strip()
    pw = getpass.getpass("Password (not shown): ")
    login = call("/api/v1/auth/token",
                 {"username": user, "password": pw, "tenant_slug": a.tenant})
    access = login.get("access_token") or die("sign-in answered without a token")
    body = {"label": a.label, "ttl_hours": a.ttl_hours,
            "reason": "Shield MDM lab, level 1"}
    if a.replaces:
        body["replaces_device_id"] = a.replaces
    out = call("/api/v1/agent-runtime/enrollment-tokens", body, access)
    raw = out.get("token") or die("mint answered without a token")
    dest = Path(a.out).expanduser()
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(raw + "\n")
    os.chmod(dest, 0o600)
    print(f"token for {out.get('tenant_slug') or 'the workspace'} saved to {dest} "
          f"(single use, expires {out.get('expires_at')})"
          + (f"; redeeming it revokes device {a.replaces}" if a.replaces else ""))


def cmd_pushcert(a) -> None:
    """Upload the APNs push certificate and its key to NanoMDM; saves its topic for the profile."""
    body = Path(a.cert).read_bytes() + b"\n" + Path(a.key).read_bytes()
    status, out = _api("pushcert", body)
    print(f"HTTP {status}\n{out}")
    try:
        topic = json.loads(out).get("topic")
    except ValueError:
        topic = None
    if topic:
        cmd_topic(argparse.Namespace(topic=topic))


def cmd_query(a) -> None:
    _enqueue(a.udid, {"RequestType": a.request_type})


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="lab CA, TLS cert, device identity, API key")
    p.add_argument("--host-ip", default=DEFAULT_HOST_IP)
    p.add_argument("--push-topic", default="")
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser("topic", help="save the APNs push topic")
    p.add_argument("topic")
    p.set_defaults(fn=cmd_topic)
    for name, fn in (("profiles", cmd_profiles), ("level1", cmd_level1)):
        p = sub.add_parser(name)
        p.add_argument("--token-file", required=True)
        p.add_argument("--server", help="Coriqo address the computer uses (default: the lab's Caddy, or localhost for level1)")
        p.set_defaults(fn=fn)
    sub.add_parser("devices").set_defaults(fn=cmd_devices)
    p = sub.add_parser("push", help="InstallProfile")
    p.add_argument("udid")
    p.add_argument("file")
    p.set_defaults(fn=cmd_push)
    p = sub.add_parser("push-pkg", help="InstallEnterpriseApplication")
    p.add_argument("udid")
    p.add_argument("--pkg", default=str(HERE / "state" / "www" / "CoriqoShield.pkg"))
    p.set_defaults(fn=cmd_push_pkg)
    p = sub.add_parser("mint-token", help="mint an enrolment token on the local Coriqo (you type the sign-in)")
    p.add_argument("--coriqo", default="http://localhost:8000")
    p.add_argument("--tenant", default="acme_bank", help="workspace slug to sign in to")
    p.add_argument("--out", default="~/coriqo-lab-token.txt")
    p.add_argument("--label", default="Shield MDM lab")
    p.add_argument("--ttl-hours", type=int, default=24)
    p.add_argument("--replaces", help="Coriqo device id this computer takes over from (revoked on redeem)")
    p.set_defaults(fn=cmd_mint_token)
    p = sub.add_parser("pushcert", help="upload the APNs push certificate to NanoMDM")
    p.add_argument("cert")
    p.add_argument("key")
    p.set_defaults(fn=cmd_pushcert)
    p = sub.add_parser("query", help="a read-only command, e.g. ProfileList, InstalledApplicationList")
    p.add_argument("udid")
    p.add_argument("request_type")
    p.set_defaults(fn=cmd_query)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()

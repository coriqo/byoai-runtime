"""One capture CA per computer, for managed (MDM) installs.

The installer, running as an administrator or SYSTEM, runs
``byoai-shield capture --install-machine-ca``. That creates a CA in
``%ProgramData%\\Coriqo\\Shield\\mitm`` and trusts it in the computer's Root store,
so no user is asked to trust anything and IT pushes no certificate.

The CA carries X.509 name constraints: it may only vouch for the AI hosts Shield
reads (Shield's host table), and for no IP address. Even with its private key, a
certificate for a bank, a mail server or any other site does not validate. Every
user on the computer can read the key (the capture runs as each user), which the
constraints make an acceptable trade: the worst a local user can do with it is read
AI traffic, which Shield already records.

When the host table changes in an upgrade, the installer's next run replaces the
CA (and removes the old one from the Root store). ``--remove-machine-ca`` undoes it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

CA_NAME = "mitmproxy"  # mitmproxy's file prefix, as in shield_capture
CA_ORG = "Coriqo Shield"
CA_CN = "Coriqo Shield (this computer, AI hosts only)"
META = "machine-ca.json"
VALID_YEARS = 10


def machine_dir() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Coriqo" / "Shield" / "mitm"


def permitted_domains(hosts: Iterable[dict] | None = None) -> list[str]:
    """The DNS names the CA may vouch for: each host-table entry without its ``*.``,
    dropping any already covered by a parent in the list (a constraint on
    ``openai.com`` covers ``chat.openai.com``)."""
    if hosts is None:
        from byoai.integrations.shield_proxy import HOSTS
        hosts = HOSTS
    names = {h["host"].removeprefix("*.").lower() for h in hosts}
    return sorted(n for n in names
                  if not any(n != p and n.endswith("." + p) for p in names))


def build_ca(domains: list[str], now: dt.datetime | None = None):
    """A new name-constrained CA. Returns (private key, certificate)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = now or dt.datetime.now(dt.timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_CN),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, CA_ORG)])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=2))
        .not_valid_after(now + dt.timedelta(days=365 * VALID_YEARS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.NameConstraints(
            permitted_subtrees=[x509.DNSName(d) for d in domains],
            excluded_subtrees=[x509.IPAddress(ipaddress.ip_network("0.0.0.0/0")),
                               x509.IPAddress(ipaddress.ip_network("::/0"))]), critical=True)
        .add_extension(ski, critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def write_store(directory: Path, key, cert) -> None:
    """The files mitmproxy's CertStore.from_store reads, so a user's capture loads
    the CA without writing anything into this (read-only for them) folder."""
    from cryptography.hazmat.primitives import serialization
    from mitmproxy.certs import DEFAULT_DHPARAM  # pyright: ignore[reportMissingImports]

    directory.mkdir(parents=True, exist_ok=True)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / f"{CA_NAME}-ca.pem").write_bytes(key_pem + cert_pem)
    (directory / f"{CA_NAME}-ca-cert.pem").write_bytes(cert_pem)
    (directory / f"{CA_NAME}-ca-cert.cer").write_bytes(cert_pem)
    (directory / f"{CA_NAME}-dhparam.pem").write_bytes(DEFAULT_DHPARAM)


def thumbprint(cert) -> str:
    from cryptography.hazmat.primitives import serialization
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest()  # noqa: S324  # Windows' certificate id


def _run(args: list[str]) -> bool:
    try:
        got = subprocess.run(args, capture_output=True, check=False, timeout=120,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return got.returncode == 0


def trust_machine(cer: Path) -> bool:
    """Add to the computer's Root store (needs an administrator; asks nobody)."""
    return _run(["certutil", "-addstore", "-f", "Root", str(cer)])


def untrust_machine(sha1: str) -> bool:
    return _run(["certutil", "-delstore", "Root", sha1])


def lock_down(directory: Path) -> None:
    """SYSTEM and Administrators may change the folder; users may only read it."""
    if sys.platform != "win32":
        return
    _run(["icacls", str(directory), "/inheritance:r",
          "/grant:r", "*S-1-5-18:(OI)(CI)F",        # SYSTEM
          "/grant:r", "*S-1-5-32-544:(OI)(CI)F",    # Administrators
          "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"])  # Users


def _read_meta(directory: Path) -> dict:
    try:
        return json.loads((directory / META).read_text())
    except (OSError, ValueError):
        return {}


def install(directory: Path | None = None, *, domains: list[str] | None = None,
            trust: Callable[[Path], bool] = trust_machine,
            untrust: Callable[[str], bool] = untrust_machine) -> str:
    """Create (or keep) the computer's CA and trust it. Returns "created",
    "replaced" or "unchanged". Raises RuntimeError when the Root store refuses it."""
    directory = directory or machine_dir()
    domains = domains if domains is not None else permitted_domains()
    meta = _read_meta(directory)
    cer = directory / f"{CA_NAME}-ca-cert.cer"
    if meta.get("domains") == domains and (directory / f"{CA_NAME}-ca.pem").exists():
        if not trust(cer):  # idempotent; puts it back if someone removed it
            raise RuntimeError("could not add Shield's certificate to the computer's Root store")
        return "unchanged"
    if meta.get("sha1"):
        untrust(meta["sha1"])
    key, cert = build_ca(domains)
    write_store(directory, key, cert)
    (directory / META).write_text(json.dumps({"domains": domains, "sha1": thumbprint(cert)}))
    lock_down(directory)
    if not trust(cer):
        raise RuntimeError("could not add Shield's certificate to the computer's Root store")
    return "replaced" if meta else "created"


def remove(directory: Path | None = None, *,
           untrust: Callable[[str], bool] = untrust_machine) -> bool:
    """Untrust and delete the computer's CA. True if there was one."""
    directory = directory or machine_dir()
    meta = _read_meta(directory)
    if meta.get("sha1"):
        untrust(meta["sha1"])
    if directory.exists():
        shutil.rmtree(directory, ignore_errors=True)
        return True
    return bool(meta)


def available(directory: Path | None = None) -> bool:
    """True when this computer has a CA from the installer that this user can read."""
    if sys.platform != "win32":
        return False
    directory = directory or machine_dir()
    return os.access(directory / f"{CA_NAME}-ca.pem", os.R_OK) and (directory / META).exists()

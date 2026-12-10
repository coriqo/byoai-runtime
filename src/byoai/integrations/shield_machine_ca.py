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

A standard user can create folders under ProgramData, so the folder is never
believed: its thumbprint and host list are recorded in HKLM (administrators only),
the folder is taken over (owner Administrators, inherited rights dropped, any
junction refused) before it is used, and the Root store gets the certificate from
memory through the Windows API, after its thumbprint and name constraints are
checked, never from a file a user might have swapped.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

CA_NAME = "mitmproxy"  # mitmproxy's file prefix, as in shield_capture
CA_ORG = "Coriqo Shield"
CA_CN = "Coriqo Shield (this computer, AI hosts only)"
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
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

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
        # TLS servers only: Windows applies a CA's EKU to every certificate under it, so
        # its key (readable by users) cannot make a code-signing or e-mail certificate.
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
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


def _der(cert) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return cert.public_bytes(serialization.Encoding.DER)


def constraints_ok(cert, domains: list[str]) -> bool:
    """The certificate is a CA limited to exactly these DNS names and no IP address."""
    from cryptography import x509
    try:
        nc = cert.extensions.get_extension_for_class(x509.NameConstraints)
    except x509.ExtensionNotFound:
        return False
    permitted = sorted(n.value for n in (nc.value.permitted_subtrees or [])
                       if isinstance(n, x509.DNSName))
    excluded = {str(n.value) for n in (nc.value.excluded_subtrees or [])
                if isinstance(n, x509.IPAddress)}
    others = [n for n in (nc.value.permitted_subtrees or []) if not isinstance(n, x509.DNSName)]
    try:
        eku = list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    except x509.ExtensionNotFound:
        return False
    from cryptography.x509.oid import ExtendedKeyUsageOID
    return (nc.critical and permitted == sorted(domains) and not others
            and excluded == {"0.0.0.0/0", "::/0"} and eku == [ExtendedKeyUsageOID.SERVER_AUTH])


# --- Windows: Root store from memory, a record only administrators can write ---------

RECORD_KEY = r"SOFTWARE\Coriqo\Shield"  # HKLM; not Policies (that is IT's)
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _crypt32():
    import ctypes
    from ctypes import wintypes
    c = ctypes.WinDLL("crypt32", use_last_error=True)
    c.CertOpenStore.restype = wintypes.HANDLE
    c.CertOpenStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE,
                                wintypes.DWORD, ctypes.c_wchar_p]
    c.CertAddEncodedCertificateToStore.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                   ctypes.c_char_p, wintypes.DWORD,
                                                   wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    c.CertFindCertificateInStore.restype = ctypes.c_void_p
    c.CertFindCertificateInStore.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                             wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    c.CertDeleteCertificateFromStore.argtypes = [ctypes.c_void_p]
    c.CertSetCertificateContextProperty.argtypes = [ctypes.c_void_p, wintypes.DWORD,
                                                    wintypes.DWORD, ctypes.c_void_p]
    c.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    c.CertCloseStore.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    return c


def _open_root(c):
    CERT_STORE_PROV_SYSTEM_W = 10
    CERT_SYSTEM_STORE_LOCAL_MACHINE = 2 << 16
    store = c.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, None,
                            CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT")
    if not store:
        raise OSError("cannot open the computer's Root store (run as an administrator)")
    return store


def trust_machine(der: bytes) -> bool:
    """Add to the computer's Root store from memory (needs an administrator; asks nobody)."""
    c = _crypt32()
    store = _open_root(c)
    try:
        import ctypes
        X509_ASN_ENCODING, CERT_STORE_ADD_REPLACE_EXISTING = 1, 3
        CERT_ENHKEY_USAGE_PROP_ID = 9
        ctx = ctypes.c_void_p()
        if not c.CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, len(der),
                                                  CERT_STORE_ADD_REPLACE_EXISTING,
                                                  ctypes.byref(ctx)):
            return False
        try:
            # The store entry itself allows Server Authentication only, whatever the
            # certificate says: Windows enforces this property on every chain.
            usage = _server_auth_only_der()

            class Blob(ctypes.Structure):
                _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_char_p)]
            blob = Blob(len(usage), usage)
            return bool(c.CertSetCertificateContextProperty(ctx, CERT_ENHKEY_USAGE_PROP_ID, 0,
                                                            ctypes.byref(blob)))
        finally:
            c.CertFreeCertificateContext(ctx)
    finally:
        c.CertCloseStore(store, 0)


def _server_auth_only_der() -> bytes:
    """DER of an EKU extension value listing only Server Authentication."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    return x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]).public_bytes()


def untrust_machine(sha1: str) -> bool:
    """Remove the certificate with this thumbprint from the computer's Root store."""
    if not HEX40.match(sha1 or ""):
        return False
    import ctypes
    c = _crypt32()
    store = _open_root(c)
    try:
        X509_ASN_ENCODING, CERT_FIND_SHA1_HASH = 1, 1 << 16

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_char_p)]
        raw = bytes.fromhex(sha1)
        blob = Blob(len(raw), raw)
        ctx = c.CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH,
                                           ctypes.byref(blob), None)
        return bool(ctx) and bool(c.CertDeleteCertificateFromStore(ctx))
    finally:
        c.CertCloseStore(store, 0)


def read_record() -> dict:
    if sys.platform != "win32":
        return {}
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RECORD_KEY) as k:
            raw, _ = winreg.QueryValueEx(k, "MachineCA")
        rec = json.loads(raw)
        return rec if isinstance(rec, dict) else {}
    except (OSError, ValueError):
        return {}


def write_record(rec: dict | None) -> None:
    import winreg
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, RECORD_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if rec is None:
            try:
                winreg.DeleteValue(k, "MachineCA")
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, "MachineCA", 0, winreg.REG_SZ, json.dumps(rec))


def _is_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return path.is_symlink() or bool(getattr(st, "st_file_attributes", 0) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def secure_dir(directory: Path) -> None:
    """Make the folder (and Coriqo's top folder above it) belong to administrators
    before anything in it is used: refuse links, take ownership, drop inherited and
    user-added rights, then empty it. Windows only."""
    top = directory.parents[1]  # ...\ProgramData\Coriqo
    chain = [top, directory.parent, directory]
    for p in chain:
        if _is_reparse(p):
            raise RuntimeError(f"{p} is a link; refusing to use it")
    for p in chain:
        p.mkdir(exist_ok=True)
        if not _run(["icacls", str(p), "/setowner", "*S-1-5-32-544"]):
            raise RuntimeError(f"cannot take ownership of {p}")
        if not _run(["icacls", str(p), "/inheritance:r",
                     "/grant:r", "*S-1-5-18:(OI)(CI)F",        # SYSTEM
                     "/grant:r", "*S-1-5-32-544:(OI)(CI)F",    # Administrators
                     "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"]):  # Users: read
            raise RuntimeError(f"cannot secure {p}")
        if _is_reparse(p):  # swapped between the check and the lock
            raise RuntimeError(f"{p} is a link; refusing to use it")
    for entry in directory.iterdir():
        if entry.is_dir() and not _is_reparse(entry):
            raise RuntimeError(f"unexpected folder {entry}")
        entry.unlink()  # a link or a file: removes the entry, never its target


def _run(args: list[str]) -> bool:
    try:
        got = subprocess.run(args, capture_output=True, check=False, timeout=120,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return got.returncode == 0


def _load_cert(directory: Path):
    from cryptography import x509
    try:
        return x509.load_pem_x509_certificate((directory / f"{CA_NAME}-ca-cert.pem").read_bytes())
    except (OSError, ValueError):
        return None


def install(directory: Path | None = None, *, domains: list[str] | None = None,
            trust: Callable[[bytes], bool] = trust_machine,
            untrust: Callable[[str], bool] = untrust_machine,
            record: tuple[Callable[[], dict], Callable[[dict | None], None]] = (read_record, write_record),
            secure: Callable[[Path], None] = secure_dir) -> str:
    """Create (or keep) the computer's CA and trust it. Returns "created", "replaced"
    or "unchanged". Raises RuntimeError when the folder or the Root store refuses."""
    directory = directory or machine_dir()
    domains = domains if domains is not None else permitted_domains()
    read, write = record
    rec = read()
    cert = _load_cert(directory)
    if (cert is not None and rec.get("domains") == domains and rec.get("sha1") == thumbprint(cert)
            and constraints_ok(cert, domains) and not _is_reparse(directory)):
        if not trust(_der(cert)):  # idempotent; puts it back if someone removed it
            raise RuntimeError("could not add Shield's certificate to the computer's Root store")
        return "unchanged"
    if rec.get("sha1"):
        untrust(rec["sha1"])
    secure(directory)
    key, cert = build_ca(domains)
    write_store(directory, key, cert)
    write({"domains": domains, "sha1": thumbprint(cert)})
    if not trust(_der(cert)):
        raise RuntimeError("could not add Shield's certificate to the computer's Root store")
    return "replaced" if rec else "created"


def remove(directory: Path | None = None, *,
           untrust: Callable[[str], bool] = untrust_machine,
           record: tuple[Callable[[], dict], Callable[[dict | None], None]] = (read_record, write_record)) -> bool:
    """Untrust the recorded CA and delete its files. True if there was one."""
    directory = directory or machine_dir()
    read, write = record
    rec = read()
    if rec.get("sha1"):
        untrust(rec["sha1"])
        write(None)
    if directory.exists() and not _is_reparse(directory):
        for entry in directory.iterdir():
            if entry.is_file() or _is_reparse(entry):
                entry.unlink()
        directory.rmdir()
        return True
    return bool(rec)


def available(directory: Path | None = None) -> bool:
    """True when this computer has a CA from the installer that this user can read."""
    if sys.platform != "win32":
        return False
    directory = directory or machine_dir()
    if not os.access(directory / f"{CA_NAME}-ca.pem", os.R_OK) or _is_reparse(directory):
        return False
    cert = _load_cert(directory)
    return cert is not None and read_record().get("sha1") == thumbprint(cert)

"""One capture CA per computer, for managed (MDM) installs.

The installer, running as an administrator or SYSTEM, runs
``byoai-shield capture --install-machine-ca``. That creates a CA in the
program's ``capture-ca`` folder and trusts it in the computer's Root store,
so no user is asked to trust anything and IT pushes no certificate.

The CA carries X.509 name constraints: it may only vouch for the AI hosts Shield
reads (Shield's host table), and for no IP address. Even with its private key, a
certificate for a bank, a mail server or any other site does not validate. Every
user on the computer can read the key (the capture runs as each user), which the
constraints make an acceptable trade: the worst a local user can do with it is read
AI traffic, which Shield already records.

When the host table changes in an upgrade, the installer's next run replaces the
CA (and removes the old one from the Root store). ``--remove-machine-ca`` undoes it.

The CA lives in the installed program's folder under Program Files, which only
administrators can write (a ProgramData folder could be pre-created by any user).
Its thumbprint and host list are also recorded in HKLM, and the Root store gets the
certificate from memory through the Windows API after its thumbprint, name
constraints and EKU are checked, never from a file. Its EKU (and the Root store
entry's) allow TLS server authentication only.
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


FILES = (f"{CA_NAME}-ca.pem", f"{CA_NAME}-ca-cert.pem", f"{CA_NAME}-ca-cert.cer",
         f"{CA_NAME}-dhparam.pem")


def machine_dir() -> Path | None:
    """``capture-ca`` next to the installed program (C:\\Program Files\\Coriqo Shield), where
    a standard user can create nothing, so nobody can plant files there before the
    installer runs. None when Shield is not the installed (frozen) program."""
    if not getattr(sys, "frozen", False):
        return None
    return Path(sys.executable).resolve().parent / "capture-ca"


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
    return hashlib.sha1(_der(cert)).hexdigest()  # noqa: S324  # Windows' certificate id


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
    if sys.platform != "win32":
        raise OSError("the certificate store exists only on Windows")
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


def _blob():
    """CRYPT_DATA_BLOB."""
    import ctypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_char_p)]
    return Blob


def _open_root(c, readonly: bool = False):
    CERT_STORE_PROV_SYSTEM_W = 10
    CERT_SYSTEM_STORE_LOCAL_MACHINE = 2 << 16
    CERT_STORE_READONLY_FLAG = 0x8000
    flags = CERT_SYSTEM_STORE_LOCAL_MACHINE | (CERT_STORE_READONLY_FLAG if readonly else 0)
    store = c.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, None, flags, "ROOT")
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

            blob = _blob()(len(usage), usage)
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

        raw = bytes.fromhex(sha1)
        blob = _blob()(len(raw), raw)
        ctx = c.CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH,
                                           ctypes.byref(blob), None)
        return bool(ctx) and bool(c.CertDeleteCertificateFromStore(ctx))
    finally:
        c.CertCloseStore(store, 0)


def machine_trusted(sha1: str) -> bool:
    """Whether the computer's Root store holds this certificate (any user may ask)."""
    if sys.platform != "win32" or not HEX40.match(sha1 or ""):
        return False
    import ctypes
    try:
        c = _crypt32()
        store = _open_root(c, readonly=True)
    except OSError:
        return False
    try:
        raw = bytes.fromhex(sha1)
        blob = _blob()(len(raw), raw)
        ctx = c.CertFindCertificateInStore(store, 1, 0, 1 << 16, ctypes.byref(blob), None)
        if ctx:
            c.CertFreeCertificateContext(ctx)
        return bool(ctx)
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
    if sys.platform != "win32":
        raise OSError("the registry exists only on Windows")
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


def prepare_dir(directory: Path) -> None:
    """Create the folder and clear Shield's own files from it (by name only)."""
    if _is_reparse(directory):
        raise RuntimeError(f"{directory} is a link; refusing to use it")
    directory.mkdir(exist_ok=True)
    for name in FILES:
        (directory / name).unlink(missing_ok=True)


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


def _key_matches(directory: Path, cert) -> bool:
    """The key file holds the private key of this certificate."""
    from cryptography.hazmat.primitives import serialization
    try:
        key = serialization.load_pem_private_key((directory / f"{CA_NAME}-ca.pem").read_bytes(), None)
    except (OSError, ValueError, TypeError):
        return False
    pub = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    return key.public_key().public_bytes(*pub) == cert.public_key().public_bytes(*pub)


def valid_ca(directory: Path, rec: dict, domains: list[str] | None = None):
    """The folder's CA when it is the one the installer recorded, whole (key and
    certificate), constrained to the recorded (or given) hosts; else None. The one
    check both the installer and each user's capture use."""
    if _is_reparse(directory):
        return None
    domains = rec.get("domains") if domains is None else domains
    cert = _load_cert(directory)
    if (cert is None or not isinstance(domains, list) or rec.get("domains") != domains
            or rec.get("sha1") != thumbprint(cert) or not constraints_ok(cert, domains)
            or not _key_matches(directory, cert)):
        return None
    return cert


def install(directory: Path | None = None, *, domains: list[str] | None = None,
            trust: Callable[[bytes], bool] = trust_machine,
            untrust: Callable[[str], bool] = untrust_machine,
            record: tuple[Callable[[], dict], Callable[[dict | None], None]] = (read_record, write_record),
            prepare: Callable[[Path], None] = prepare_dir) -> str:
    """Create (or keep) the computer's CA and trust it. Returns "created", "replaced"
    or "unchanged". Raises RuntimeError when the folder or the Root store refuses."""
    directory = directory or machine_dir()
    if directory is None:
        raise RuntimeError("the computer certificate needs the installed Shield program")
    domains = domains if domains is not None else permitted_domains()
    read, write = record
    rec = read()
    cert = valid_ca(directory, rec, domains)
    if cert is not None:
        if not trust(_der(cert)):  # idempotent; puts it back if someone removed it
            raise RuntimeError("could not add Shield's certificate to the computer's Root store")
        return "unchanged"
    if rec.get("sha1"):
        untrust(rec["sha1"])
    prepare(directory)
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
    if directory is not None and directory.exists() and not _is_reparse(directory):
        for name in FILES:
            (directory / name).unlink(missing_ok=True)
        try:
            directory.rmdir()  # only if empty
        except OSError:
            pass
        return True
    return bool(rec)


def available(directory: Path | None = None) -> bool:
    """True when this computer has the installer's CA, whole and still trusted by the
    computer, and this user can read it."""
    if sys.platform != "win32":
        return False
    directory = directory or machine_dir()
    if directory is None:
        return False
    if not os.access(directory / f"{CA_NAME}-ca.pem", os.R_OK):
        return False
    rec = read_record()
    return valid_ca(directory, rec) is not None and machine_trusted(rec["sha1"])

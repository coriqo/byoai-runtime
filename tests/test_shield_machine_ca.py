"""The per-computer capture CA: its name constraints let it vouch for the AI hosts
only, and install/remove keep the Root store in step."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress

import pytest

pytest.importorskip("mitmproxy")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError  # noqa: E402

from byoai.integrations import shield_machine_ca as mca  # noqa: E402

NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture(scope="module")
def ca():
    return mca.build_ca(mca.permitted_domains(), now=NOW)


def _leaf(ca, *, dns: str | None = None, ip: str | None = None):
    ca_key, ca_cert = ca
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    san = [x509.DNSName(dns)] if dns else [x509.IPAddress(ipaddress.ip_address(ip))]
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns or ip)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))


def _verify(ca, leaf, name):
    verifier = PolicyBuilder().store(Store([ca[1]])).time(NOW).build_server_verifier(name)
    verifier.verify(leaf, [])


@pytest.mark.parametrize("host", ["api.anthropic.com", "claude.ai", "chatgpt.com",
                                  "api.openai.com", "x.openai.azure.com", "api.mistral.ai",
                                  "generativelanguage.googleapis.com"])
def test_ai_hosts_validate(ca, host):
    _verify(ca, _leaf(ca, dns=host), x509.DNSName(host))


@pytest.mark.parametrize("host", ["example.com", "mail.google.com", "login.microsoftonline.com",
                                  "evil-anthropic.com", "anthropic.com.attacker.net",
                                  "www.mistral.ai", "google.com"])
def test_other_hosts_are_refused_even_with_the_key(ca, host):
    with pytest.raises(VerificationError):
        _verify(ca, _leaf(ca, dns=host), x509.DNSName(host))


def test_ip_addresses_are_refused(ca):
    with pytest.raises(VerificationError):
        _verify(ca, _leaf(ca, ip="10.0.0.1"), x509.IPAddress(ipaddress.ip_address("10.0.0.1")))


def test_ca_is_for_tls_servers_only(ca):
    eku = ca[1].extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert mca._server_auth_only_der() == x509.ExtendedKeyUsage(
        [ExtendedKeyUsageOID.SERVER_AUTH]).public_bytes()


def test_ca_extensions(ca):
    cert = ca[1]
    nc = cert.extensions.get_extension_for_class(x509.NameConstraints)
    assert nc.critical
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    assert "Coriqo Shield" in cert.subject.rfc4514_string()


def test_permitted_domains_drop_covered_children():
    got = mca.permitted_domains([{"host": "*.openai.com"}, {"host": "chat.openai.com"},
                                 {"host": "openai.com"}, {"host": "api.groq.com"}])
    assert got == ["api.groq.com", "openai.com"]


class Fakes:
    """The Root store, the HKLM record and the folder takeover, in memory."""
    def __init__(self):
        self.root: dict[str, bytes] = {}
        self.rec: dict = {}
        self.secured = 0

    def trust(self, der):
        self.root[hashlib.sha1(der).hexdigest()] = der  # noqa: S324
        return True

    def untrust(self, sha1):
        return self.root.pop(sha1, None) is not None

    def kw(self):
        return {"trust": self.trust, "untrust": self.untrust, "prepare": self.prepare,
                "record": (lambda: dict(self.rec), self.write)}

    def write(self, rec):
        self.rec = dict(rec) if rec else {}

    def prepare(self, d):
        self.secured += 1
        d.mkdir(parents=True, exist_ok=True)
        mca.prepare_dir(d)


def test_install_is_idempotent_and_replaces_on_host_change(tmp_path):
    f = Fakes()
    assert mca.install(tmp_path, domains=["openai.com"], **f.kw()) == "created"
    first = f.rec["sha1"]
    assert list(f.root) == [first]
    assert (tmp_path / "mitmproxy-ca.pem").read_bytes().startswith(b"-----BEGIN RSA PRIVATE KEY")
    assert mca.install(tmp_path, domains=["openai.com"], **f.kw()) == "unchanged"
    assert f.rec["sha1"] == first and f.secured == 1

    assert mca.install(tmp_path, domains=["openai.com", "claude.ai"], **f.kw()) == "replaced"
    assert first not in f.root and list(f.root) == [f.rec["sha1"]]

    rec = f.rec
    assert mca.remove(tmp_path, untrust=f.untrust, record=(lambda: rec, f.write))
    assert f.root == {} and f.rec == {} and not tmp_path.exists()


def test_remove_deletes_only_shields_files(tmp_path):
    f = Fakes()
    mca.install(tmp_path, domains=["openai.com"], **f.kw())
    (tmp_path / "keep.txt").write_text("not ours")
    rec = f.rec
    mca.remove(tmp_path, untrust=f.untrust, record=(lambda: rec, f.write))
    assert [p.name for p in tmp_path.iterdir()] == ["keep.txt"]


def test_not_the_installed_program_has_no_machine_dir():
    assert mca.machine_dir() is None


def test_a_planted_certificate_is_never_trusted(tmp_path):
    """A user pre-creates the folder with their own CA (no name constraints) before
    the installer runs: it is thrown away, never added to the Root store."""
    from cryptography.hazmat.primitives import serialization
    f = Fakes()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, mca.CA_CN)])
    evil = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=9))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "mitmproxy-ca-cert.pem").write_bytes(evil.public_bytes(serialization.Encoding.PEM))
    evil_sha1 = mca.thumbprint(evil)
    # Even with a record naming it (it cannot write HKLM, but say it could guess the domains):
    f.rec = {"domains": ["openai.com"], "sha1": "0" * 40}
    assert mca.install(tmp_path, domains=["openai.com"], **f.kw()) == "replaced"
    assert evil_sha1 not in f.root and f.secured == 1
    assert mca.constraints_ok(mca._load_cert(tmp_path), ["openai.com"])


def test_a_cert_without_the_exact_constraints_is_replaced(tmp_path):
    f = Fakes()
    mca.install(tmp_path, domains=["openai.com"], **f.kw())
    f.rec["domains"] = ["openai.com"]
    cert = mca._load_cert(tmp_path)
    assert mca.constraints_ok(cert, ["openai.com"])
    assert not mca.constraints_ok(cert, ["openai.com", "example.com"])


def test_untrust_refuses_anything_but_a_thumbprint():
    assert mca.untrust_machine("../../etc") is False
    assert mca.untrust_machine("") is False


def test_install_fails_loudly_when_root_store_refuses(tmp_path):
    f = Fakes()
    kw = f.kw() | {"trust": lambda der: False}
    with pytest.raises(RuntimeError):
        mca.install(tmp_path, domains=["openai.com"], **kw)


def test_mitmproxy_loads_the_store_without_writing(tmp_path):
    from mitmproxy.certs import CertStore  # pyright: ignore[reportMissingImports]  # optional dependency
    mca.install(tmp_path, domains=["openai.com"], **Fakes().kw())
    before = {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()}
    store = CertStore.from_store(tmp_path, "mitmproxy", 2048)
    entry = store.get_cert("api.openai.com", [])
    assert entry.cert.cn == "api.openai.com"
    assert {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()} == before


def test_a_missing_or_wrong_key_is_repaired_on_reinstall(tmp_path):
    f = Fakes()
    mca.install(tmp_path, domains=["openai.com"], **f.kw())
    (tmp_path / "mitmproxy-ca.pem").unlink()
    assert mca.valid_ca(tmp_path, f.rec) is None
    assert mca.install(tmp_path, domains=["openai.com"], **f.kw()) == "replaced"
    assert mca.valid_ca(tmp_path, f.rec) is not None

    other = tmp_path.parent / "other"
    mca.install(other, domains=["openai.com"], **Fakes().kw())
    (tmp_path / "mitmproxy-ca.pem").write_bytes((other / "mitmproxy-ca.pem").read_bytes())
    assert mca.valid_ca(tmp_path, f.rec) is None  # a key from another CA


def test_machine_trusted_refuses_junk_and_is_false_off_windows():
    assert mca.machine_trusted("not-a-thumbprint") is False
    assert mca.machine_trusted("a" * 40) is False  # not Windows here

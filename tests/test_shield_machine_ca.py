"""The per-computer capture CA: its name constraints let it vouch for the AI hosts
only, and install/remove keep the Root store in step."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json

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


def test_install_is_idempotent_and_replaces_on_host_change(tmp_path):
    trusted, untrusted = [], []
    trust = lambda cer: trusted.append(cer.read_bytes()) or True  # noqa: E731
    untrust = lambda sha1: untrusted.append(sha1) or True  # noqa: E731

    assert mca.install(tmp_path, domains=["openai.com"], trust=trust, untrust=untrust) == "created"
    first = json.loads((tmp_path / mca.META).read_text())
    assert (tmp_path / "mitmproxy-ca.pem").read_bytes().startswith(b"-----BEGIN RSA PRIVATE KEY")
    assert mca.install(tmp_path, domains=["openai.com"], trust=trust, untrust=untrust) == "unchanged"
    assert json.loads((tmp_path / mca.META).read_text()) == first
    assert untrusted == []

    assert mca.install(tmp_path, domains=["openai.com", "claude.ai"],
                       trust=trust, untrust=untrust) == "replaced"
    assert untrusted == [first["sha1"]]
    assert trusted[-1] != trusted[0]

    assert mca.remove(tmp_path, untrust=untrust)
    assert untrusted[-1] != first["sha1"] and not tmp_path.exists()


def test_install_fails_loudly_when_root_store_refuses(tmp_path):
    with pytest.raises(RuntimeError):
        mca.install(tmp_path, domains=["openai.com"], trust=lambda c: False, untrust=lambda s: True)


def test_mitmproxy_loads_the_store_without_writing(tmp_path):
    from mitmproxy.certs import CertStore
    mca.install(tmp_path, domains=["openai.com"], trust=lambda c: True, untrust=lambda s: True)
    before = {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()}
    store = CertStore.from_store(tmp_path, "mitmproxy", 2048)
    entry = store.get_cert("api.openai.com", [])
    assert entry.cert.cn == "api.openai.com"
    assert {p.name: p.stat().st_mtime_ns for p in tmp_path.iterdir()} == before

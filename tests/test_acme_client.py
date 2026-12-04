"""Tests for certificate bundle loading and backend resolution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from zs_certbot.acme_client import load_certificate_bundle, resolve_backend
from zs_certbot.config import AcmeConfig


def _write_self_signed_cert(tmp_path: Path, domains: list[str]) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    priv_path = tmp_path / "privkey.pem"
    full_path = tmp_path / "fullchain.pem"
    priv_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    full_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return priv_path, full_path


def test_load_certificate_bundle_and_zpa_blob(tmp_path: Path):
    priv_path, full_path = _write_self_signed_cert(tmp_path, ["*.example.com", "example.com"])
    bundle = load_certificate_bundle(priv_path, full_path)

    assert bundle.base_domain == "example.com"
    assert bundle.domains == ["*.example.com", "example.com"]
    assert "BEGIN PRIVATE KEY" in bundle.zpa_cert_blob
    assert "BEGIN CERTIFICATE" in bundle.zpa_cert_blob
    assert bundle.zpa_cert_blob.index("BEGIN PRIVATE KEY") < bundle.zpa_cert_blob.index("BEGIN CERTIFICATE")


def test_resolve_backend_auto_windows(monkeypatch):
    monkeypatch.setattr("zs_certbot.acme_client.sys.platform", "win32")
    cfg = AcmeConfig(domain="example.com", email="a@b.com", backend="auto")
    assert resolve_backend(cfg) == "acme"


def test_resolve_backend_auto_linux_with_certbot(monkeypatch):
    monkeypatch.setattr("zs_certbot.acme_client.sys.platform", "linux")
    monkeypatch.setattr("zs_certbot.acme_client.shutil.which", lambda _: "/usr/bin/certbot")
    cfg = AcmeConfig(domain="example.com", email="a@b.com", backend="auto")
    assert resolve_backend(cfg) == "certbot"

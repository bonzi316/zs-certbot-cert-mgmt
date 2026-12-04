"""Cross-platform wildcard certificate issuance using Certbot CLI or EFF's pure-Python ACME library."""

from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from zs_certbot.config import AcmeConfig, GoDaddyConfig, normalize_base_domain
from zs_certbot.godaddy import GoDaddyDNSClient

logger = logging.getLogger(__name__)

LETSENCRYPT_PROD_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory"


class CertificateIssuanceError(RuntimeError):
    """Raised when certificate issuance or loading fails."""


@dataclass
class CertificateBundle:
    """In-memory and on-disk representation of an issued TLS certificate."""

    base_domain: str
    domains: list[str]
    privkey_pem: str
    fullchain_pem: str
    cert_pem: str
    chain_pem: str
    privkey_path: Path
    fullchain_path: Path
    not_before: datetime
    not_after: datetime
    serial_number: str

    @property
    def zpa_cert_blob(self) -> str:
        """Return the PEM bundle expected by Zscaler ZPA POST /certificate (`certBlob`).

        ZPA requires an unencrypted private key followed by the certificate chain.
        """
        return f"{self.privkey_pem.strip()}\n{self.fullchain_pem.strip()}\n"


def _set_private_permissions(path: Path) -> None:
    """Best-effort 0600 permissions on POSIX systems (no-op on Windows)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _split_pem_chain(fullchain_pem: str) -> tuple[str, str]:
    """Split a fullchain PEM string into (leaf_cert_pem, intermediate_chain_pem)."""
    marker = "-----END CERTIFICATE-----"
    parts = [p.strip() for p in fullchain_pem.split(marker) if p.strip()]
    if not parts:
        raise CertificateIssuanceError("No PEM certificates found in fullchain.")
    leaf = f"{parts[0]}\n{marker}\n"
    chain = "\n".join(f"{p}\n{marker}" for p in parts[1:])
    if chain:
        chain += "\n"
    return leaf, chain


def _extract_cert_metadata(cert_pem: str) -> tuple[list[str], datetime, datetime, str]:
    """Parse SANs, validity dates, and serial number from a leaf PEM certificate."""
    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        domains = list(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        domains = [str(cn_attrs[0].value)] if cn_attrs else []

    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    serial = format(cert.serial_number, "x")
    return domains, not_before, not_after, serial


def load_certificate_bundle(
    privkey_path: Path,
    fullchain_path: Path,
    base_domain: str | None = None,
) -> CertificateBundle:
    """Load an existing PEM private key and fullchain certificate from disk."""
    if not privkey_path.is_file():
        raise CertificateIssuanceError(f"Private key file not found: {privkey_path}")
    if not fullchain_path.is_file():
        raise CertificateIssuanceError(f"Fullchain certificate file not found: {fullchain_path}")

    privkey_pem = privkey_path.read_text(encoding="utf-8")
    fullchain_pem = fullchain_path.read_text(encoding="utf-8")

    # Validate private key is unencrypted PEM
    try:
        serialization.load_pem_private_key(privkey_pem.encode("utf-8"), password=None)
    except Exception as exc:
        raise CertificateIssuanceError(
            f"Private key at {privkey_path} must be an unencrypted PEM key: {exc}"
        ) from exc

    cert_pem, chain_pem = _split_pem_chain(fullchain_pem)
    domains, not_before, not_after, serial = _extract_cert_metadata(cert_pem)

    resolved_base = normalize_base_domain(base_domain) if base_domain else ""
    if not resolved_base and domains:
        resolved_base = normalize_base_domain(domains[0])

    return CertificateBundle(
        base_domain=resolved_base,
        domains=domains,
        privkey_pem=privkey_pem,
        fullchain_pem=fullchain_pem,
        cert_pem=cert_pem,
        chain_pem=chain_pem,
        privkey_path=privkey_path,
        fullchain_path=fullchain_path,
        not_before=not_before,
        not_after=not_after,
        serial_number=serial,
    )


def resolve_backend(acme_cfg: AcmeConfig) -> str:
    """Determine whether to use the 'certbot' CLI or pure-Python 'acme' backend."""
    if acme_cfg.backend == "acme":
        return "acme"

    certbot_path = shutil.which(acme_cfg.certbot_bin)
    if acme_cfg.backend == "certbot":
        if not certbot_path:
            hint = (
                "Certbot discontinued native Windows support; use --backend acme (or --backend auto) on Windows."
                if sys.platform == "win32"
                else "Install certbot (e.g., `pip install certbot` or `brew install certbot`) or use --backend acme."
            )
            raise CertificateIssuanceError(f"Certbot binary '{acme_cfg.certbot_bin}' was not found on PATH. {hint}")
        return "certbot"

    # auto mode
    if sys.platform == "win32":
        logger.info("Windows detected: using pure-Python EFF ACME backend (Certbot CLI is POSIX-only).")
        return "acme"
    if certbot_path:
        logger.info("Using Certbot CLI backend (%s).", certbot_path)
        return "certbot"
    logger.info("Certbot CLI not found on PATH; falling back to pure-Python EFF ACME backend.")
    return "acme"


def _quote_cmd(parts: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(parts)
    return shlex.join(parts)


def request_with_certbot(
    acme_cfg: AcmeConfig,
    godaddy_cfg: GoDaddyConfig,
    env_file: str | Path | None = None,
) -> CertificateBundle:
    """Request or renew a wildcard certificate using the Certbot CLI + GoDaddy manual DNS hook."""
    acme_cfg.validate()
    godaddy_cfg.validate()

    certbot_root = acme_cfg.work_dir.resolve() / "certbot"
    config_dir = certbot_root / "config"
    work_dir = certbot_root / "work"
    logs_dir = certbot_root / "logs"
    for d in (config_dir, work_dir, logs_dir):
        d.mkdir(parents=True, exist_ok=True)

    auth_hook = _quote_cmd([sys.executable, "-m", "zs_certbot.godaddy_hook", "auth"])
    cleanup_hook = _quote_cmd([sys.executable, "-m", "zs_certbot.godaddy_hook", "cleanup"])

    cmd = [
        acme_cfg.certbot_bin,
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--email",
        acme_cfg.email,
        "--manual",
        "--preferred-challenges",
        "dns",
        "--manual-auth-hook",
        auth_hook,
        "--manual-cleanup-hook",
        cleanup_hook,
        "--cert-name",
        acme_cfg.base_domain,
        "--config-dir",
        str(config_dir),
        "--work-dir",
        str(work_dir),
        "--logs-dir",
        str(logs_dir),
        "--key-type",
        acme_cfg.key_type,
    ]
    if acme_cfg.key_type == "rsa":
        cmd.extend(["--rsa-key-size", str(acme_cfg.rsa_key_size)])
    if acme_cfg.staging:
        cmd.append("--test-cert")
    if acme_cfg.force_renewal:
        cmd.append("--force-renewal")
    for domain in acme_cfg.requested_domains:
        cmd.extend(["-d", domain])

    hook_env = os.environ.copy()
    hook_env["GODADDY_API_KEY"] = godaddy_cfg.api_key
    hook_env["GODADDY_API_SECRET"] = godaddy_cfg.api_secret
    hook_env["GODADDY_API_BASE_URL"] = godaddy_cfg.api_base_url
    hook_env["DNS_PROPAGATION_SECONDS"] = str(godaddy_cfg.propagation_seconds)
    hook_env["DNS_CHECK_TIMEOUT"] = str(godaddy_cfg.dns_check_timeout)
    if godaddy_cfg.root_domain:
        hook_env["GODADDY_ROOT_DOMAIN"] = godaddy_cfg.root_domain
    if env_file:
        hook_env["ZS_CERTBOT_ENV_FILE"] = str(Path(env_file).resolve())

    logger.info("Running Certbot for %s...", ", ".join(acme_cfg.requested_domains))
    result = subprocess.run(cmd, env=hook_env, check=False)
    if result.returncode != 0:
        raise CertificateIssuanceError(
            f"Certbot exited with status {result.returncode}. Check logs in {logs_dir}."
        )

    live_dir = config_dir / "live" / acme_cfg.base_domain
    return load_certificate_bundle(
        privkey_path=live_dir / "privkey.pem",
        fullchain_path=live_dir / "fullchain.pem",
        base_domain=acme_cfg.base_domain,
    )


def _generate_private_key(key_type: str, rsa_key_size: int):
    if key_type == "ecdsa":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=rsa_key_size)


def _load_or_create_account_key(account_key_path: Path):
    import josepy as jose

    if account_key_path.is_file():
        private_key = serialization.load_pem_private_key(
            account_key_path.read_bytes(), password=None
        )
    else:
        account_key_path.parent.mkdir(parents=True, exist_ok=True)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        account_key_path.write_bytes(pem)
        _set_private_permissions(account_key_path)
    return jose.JWKRSA(key=private_key)


def _build_csr_pem(private_key, domains: list[str]) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
    )
    san = x509.SubjectAlternativeName([x509.DNSName(d) for d in domains])
    builder = builder.add_extension(san, critical=False)
    csr = builder.sign(private_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def request_with_acme(
    acme_cfg: AcmeConfig,
    godaddy_cfg: GoDaddyConfig,
    dns_client: GoDaddyDNSClient | None = None,
) -> CertificateBundle:
    """Request a wildcard certificate using EFF's pure-Python `acme` library + GoDaddy DNS-01."""
    import warnings
    from cryptography.utils import CryptographyDeprecationWarning

    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
        from acme import challenges, client as acme_client_lib, errors as acme_errors, messages

    acme_cfg.validate()
    godaddy_cfg.validate()

    env_label = "staging" if acme_cfg.staging else "production"
    directory_url = LETSENCRYPT_STAGING_DIRECTORY if acme_cfg.staging else LETSENCRYPT_PROD_DIRECTORY
    work_root = acme_cfg.work_dir.resolve()
    account_key_path = work_root / "acme" / env_label / "account.key"
    live_dir = work_root / "live" / acme_cfg.base_domain

    account_jwk = _load_or_create_account_key(account_key_path)
    net = acme_client_lib.ClientNetwork(account_jwk, user_agent="zs-certbot-cert-mgmt/1.0")
    directory = messages.Directory.from_json(net.get(directory_url).json())
    client = acme_client_lib.ClientV2(directory, net=net)

    logger.info("Registering/retrieving ACME account (%s) for %s...", env_label, acme_cfg.email)
    try:
        client.new_account(
            messages.NewRegistration.from_data(
                email=acme_cfg.email,
                terms_of_service_agreed=True,
            )
        )
    except acme_errors.ConflictError as exc:
        # Account already exists; query existing registration
        regr = messages.RegistrationResource(uri=exc.location, body=messages.Registration())
        client.query_registration(regr)

    domains = acme_cfg.requested_domains
    cert_key = _generate_private_key(acme_cfg.key_type, acme_cfg.rsa_key_size)
    cert_key_pem = cert_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    csr_pem = _build_csr_pem(cert_key, domains)

    logger.info("Creating ACME order for: %s", ", ".join(domains))
    order = client.new_order(csr_pem)

    gd = dns_client or GoDaddyDNSClient(godaddy_cfg)
    added_records: list[tuple[str, str]] = []  # (validation_domain, txt_value)
    fqdn_to_values: dict[str, list[str]] = {}
    challenge_pairs: list[tuple[messages.ChallengeBody, object]] = []

    try:
        for authz in order.authorizations:
            ident = authz.body.identifier.value
            dns_chall = next(
                (c for c in authz.body.challenges if isinstance(c.chall, challenges.DNS01)),
                None,
            )
            if dns_chall is None:
                raise CertificateIssuanceError(f"No DNS-01 challenge offered for identifier '{ident}'.")

            response, validation = dns_chall.response_and_validation(client.net.key)
            root_domain, record_name = gd.add_txt_record(ident, validation)
            added_records.append((ident, validation))
            fqdn = f"{record_name}.{root_domain}"
            fqdn_to_values.setdefault(fqdn, []).append(validation)
            challenge_pairs.append((dns_chall, response))

        for fqdn, expected_values in fqdn_to_values.items():
            gd.wait_for_txt_propagation(fqdn, expected_values)

        for dns_chall, response in challenge_pairs:
            logger.info("Submitting DNS-01 challenge response to ACME server...")
            client.answer_challenge(dns_chall, response)

        # acme.client.ClientV2.poll_authorizations compares against naive datetime.now()
        deadline = datetime.now() + timedelta(seconds=180)
        logger.info("Polling and finalizing ACME order...")
        finalized = client.poll_and_finalize(order, deadline=deadline)
        fullchain_pem = finalized.fullchain_pem
    finally:
        for ident, validation in added_records:
            try:
                gd.remove_txt_record(ident, validation)
            except Exception as cleanup_exc:
                logger.warning("Cleanup warning for %s: %s", ident, cleanup_exc)

    live_dir.mkdir(parents=True, exist_ok=True)
    privkey_path = live_dir / "privkey.pem"
    fullchain_path = live_dir / "fullchain.pem"
    cert_path = live_dir / "cert.pem"
    chain_path = live_dir / "chain.pem"

    cert_pem, chain_pem = _split_pem_chain(fullchain_pem)
    privkey_path.write_bytes(cert_key_pem)
    _set_private_permissions(privkey_path)
    fullchain_path.write_text(fullchain_pem, encoding="utf-8")
    cert_path.write_text(cert_pem, encoding="utf-8")
    chain_path.write_text(chain_pem, encoding="utf-8")

    logger.info("Saved certificate files to %s", live_dir)
    return load_certificate_bundle(
        privkey_path=privkey_path,
        fullchain_path=fullchain_path,
        base_domain=acme_cfg.base_domain,
    )


def request_certificate(
    acme_cfg: AcmeConfig,
    godaddy_cfg: GoDaddyConfig,
    env_file: str | Path | None = None,
) -> CertificateBundle:
    """Request a wildcard certificate using the resolved backend (Certbot or EFF ACME)."""
    backend = resolve_backend(acme_cfg)
    if backend == "certbot":
        return request_with_certbot(acme_cfg, godaddy_cfg, env_file=env_file)
    return request_with_acme(acme_cfg, godaddy_cfg)

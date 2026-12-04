"""Configuration models and environment/CLI loading for zs-certbot."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from dotenv import load_dotenv


def normalize_base_domain(domain: str) -> str:
    """Normalize a domain like '*.example.com.' to 'example.com'."""
    cleaned = domain.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


def parse_bool(value: str | bool | None, default: bool = False) -> bool:
    """Parse common truthy/falsy string representations."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def parse_csv(value: str | Iterable[str] | None) -> list[str]:
    """Parse a comma-separated string or iterable into a clean list of non-empty items."""
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return [str(item).strip() for item in value if str(item).strip()]


@dataclass
class GoDaddyConfig:
    api_key: str = ""
    api_secret: str = ""
    root_domain: str = ""
    api_base_url: str = "https://api.godaddy.com/v1"
    propagation_seconds: int = 60
    dns_check_timeout: int = 180
    ttl: int = 600
    sync_dns: bool = False
    cname_ttl: int = 600

    def validate(self) -> None:
        missing = []
        if not self.api_key:
            missing.append("GODADDY_API_KEY / --godaddy-api-key")
        if not self.api_secret:
            missing.append("GODADDY_API_SECRET / --godaddy-api-secret")
        if missing:
            raise ValueError(f"Missing GoDaddy credentials: {', '.join(missing)}")


@dataclass
class AcmeConfig:
    domain: str = ""
    email: str = ""
    backend: str = "auto"  # auto | certbot | acme
    staging: bool = False
    include_apex: bool = False
    work_dir: Path = field(default_factory=lambda: Path("./certs"))
    key_type: str = "rsa"  # rsa | ecdsa
    rsa_key_size: int = 2048
    certbot_bin: str = "certbot"
    force_renewal: bool = False

    @property
    def base_domain(self) -> str:
        return normalize_base_domain(self.domain)

    @property
    def wildcard_domain(self) -> str:
        base = self.base_domain
        return f"*.{base}" if base else ""

    @property
    def requested_domains(self) -> list[str]:
        base = self.base_domain
        if not base:
            return []
        domains = [f"*.{base}"]
        if self.include_apex:
            domains.append(base)
        return domains

    def validate(self) -> None:
        missing = []
        if not self.base_domain:
            missing.append("CERT_DOMAIN / --domain")
        if not self.email:
            missing.append("ACME_EMAIL / --email")
        if missing:
            raise ValueError(f"Missing ACME/certificate settings: {', '.join(missing)}")
        if self.backend not in {"auto", "certbot", "acme"}:
            raise ValueError(f"Invalid ACME backend '{self.backend}'. Choose: auto, certbot, acme.")
        if self.key_type not in {"rsa", "ecdsa"}:
            raise ValueError(f"Invalid key type '{self.key_type}'. Choose: rsa, ecdsa.")


@dataclass
class ZscalerConfig:
    auth_mode: str = "oneapi"  # oneapi | legacy
    # OneAPI (ZIdentity OAuth2)
    client_id: str = ""
    client_secret: str = ""
    vanity_domain: str = ""
    cloud: str = "production"
    audience: str = "https://api.zscaler.com"
    # Legacy ZPA
    zpa_client_id: str = ""
    zpa_client_secret: str = ""
    zpa_cloud: str = "PRODUCTION"
    # Common ZPA
    customer_id: str = ""
    microtenant_id: str = ""
    # Deployment behavior
    cert_name: str = ""
    cert_description: str = ""
    update_browser_access: bool = True
    update_user_portals: bool = True
    update_pra_portals: bool = True
    ba_app_names: list[str] = field(default_factory=list)
    user_portal_names: list[str] = field(default_factory=list)
    pra_portal_names: list[str] = field(default_factory=list)
    delete_old_certs: bool = False

    def validate(self) -> None:
        if self.auth_mode not in {"oneapi", "legacy"}:
            raise ValueError(f"Invalid Zscaler auth mode '{self.auth_mode}'. Choose: oneapi, legacy.")
        missing = []
        if not self.customer_id:
            missing.append("ZPA_CUSTOMER_ID / --zpa-customer-id")
        if self.auth_mode == "oneapi":
            if not self.client_id:
                missing.append("ZSCALER_CLIENT_ID / --zscaler-client-id")
            if not self.client_secret:
                missing.append("ZSCALER_CLIENT_SECRET / --zscaler-client-secret")
            if not self.vanity_domain:
                missing.append("ZSCALER_VANITY_DOMAIN / --zscaler-vanity-domain")
        else:
            if not (self.zpa_client_id or self.client_id):
                missing.append("ZPA_CLIENT_ID / --zpa-client-id")
            if not (self.zpa_client_secret or self.client_secret):
                missing.append("ZPA_CLIENT_SECRET / --zpa-client-secret")
        if missing:
            raise ValueError(f"Missing Zscaler credentials: {', '.join(missing)}")


@dataclass
class AppConfig:
    godaddy: GoDaddyConfig = field(default_factory=GoDaddyConfig)
    acme: AcmeConfig = field(default_factory=AcmeConfig)
    zscaler: ZscalerConfig = field(default_factory=ZscalerConfig)
    dry_run: bool = False
    verbose: bool = False


def load_config_from_env(env_file: str | Path | None = None) -> AppConfig:
    """Load default configuration from an optional .env file and environment variables."""
    if env_file:
        env_path = Path(env_file).expanduser()
        if not env_path.is_file():
            raise ValueError(f"Environment file not found: {env_path}")
        load_dotenv(dotenv_path=env_path, override=True)
    else:
        load_dotenv(override=False)

    godaddy = GoDaddyConfig(
        api_key=os.getenv("GODADDY_API_KEY", "").strip(),
        api_secret=os.getenv("GODADDY_API_SECRET", "").strip(),
        root_domain=normalize_base_domain(os.getenv("GODADDY_ROOT_DOMAIN", "")),
        api_base_url=os.getenv("GODADDY_API_BASE_URL", "https://api.godaddy.com/v1").strip().rstrip("/"),
        propagation_seconds=int(os.getenv("DNS_PROPAGATION_SECONDS", "60")),
        dns_check_timeout=int(os.getenv("DNS_CHECK_TIMEOUT", "180")),
        sync_dns=parse_bool(os.getenv("GODADDY_SYNC_DNS"), default=False),
        cname_ttl=int(os.getenv("GODADDY_CNAME_TTL", "600")),
    )

    acme = AcmeConfig(
        domain=os.getenv("CERT_DOMAIN", "").strip(),
        email=os.getenv("ACME_EMAIL", "").strip(),
        backend=os.getenv("ACME_BACKEND", "auto").strip().lower(),
        staging=parse_bool(os.getenv("ACME_STAGING"), default=False),
        include_apex=parse_bool(os.getenv("CERT_INCLUDE_APEX"), default=False),
        work_dir=Path(os.getenv("CERT_WORK_DIR", "./certs")).expanduser(),
        key_type=os.getenv("CERT_KEY_TYPE", "rsa").strip().lower(),
        rsa_key_size=int(os.getenv("CERT_RSA_KEY_SIZE", "2048")),
        certbot_bin=os.getenv("CERTBOT_BIN", "certbot").strip(),
    )

    zscaler = ZscalerConfig(
        auth_mode=os.getenv("ZSCALER_AUTH_MODE", "oneapi").strip().lower(),
        client_id=os.getenv("ZSCALER_CLIENT_ID", "").strip(),
        client_secret=os.getenv("ZSCALER_CLIENT_SECRET", "").strip(),
        vanity_domain=os.getenv("ZSCALER_VANITY_DOMAIN", "").strip(),
        cloud=os.getenv("ZSCALER_CLOUD", "production").strip().lower(),
        audience=os.getenv("ZSCALER_AUDIENCE", "https://api.zscaler.com").strip(),
        zpa_client_id=os.getenv("ZPA_CLIENT_ID", "").strip(),
        zpa_client_secret=os.getenv("ZPA_CLIENT_SECRET", "").strip(),
        zpa_cloud=os.getenv("ZPA_CLOUD", "PRODUCTION").strip().upper(),
        customer_id=os.getenv("ZPA_CUSTOMER_ID", "").strip(),
        microtenant_id=os.getenv("ZPA_MICROTENANT_ID", "").strip(),
        cert_name=os.getenv("ZPA_CERT_NAME", "").strip(),
        cert_description=os.getenv("ZPA_CERT_DESCRIPTION", "").strip(),
        ba_app_names=parse_csv(os.getenv("ZPA_BA_APP_NAMES")),
        user_portal_names=parse_csv(os.getenv("ZPA_USER_PORTAL_NAMES")),
        pra_portal_names=parse_csv(os.getenv("ZPA_PRA_PORTAL_NAMES")),
        delete_old_certs=parse_bool(os.getenv("ZPA_DELETE_OLD_CERTS"), default=False),
    )

    return AppConfig(godaddy=godaddy, acme=acme, zscaler=zscaler)

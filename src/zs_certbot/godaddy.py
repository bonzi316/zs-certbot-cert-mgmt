"""GoDaddy REST API v1 DNS-01 TXT record manager."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Iterable

import dns.exception
import dns.resolver
import requests

from zs_certbot.config import GoDaddyConfig, normalize_base_domain

logger = logging.getLogger(__name__)


class GoDaddyAPIError(RuntimeError):
    """Raised when GoDaddy API returns an unexpected error."""


@dataclass
class CnameSyncResult:
    """Outcome of creating/updating a single GoDaddy CNAME record."""

    hostname: str
    root_domain: str
    record_name: str
    target: str
    previous_target: str = ""
    action: str = "unchanged"  # created | updated | unchanged | skipped
    reason: str = ""


class GoDaddyDNSClient:
    """Manages _acme-challenge TXT records via GoDaddy's Domains v1 API."""

    def __init__(self, config: GoDaddyConfig, session: requests.Session | None = None) -> None:
        config.validate()
        self.config = config
        self.base_url = config.api_base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"sso-key {config.api_key}:{config.api_secret}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )
        self._known_domains: list[str] | None = None

    def _request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}{path}"
        timeout = kwargs.pop("timeout", 30)
        resp = self.session.request(method, url, timeout=timeout, **kwargs)
        if not resp.ok:
            raise GoDaddyAPIError(
                f"GoDaddy API {method} {path} failed with HTTP {resp.status_code}: {resp.text}"
            )
        return resp

    def list_domains(self) -> list[str]:
        """Return active domains in the GoDaddy account (cached)."""
        if self._known_domains is None:
            try:
                resp = self._request("GET", "/domains", params={"statuses": "ACTIVE"})
                data = resp.json()
                self._known_domains = [
                    normalize_base_domain(item["domain"])
                    for item in data
                    if isinstance(item, dict) and item.get("domain")
                ]
            except Exception as exc:
                logger.debug("Could not list GoDaddy domains for zone detection: %s", exc)
                self._known_domains = []
        return self._known_domains

    def resolve_zone_and_host(self, hostname: str) -> tuple[str, str]:
        """Split a hostname into (root_domain, relative_record_name).

        Examples:
            example.com        -> ('example.com', '@')
            pra.example.com    -> ('example.com', 'pra')
            a.b.example.com    -> ('example.com', 'a.b')
        """
        clean = normalize_base_domain(hostname)

        # 1. Explicit root domain override
        if self.config.root_domain:
            root = normalize_base_domain(self.config.root_domain)
            if clean == root:
                return root, "@"
            if clean.endswith(f".{root}"):
                return root, clean[: -(len(root) + 1)]

        # 2. Match longest active domain in GoDaddy account
        candidates = [
            d for d in self.list_domains() if clean == d or clean.endswith(f".{d}")
        ]
        if candidates:
            root = max(candidates, key=len)
            if clean == root:
                return root, "@"
            return root, clean[: -(len(root) + 1)]

        # 3. Fallback: last two labels as root domain
        parts = clean.split(".")
        if len(parts) < 2:
            raise ValueError(f"Invalid domain: '{hostname}'")
        root = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
        return root, sub or "@"

    def resolve_zone_and_record(self, validation_domain: str) -> tuple[str, str]:
        """Split a domain being validated into (root_domain, txt_record_name).

        Examples:
            example.com        -> ('example.com', '_acme-challenge')
            *.example.com      -> ('example.com', '_acme-challenge')
            sub.example.com    -> ('example.com', '_acme-challenge.sub')
        """
        root, host = self.resolve_zone_and_host(validation_domain)
        if host == "@":
            return root, "_acme-challenge"
        return root, f"_acme-challenge.{host}"

    def get_cname_records(self, root_domain: str, record_name: str) -> list[dict]:
        """Fetch existing CNAME records for record_name under root_domain."""
        resp = self._request("GET", f"/domains/{root_domain}/records/CNAME/{record_name}")
        data = resp.json()
        return data if isinstance(data, list) else []

    def upsert_cname_record(
        self,
        hostname: str,
        target_cname: str,
        *,
        ttl: int | None = None,
        dry_run: bool = False,
    ) -> CnameSyncResult:
        """Create or update a GoDaddy CNAME record to point `hostname` to `target_cname`."""
        clean_target = target_cname.strip().rstrip(".")
        root_domain, record_name = self.resolve_zone_and_host(hostname)

        if not clean_target:
            return CnameSyncResult(
                hostname=hostname,
                root_domain=root_domain,
                record_name=record_name,
                target="",
                action="skipped",
                reason="Zscaler did not return a CNAME value for this portal.",
            )

        if record_name == "@":
            logger.warning(
                "Skipping CNAME for apex domain '%s' (DNS does not allow CNAME records at zone apex).",
                hostname,
            )
            return CnameSyncResult(
                hostname=hostname,
                root_domain=root_domain,
                record_name=record_name,
                target=clean_target,
                action="skipped",
                reason="Cannot create CNAME record at zone apex (@).",
            )

        existing = self.get_cname_records(root_domain, record_name)
        previous_target = ""
        if existing and isinstance(existing[0], dict):
            previous_target = str(existing[0].get("data", "")).strip().rstrip(".")

        if previous_target.lower() == clean_target.lower():
            logger.info("GoDaddy CNAME %s.%s already points to %s (unchanged).", record_name, root_domain, clean_target)
            return CnameSyncResult(
                hostname=hostname,
                root_domain=root_domain,
                record_name=record_name,
                target=clean_target,
                previous_target=previous_target,
                action="unchanged",
            )

        action = "updated" if previous_target else "created"
        record_ttl = ttl if ttl is not None else self.config.cname_ttl
        logger.info(
            "%sGoDaddy CNAME %s.%s -> %s (previous: %s)",
            "[DRY-RUN] " if dry_run else "",
            record_name,
            root_domain,
            clean_target,
            previous_target or "<none>",
        )
        if not dry_run:
            self._request(
                "PUT",
                f"/domains/{root_domain}/records/CNAME/{record_name}",
                json=[{"data": clean_target, "ttl": record_ttl}],
            )

        return CnameSyncResult(
            hostname=hostname,
            root_domain=root_domain,
            record_name=record_name,
            target=clean_target,
            previous_target=previous_target,
            action=action,
        )

    def get_txt_records(self, root_domain: str, record_name: str) -> list[dict]:
        """Fetch existing TXT records for record_name under root_domain."""
        resp = self._request("GET", f"/domains/{root_domain}/records/TXT/{record_name}")
        data = resp.json()
        return data if isinstance(data, list) else []

    def add_txt_record(self, validation_domain: str, value: str) -> tuple[str, str]:
        """Add (merge) an _acme-challenge TXT record value without clobbering sibling challenges."""
        root_domain, record_name = self.resolve_zone_and_record(validation_domain)
        existing = self.get_txt_records(root_domain, record_name)
        values = [r.get("data", "") for r in existing if r.get("data")]
        if value not in values:
            values.append(value)

        payload = [{"data": v, "ttl": self.config.ttl} for v in values]
        logger.info("Setting GoDaddy TXT %s.%s (values=%d)", record_name, root_domain, len(payload))
        self._request(
            "PUT",
            f"/domains/{root_domain}/records/TXT/{record_name}",
            json=payload,
        )
        return root_domain, record_name

    def remove_txt_record(self, validation_domain: str, value: str) -> None:
        """Remove a specific TXT challenge value, deleting the record set if none remain."""
        root_domain, record_name = self.resolve_zone_and_record(validation_domain)
        try:
            existing = self.get_txt_records(root_domain, record_name)
        except GoDaddyAPIError as exc:
            logger.warning("Failed to fetch TXT records during cleanup for %s.%s: %s", record_name, root_domain, exc)
            return

        remaining = [r.get("data", "") for r in existing if r.get("data") and r.get("data") != value]
        if remaining:
            payload = [{"data": v, "ttl": self.config.ttl} for v in remaining]
            logger.info("Updating GoDaddy TXT %s.%s after cleanup (remaining=%d)", record_name, root_domain, len(payload))
            self._request(
                "PUT",
                f"/domains/{root_domain}/records/TXT/{record_name}",
                json=payload,
            )
        else:
            logger.info("Deleting GoDaddy TXT %s.%s", record_name, root_domain)
            try:
                self._request("DELETE", f"/domains/{root_domain}/records/TXT/{record_name}")
            except GoDaddyAPIError as exc:
                logger.warning("Could not delete TXT record %s.%s: %s", record_name, root_domain, exc)

    def wait_for_txt_propagation(
        self,
        fqdn: str,
        expected_values: Iterable[str],
        nameservers: list[str] | None = None,
    ) -> bool:
        """Wait until all expected TXT values are visible on public resolvers or timeout expires."""
        expected = set(expected_values)
        if not expected:
            return True

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers or ["8.8.8.8", "1.1.1.1"]
        resolver.lifetime = 5.0

        min_wait = max(0, self.config.propagation_seconds)
        timeout = max(min_wait, self.config.dns_check_timeout)
        deadline = time.monotonic() + timeout
        start = time.monotonic()

        logger.info(
            "Waiting for DNS propagation of %s (min_wait=%ds, timeout=%ds)...",
            fqdn,
            min_wait,
            timeout,
        )

        propagated = False
        while time.monotonic() < deadline:
            try:
                answers = resolver.resolve(fqdn, "TXT")
                observed = {
                    "".join(part.decode("utf-8", errors="ignore") for part in rdata.strings)
                    for rdata in answers
                }
                if expected.issubset(observed):
                    propagated = True
                    elapsed = time.monotonic() - start
                    logger.info("DNS TXT record %s observed on public resolvers after %.1fs.", fqdn, elapsed)
                    if elapsed < min_wait:
                        remaining_min = min_wait - elapsed
                        logger.info(
                            "Waiting remaining %.1fs to satisfy minimum propagation wait (%ds)...",
                            remaining_min,
                            min_wait,
                        )
                        time.sleep(remaining_min)
                    return True
            except (dns.exception.DNSException, OSError) as exc:
                logger.debug("TXT lookup for %s not ready yet: %s", fqdn, exc)

            time.sleep(5.0)

        if not propagated:
            logger.warning(
                "Timed out after %ds waiting for %s TXT propagation; proceeding to ACME validation anyway.",
                timeout,
                fqdn,
            )
        return propagated

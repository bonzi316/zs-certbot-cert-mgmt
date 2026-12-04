"""Zscaler ZPA API client for certificate upload and Browser Access / PRA Portal binding."""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests

from zs_certbot.acme_client import CertificateBundle
from zs_certbot.config import ZscalerConfig, normalize_base_domain

logger = logging.getLogger(__name__)

# OneAPI (ZIdentity) endpoints by cloud
ONEAPI_CLOUDS: dict[str, tuple[str, str]] = {
    # cloud -> (zslogin_domain_suffix, api_gateway_base)
    "production": ("zslogin.net", "https://api.zsapi.net"),
    "beta": ("zsloginbeta.net", "https://api.beta.zsapi.net"),
    "gov": ("zsgov.net", "https://api.zsgov.net"),
    "govus": ("zsgov.us", "https://api.zsgov.us"),
    "zspreview": ("zspreview.net", "https://api.zspreview.net"),
}

# Legacy ZPA endpoints by cloud
LEGACY_ZPA_CLOUDS: dict[str, str] = {
    "PRODUCTION": "https://config.private.zscaler.com",
    "BETA": "https://config.zpabeta.net",
    "GOV": "https://config.zpagov.net",
    "GOVUS": "https://config.zpagov.us",
    "PREVIEW": "https://config.zpapreview.net",
    "ZPATWO": "https://config.zpatwo.net",
}


class ZscalerAPIError(RuntimeError):
    """Raised when a Zscaler ZPA API request fails."""


@dataclass
class PortalCnameEntry:
    """Represents a ZPA Browser Access app, User Portal, or PRA Portal with its Zscaler-provided CNAME."""

    resource_type: str  # "browser_access" | "user_portal" | "pra_portal"
    name: str
    domain: str
    cname: str
    certificate_id: str = ""
    certificate_name: str = ""


@dataclass
class DeploymentResult:
    """Summary of a certificate deployment to Zscaler ZPA."""

    certificate_id: str
    certificate_name: str
    updated_browser_access_apps: list[str] = field(default_factory=list)
    updated_user_portals: list[str] = field(default_factory=list)
    updated_pra_portals: list[str] = field(default_factory=list)
    replaced_certificate_ids: set[str] = field(default_factory=set)
    deleted_certificate_ids: list[str] = field(default_factory=list)
    dry_run: bool = False


def hostname_matches_cert_domains(hostname: str, cert_domains: list[str]) -> bool:
    """Return True if `hostname` is covered by any SAN entry in `cert_domains` (RFC 6125)."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    for pattern in cert_domains:
        pat = pattern.strip().lower().rstrip(".")
        if not pat:
            continue
        if pat == host:
            return True
        if pat.startswith("*."):
            suffix = pat[1:]  # e.g. '.example.com'
            if host.endswith(suffix):
                prefix = host[: -len(suffix)]
                # RFC 6125: wildcard matches exactly one DNS label
                if prefix and "." not in prefix:
                    return True
    return False


class ZscalerZPAClient:
    """Client for Zscaler Private Access (ZPA) certificates, Browser Access, and PRA Portals."""

    def __init__(self, config: ZscalerConfig, session: requests.Session | None = None) -> None:
        config.validate()
        self.config = config
        self.session = session or requests.Session()
        self._access_token: str | None = None
        self._mgmt_base_url: str = self._resolve_mgmt_base_url()

    def _resolve_mgmt_base_url(self) -> str:
        if self.config.auth_mode == "oneapi":
            cloud = self.config.cloud.lower()
            if cloud not in ONEAPI_CLOUDS:
                raise ValueError(
                    f"Unknown Zscaler OneAPI cloud '{self.config.cloud}'. "
                    f"Supported: {', '.join(sorted(ONEAPI_CLOUDS))}"
                )
            _, api_base = ONEAPI_CLOUDS[cloud]
            return f"{api_base}/zpa/mgmtconfig"

        cloud = self.config.zpa_cloud.upper()
        if cloud not in LEGACY_ZPA_CLOUDS:
            raise ValueError(
                f"Unknown legacy ZPA cloud '{self.config.zpa_cloud}'. "
                f"Supported: {', '.join(sorted(LEGACY_ZPA_CLOUDS))}"
            )
        return f"{LEGACY_ZPA_CLOUDS[cloud]}/mgmtconfig"

    def authenticate(self) -> str:
        """Obtain an OAuth2 Bearer access token via OneAPI or Legacy ZPA signin."""
        if self.config.auth_mode == "oneapi":
            login_suffix, _ = ONEAPI_CLOUDS[self.config.cloud.lower()]
            vanity = self.config.vanity_domain.strip().rstrip(".")
            if "." in vanity:
                token_url = f"https://{vanity}/oauth2/v1/token"
            else:
                token_url = f"https://{vanity}.{login_suffix}/oauth2/v1/token"

            payload = {
                "grant_type": "client_credentials",
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "audience": self.config.audience,
            }
            logger.info("Authenticating to Zscaler OneAPI (%s)...", token_url)
            resp = self.session.post(
                token_url,
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=30,
            )
        else:
            legacy_base = LEGACY_ZPA_CLOUDS[self.config.zpa_cloud.upper()]
            token_url = f"{legacy_base}/signin"
            payload = {
                "client_id": self.config.zpa_client_id or self.config.client_id,
                "client_secret": self.config.zpa_client_secret or self.config.client_secret,
            }
            logger.info("Authenticating to Legacy ZPA API (%s)...", token_url)
            resp = self.session.post(
                token_url,
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=30,
            )

        if not resp.ok:
            raise ZscalerAPIError(
                f"Zscaler authentication failed (HTTP {resp.status_code}): {resp.text}"
            )
        token_data = resp.json()
        token = token_data.get("access_token")
        if not token:
            raise ZscalerAPIError("Zscaler authentication succeeded but no access_token was returned.")
        self._access_token = token
        return token

    def _ensure_auth(self) -> str:
        if not self._access_token:
            return self.authenticate()
        return self._access_token

    def _request(
        self,
        method: str,
        path: str,
        *,
        version: str = "v1",
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> requests.Response:
        token = self._ensure_auth()
        url = f"{self._mgmt_base_url}/{version}/admin/customers/{self.config.customer_id}{path}"
        query = dict(params or {})
        if self.config.microtenant_id:
            query.setdefault("microtenantId", self.config.microtenant_id)

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        resp = self.session.request(
            method,
            url,
            params=query,
            json=json_body,
            headers=headers,
            timeout=30,
        )
        if not resp.ok:
            raise ZscalerAPIError(
                f"ZPA API {method} {path} failed with HTTP {resp.status_code}: {resp.text}"
            )
        return resp

    def _get_paginated(self, path: str, *, version: str = "v1", pagesize: int = 500) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = self._request("GET", path, version=version, params={"page": page, "pagesize": pagesize})
            data = resp.json() if resp.text.strip() else {}
            if isinstance(data, list):
                results.extend(data)
                break
            items = data.get("list") or []
            results.extend(items)
            total_pages = int(data.get("totalPages") or 1)
            if page >= total_pages or not items:
                break
            page += 1
        return results

    # -------------------------------------------------------------------------
    # Certificates
    # -------------------------------------------------------------------------
    def list_certificates(self) -> list[dict[str, Any]]:
        """List all uploaded/configured ZPA certificates."""
        return self._get_paginated("/certificate", version="v1")

    def upload_certificate(self, name: str, cert_blob: str, description: str = "") -> dict[str, Any]:
        """Upload a PEM certificate + unencrypted private key bundle to ZPA."""
        payload: dict[str, Any] = {
            "name": name,
            "certBlob": cert_blob,
        }
        if description:
            payload["description"] = description
        logger.info("Uploading certificate '%s' to Zscaler ZPA...", name)
        resp = self._request("POST", "/certificate", json_body=payload)
        return resp.json()

    def delete_certificate(self, certificate_id: str) -> None:
        """Delete an unused certificate from ZPA."""
        logger.info("Deleting old ZPA certificate ID %s...", certificate_id)
        self._request("DELETE", f"/certificate/{certificate_id}")

    # -------------------------------------------------------------------------
    # Browser Access Application Segments
    # -------------------------------------------------------------------------
    def list_application_segments(self) -> list[dict[str, Any]]:
        """List all ZPA application segments."""
        return self._get_paginated("/application", version="v1")

    def update_application_segment(self, app_id: str, payload: dict[str, Any]) -> None:
        """Update an existing ZPA application segment."""
        self._request("PUT", f"/application/{app_id}", json_body=payload)

    def bind_certificate_to_browser_access(
        self,
        new_cert_id: str,
        cert_domains: list[str],
        *,
        dry_run: bool = False,
    ) -> tuple[list[str], set[str]]:
        """Update matching Browser Access (clientlessApps) segments to use `new_cert_id`.

        Returns (updated_descriptions, replaced_old_cert_ids).
        """
        filter_names = {n.lower() for n in self.config.ba_app_names}
        segments = self.list_application_segments()
        updated: list[str] = []
        replaced_cert_ids: set[str] = set()

        for segment in segments:
            clientless_apps = segment.get("clientlessApps") or []
            if not clientless_apps:
                continue

            seg_name = str(segment.get("name", ""))
            seg_id = str(segment.get("id", ""))
            seg_copy = copy.deepcopy(segment)
            modified = False

            for app in seg_copy.get("clientlessApps", []):
                app_name = str(app.get("name", ""))
                app_domain = str(app.get("domain", ""))

                if filter_names:
                    if not (
                        seg_name.lower() in filter_names
                        or app_name.lower() in filter_names
                        or app_domain.lower() in filter_names
                    ):
                        continue

                if not hostname_matches_cert_domains(app_domain, cert_domains):
                    continue

                old_cert_id = str(app.get("certificateId") or "")
                if old_cert_id == new_cert_id:
                    continue

                if old_cert_id:
                    replaced_cert_ids.add(old_cert_id)
                app["certificateId"] = new_cert_id
                modified = True
                label = f"{seg_name} ({app_domain})"
                updated.append(label)
                logger.info(
                    "%sBrowser Access app '%s' (%s): cert %s -> %s",
                    "[DRY-RUN] " if dry_run else "",
                    seg_name,
                    app_domain,
                    old_cert_id or "<none>",
                    new_cert_id,
                )

            if modified and not dry_run:
                self.update_application_segment(seg_id, seg_copy)

        return updated, replaced_cert_ids

    # -------------------------------------------------------------------------
    # User Portals (Browser Access Web Portals)
    # -------------------------------------------------------------------------
    def list_user_portals(self) -> list[dict[str, Any]]:
        """List all ZPA User Portals (Browser Access Web Portals)."""
        try:
            return self._get_paginated("/userPortal", version="v1")
        except ZscalerAPIError as exc:
            if "HTTP 404" in str(exc) or "HTTP 403" in str(exc):
                logger.debug("User Portals endpoint unavailable (%s); skipping.", exc)
                return []
            raise

    def update_user_portal(self, portal_id: str, payload: dict[str, Any]) -> None:
        """Update an existing ZPA User Portal."""
        self._request("PUT", f"/userPortal/{portal_id}", json_body=payload)

    def bind_certificate_to_user_portals(
        self,
        new_cert_id: str,
        cert_domains: list[str],
        *,
        dry_run: bool = False,
    ) -> tuple[list[str], set[str]]:
        """Update matching User Portals to use `new_cert_id`.

        Returns (updated_descriptions, replaced_old_cert_ids).
        """
        filter_names = {n.lower() for n in self.config.user_portal_names}
        portals = self.list_user_portals()
        updated: list[str] = []
        replaced_cert_ids: set[str] = set()

        for portal in portals:
            portal_id = str(portal.get("id", ""))
            portal_name = str(portal.get("name", ""))
            portal_domain = str(portal.get("domain", ""))

            if filter_names:
                if not (
                    portal_name.lower() in filter_names
                    or portal_domain.lower() in filter_names
                ):
                    continue

            if not hostname_matches_cert_domains(portal_domain, cert_domains):
                continue

            old_cert_id = str(portal.get("certificateId") or "")
            if old_cert_id == new_cert_id:
                continue

            if old_cert_id:
                replaced_cert_ids.add(old_cert_id)

            portal_copy = copy.deepcopy(portal)
            portal_copy["certificateId"] = new_cert_id
            label = f"{portal_name} ({portal_domain})"
            updated.append(label)
            logger.info(
                "%sUser Portal '%s' (%s): cert %s -> %s",
                "[DRY-RUN] " if dry_run else "",
                portal_name,
                portal_domain,
                old_cert_id or "<none>",
                new_cert_id,
            )
            if not dry_run:
                self.update_user_portal(portal_id, portal_copy)

        return updated, replaced_cert_ids

    # -------------------------------------------------------------------------
    # Privileged Remote Access (PRA) Portals
    # -------------------------------------------------------------------------
    def list_pra_portals(self) -> list[dict[str, Any]]:
        """List all ZPA Privileged Remote Access (PRA) portals."""
        return self._get_paginated("/praPortal", version="v1")

    def update_pra_portal(self, portal_id: str, payload: dict[str, Any]) -> None:
        """Update an existing ZPA PRA portal."""
        self._request("PUT", f"/praPortal/{portal_id}", json_body=payload)

    def bind_certificate_to_pra_portals(
        self,
        new_cert_id: str,
        cert_domains: list[str],
        *,
        dry_run: bool = False,
    ) -> tuple[list[str], set[str]]:
        """Update matching PRA portals to use `new_cert_id`.

        Returns (updated_descriptions, replaced_old_cert_ids).
        """
        filter_names = {n.lower() for n in self.config.pra_portal_names}
        portals = self.list_pra_portals()
        updated: list[str] = []
        replaced_cert_ids: set[str] = set()

        for portal in portals:
            portal_id = str(portal.get("id", ""))
            portal_name = str(portal.get("name", ""))
            portal_domain = str(portal.get("domain", ""))

            if filter_names:
                if not (
                    portal_name.lower() in filter_names
                    or portal_domain.lower() in filter_names
                ):
                    continue

            if not hostname_matches_cert_domains(portal_domain, cert_domains):
                continue

            old_cert_id = str(portal.get("certificateId") or "")
            if old_cert_id == new_cert_id:
                continue

            if old_cert_id:
                replaced_cert_ids.add(old_cert_id)

            portal_copy = copy.deepcopy(portal)
            portal_copy["certificateId"] = new_cert_id
            label = f"{portal_name} ({portal_domain})"
            updated.append(label)
            logger.info(
                "%sPRA Portal '%s' (%s): cert %s -> %s",
                "[DRY-RUN] " if dry_run else "",
                portal_name,
                portal_domain,
                old_cert_id or "<none>",
                new_cert_id,
            )
            if not dry_run:
                self.update_pra_portal(portal_id, portal_copy)

        return updated, replaced_cert_ids

    # -------------------------------------------------------------------------
    # Portal CNAME extraction (Browser Access + PRA Portals)
    # -------------------------------------------------------------------------
    def extract_portal_cnames(
        self,
        *,
        certificate_id: str | None = None,
        certificate_name: str | None = None,
        cert_domains: list[str] | None = None,
        zone_domain: str | None = None,
        only_with_cname: bool = False,
    ) -> list[PortalCnameEntry]:
        """Extract Browser Access apps, User Portals, and PRA Portals matching a cert, domains, or DNS zone.

        Filtering precedence:
          - If `certificate_id` is given: match portals whose `certificateId` equals it.
          - Else if `certificate_name` is given: resolve certificate ID(s) by name (or match `certificateName`).
          - Else if `zone_domain` is given: match any portal whose `domain` is in that DNS zone
            (including multi-level subdomains like `app1.corp.example.com` under `example.com`).
          - Else if `cert_domains` is given: match portals whose `domain` is covered by `cert_domains`.
          - If `only_with_cname=True`: skip Zscaler-managed portals that do not expose a custom `cname`/`cName`.
          - Also respects `update_browser_access`, `update_user_portals`, `update_pra_portals`,
            `ba_app_names`, `user_portal_names`, and `pra_portal_names`.
        """
        target_cert_ids: set[str] = set()
        if certificate_id:
            target_cert_ids.add(str(certificate_id))
        elif certificate_name:
            name_lower = certificate_name.strip().lower()
            for cert in self.list_certificates():
                if str(cert.get("name", "")).strip().lower() == name_lower:
                    cid = str(cert.get("id") or "")
                    if cid:
                        target_cert_ids.add(cid)

        clean_zone = normalize_base_domain(zone_domain) if zone_domain else ""
        entries: list[PortalCnameEntry] = []

        def _matches_cert(obj_cert_id: str, obj_cert_name: str, obj_domain: str, obj_cname: str) -> bool:
            if only_with_cname and not obj_cname:
                return False
            if target_cert_ids:
                return obj_cert_id in target_cert_ids
            if certificate_name:
                return obj_cert_name.strip().lower() == certificate_name.strip().lower()
            if clean_zone:
                host = obj_domain.strip().lower().rstrip(".")
                return host == clean_zone or host.endswith(f".{clean_zone}")
            if cert_domains:
                return hostname_matches_cert_domains(obj_domain, cert_domains)
            return True

        if self.config.update_browser_access:
            ba_filter = {n.lower() for n in self.config.ba_app_names}
            for segment in self.list_application_segments():
                seg_name = str(segment.get("name", ""))
                for app in segment.get("clientlessApps") or []:
                    app_name = str(app.get("name", ""))
                    app_domain = str(app.get("domain", ""))
                    if ba_filter and not (
                        seg_name.lower() in ba_filter
                        or app_name.lower() in ba_filter
                        or app_domain.lower() in ba_filter
                    ):
                        continue

                    cid = str(app.get("certificateId") or "")
                    cname_cert = str(app.get("certificateName") or "")
                    # Browser Access uses lowercase `cname`
                    zpa_cname = str(app.get("cname") or app.get("cName") or "").strip()
                    if not _matches_cert(cid, cname_cert, app_domain, zpa_cname):
                        continue

                    entries.append(
                        PortalCnameEntry(
                            resource_type="browser_access",
                            name=f"{seg_name} / {app_name}" if app_name and app_name != seg_name else seg_name,
                            domain=app_domain,
                            cname=zpa_cname,
                            certificate_id=cid,
                            certificate_name=cname_cert,
                        )
                    )

        if self.config.update_user_portals:
            up_filter = {n.lower() for n in self.config.user_portal_names}
            for portal in self.list_user_portals():
                portal_name = str(portal.get("name", ""))
                portal_domain = str(portal.get("domain", ""))
                if up_filter and not (
                    portal_name.lower() in up_filter
                    or portal_domain.lower() in up_filter
                ):
                    continue

                cid = str(portal.get("certificateId") or "")
                cname_cert = str(portal.get("certificateName") or "")
                # User Portal uses camelCase `cName`
                zpa_cname = str(portal.get("cName") or portal.get("cname") or "").strip()
                if not _matches_cert(cid, cname_cert, portal_domain, zpa_cname):
                    continue

                entries.append(
                    PortalCnameEntry(
                        resource_type="user_portal",
                        name=portal_name,
                        domain=portal_domain,
                        cname=zpa_cname,
                        certificate_id=cid,
                        certificate_name=cname_cert,
                    )
                )

        if self.config.update_pra_portals:
            pra_filter = {n.lower() for n in self.config.pra_portal_names}
            for portal in self.list_pra_portals():
                portal_name = str(portal.get("name", ""))
                portal_domain = str(portal.get("domain", ""))
                if pra_filter and not (
                    portal_name.lower() in pra_filter
                    or portal_domain.lower() in pra_filter
                ):
                    continue

                cid = str(portal.get("certificateId") or "")
                cname_cert = str(portal.get("certificateName") or "")
                # PRA Portal uses camelCase `cName`
                zpa_cname = str(portal.get("cName") or portal.get("cname") or "").strip()
                if not _matches_cert(cid, cname_cert, portal_domain, zpa_cname):
                    continue

                entries.append(
                    PortalCnameEntry(
                        resource_type="pra_portal",
                        name=portal_name,
                        domain=portal_domain,
                        cname=zpa_cname,
                        certificate_id=cid,
                        certificate_name=cname_cert,
                    )
                )

        return entries

    # -------------------------------------------------------------------------
    # High-level deployment workflow
    # -------------------------------------------------------------------------
    def _build_cert_name(self, bundle: CertificateBundle, existing_names: set[str]) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        if self.config.cert_name:
            base = self.config.cert_name
            return base if base not in existing_names else f"{base}-{stamp}"
        safe_domain = normalize_base_domain(bundle.base_domain).replace(".", "-")
        candidate = f"wildcard-{safe_domain}-{stamp}"
        return candidate

    def _find_referenced_certificate_ids(self) -> set[str]:
        """Return all certificateIds currently referenced by any BA app, User Portal, or PRA portal."""
        in_use: set[str] = set()
        for segment in self.list_application_segments():
            for app in segment.get("clientlessApps") or []:
                cid = str(app.get("certificateId") or "")
                if cid:
                    in_use.add(cid)
        for portal in self.list_user_portals():
            cid = str(portal.get("certificateId") or "")
            if cid:
                in_use.add(cid)
        for portal in self.list_pra_portals():
            cid = str(portal.get("certificateId") or "")
            if cid:
                in_use.add(cid)
        return in_use

    def deploy_certificate(
        self,
        bundle: CertificateBundle,
        *,
        dry_run: bool = False,
    ) -> DeploymentResult:
        """Upload a certificate bundle to ZPA and bind it to Browser Access and PRA portals."""
        existing_certs = self.list_certificates()
        existing_names = {str(c.get("name", "")) for c in existing_certs}
        cert_name = self._build_cert_name(bundle, existing_names)
        description = self.config.cert_description or (
            f"Automated wildcard cert for {', '.join(bundle.domains)} "
            f"(expires {bundle.not_after.strftime('%Y-%m-%d')})"
        )

        if dry_run:
            new_cert_id = "<dry-run-certificate-id>"
            logger.info("[DRY-RUN] Would upload ZPA certificate '%s'", cert_name)
        else:
            created = self.upload_certificate(
                name=cert_name,
                cert_blob=bundle.zpa_cert_blob,
                description=description,
            )
            new_cert_id = str(created.get("id", ""))
            if not new_cert_id:
                raise ZscalerAPIError(f"Uploaded certificate '{cert_name}' but ZPA returned no ID: {created}")
            logger.info("Uploaded ZPA certificate '%s' (ID=%s)", cert_name, new_cert_id)

        result = DeploymentResult(
            certificate_id=new_cert_id,
            certificate_name=cert_name,
            dry_run=dry_run,
        )

        if self.config.update_browser_access:
            ba_updated, ba_old = self.bind_certificate_to_browser_access(
                new_cert_id, bundle.domains, dry_run=dry_run
            )
            result.updated_browser_access_apps.extend(ba_updated)
            result.replaced_certificate_ids.update(ba_old)

        if self.config.update_user_portals:
            up_updated, up_old = self.bind_certificate_to_user_portals(
                new_cert_id, bundle.domains, dry_run=dry_run
            )
            result.updated_user_portals.extend(up_updated)
            result.replaced_certificate_ids.update(up_old)

        if self.config.update_pra_portals:
            pra_updated, pra_old = self.bind_certificate_to_pra_portals(
                new_cert_id, bundle.domains, dry_run=dry_run
            )
            result.updated_pra_portals.extend(pra_updated)
            result.replaced_certificate_ids.update(pra_old)

        if self.config.delete_old_certs and result.replaced_certificate_ids:
            if dry_run:
                for old_id in sorted(result.replaced_certificate_ids):
                    logger.info("[DRY-RUN] Would check and delete replaced certificate ID %s", old_id)
            else:
                still_in_use = self._find_referenced_certificate_ids()
                for old_id in sorted(result.replaced_certificate_ids):
                    if old_id in still_in_use:
                        logger.info(
                            "Keeping old certificate ID %s because it is still referenced by another resource.",
                            old_id,
                        )
                        continue
                    try:
                        self.delete_certificate(old_id)
                        result.deleted_certificate_ids.append(old_id)
                    except ZscalerAPIError as exc:
                        logger.warning("Failed to delete old certificate ID %s: %s", old_id, exc)

        return result

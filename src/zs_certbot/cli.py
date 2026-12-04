"""Command-line interface for zs-certbot-cert-mgmt."""

from __future__ import annotations

import argparse
import logging
import platform
import shutil
import sys
from pathlib import Path

from zs_certbot import __version__
from zs_certbot.acme_client import (
    CertificateBundle,
    CertificateIssuanceError,
    load_certificate_bundle,
    request_certificate,
    resolve_backend,
)
from zs_certbot.config import AppConfig, load_config_from_env, normalize_base_domain, parse_csv
from zs_certbot.godaddy import CnameSyncResult, GoDaddyAPIError, GoDaddyDNSClient
from zs_certbot.zscaler import DeploymentResult, PortalCnameEntry, ZscalerAPIError, ZscalerZPAClient

logger = logging.getLogger("zs_certbot")


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-e",
        "--env",
        "--env-file",
        dest="env_file",
        default=argparse.SUPPRESS,
        help="Path to a custom .env file to load credentials/settings from.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable verbose debug logging.",
    )


def _add_godaddy_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("GoDaddy DNS-01 Options")
    group.add_argument("--godaddy-api-key", help="GoDaddy API Key (env: GODADDY_API_KEY).")
    group.add_argument("--godaddy-api-secret", help="GoDaddy API Secret (env: GODADDY_API_SECRET).")
    group.add_argument(
        "--godaddy-root-domain",
        help="Override GoDaddy root zone for nested subdomains (env: GODADDY_ROOT_DOMAIN).",
    )
    group.add_argument(
        "--propagation-seconds",
        type=int,
        help="Minimum seconds to wait for DNS TXT propagation (default: 60).",
    )
    group.add_argument(
        "--sync-dns",
        action="store_true",
        default=None,
        help="Create/update GoDaddy CNAME records for Browser Access and PRA portals using this certificate (env: GODADDY_SYNC_DNS).",
    )
    group.add_argument(
        "--cname-ttl",
        type=int,
        help="TTL in seconds for synced GoDaddy CNAME records (default: 600, env: GODADDY_CNAME_TTL).",
    )


def _add_acme_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("Certificate / ACME Options")
    group.add_argument(
        "--domain",
        "-d",
        help="Base domain for the wildcard certificate, e.g. example.com -> *.example.com (env: CERT_DOMAIN).",
    )
    group.add_argument("--email", help="Contact email for Let's Encrypt account (env: ACME_EMAIL).")
    group.add_argument(
        "--backend",
        choices=["auto", "certbot", "acme"],
        help="ACME backend: auto (certbot on macOS/Linux, pure-Python EFF acme on Windows), certbot, or acme.",
    )
    group.add_argument(
        "--include-apex",
        action="store_true",
        default=None,
        help="Also include the apex domain (example.com) alongside *.example.com.",
    )
    group.add_argument(
        "--staging",
        action="store_true",
        default=None,
        help="Use Let's Encrypt Staging CA for safe testing (no rate-limit impact).",
    )
    group.add_argument(
        "--work-dir",
        help="Directory to store certificates and ACME/Certbot state (default: ./certs).",
    )
    group.add_argument(
        "--key-type",
        choices=["rsa", "ecdsa"],
        help="Private key algorithm (default: rsa).",
    )
    group.add_argument(
        "--force-renewal",
        action="store_true",
        help="Force certificate renewal even if an existing cert is not near expiry (certbot backend).",
    )


def _add_zscaler_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("Zscaler ZPA Options")
    group.add_argument(
        "--zscaler-auth-mode",
        choices=["oneapi", "legacy"],
        help="Zscaler authentication mode: oneapi (ZIdentity OAuth2) or legacy (ZPA /signin).",
    )
    group.add_argument("--zscaler-client-id", help="OneAPI client_id (env: ZSCALER_CLIENT_ID).")
    group.add_argument("--zscaler-client-secret", help="OneAPI client_secret (env: ZSCALER_CLIENT_SECRET).")
    group.add_argument("--zscaler-vanity-domain", help="OneAPI vanity domain (env: ZSCALER_VANITY_DOMAIN).")
    group.add_argument("--zscaler-cloud", help="OneAPI cloud (default: production).")
    group.add_argument("--zpa-client-id", help="Legacy ZPA client_id (env: ZPA_CLIENT_ID).")
    group.add_argument("--zpa-client-secret", help="Legacy ZPA client_secret (env: ZPA_CLIENT_SECRET).")
    group.add_argument("--zpa-cloud", help="Legacy ZPA cloud (default: PRODUCTION).")
    group.add_argument("--zpa-customer-id", help="ZPA Customer ID (env: ZPA_CUSTOMER_ID).")
    group.add_argument("--zpa-microtenant-id", help="Optional ZPA Microtenant ID (env: ZPA_MICROTENANT_ID).")
    group.add_argument("--cert-name", help="Custom certificate name in ZPA (default: wildcard-<domain>-<timestamp>).")
    group.add_argument("--cert-description", help="Custom certificate description in ZPA.")
    group.add_argument(
        "--skip-browser-access",
        action="store_true",
        help="Do not update ZPA Browser Access application segments.",
    )
    group.add_argument(
        "--skip-user-portals",
        action="store_true",
        help="Do not update ZPA User Portals (Browser Access Web Portals).",
    )
    group.add_argument(
        "--skip-pra-portals",
        action="store_true",
        help="Do not update ZPA PRA portals.",
    )
    group.add_argument(
        "--ba-app-names",
        help="Comma-separated Browser Access app segment names/domains to update (default: auto-match all).",
    )
    group.add_argument(
        "--user-portal-names",
        help="Comma-separated User Portal names/domains to update (default: auto-match all).",
    )
    group.add_argument(
        "--pra-portal-names",
        help="Comma-separated PRA portal names/domains to update (default: auto-match all).",
    )
    group.add_argument(
        "--delete-old-certs",
        action="store_true",
        default=None,
        help="Delete replaced old ZPA certificates if no longer referenced.",
    )
    group.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview ZPA certificate upload and portal/app updates without modifying ZPA.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zs-certbot",
        description=(
            "Cross-platform CLI to request GoDaddy DNS-01 wildcard certificates "
            "(via Certbot or EFF ACME) and deploy them to Zscaler ZPA Browser Access & PRA Portals."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-e",
        "--env",
        "--env-file",
        dest="env_file",
        default=None,
        help="Path to a custom .env file to load credentials/settings from.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        default=False,
        help="Enable verbose debug logging.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # sync
    p_sync = subparsers.add_parser(
        "sync",
        help="Request/renew wildcard certificate with GoDaddy DNS-01 and deploy to Zscaler ZPA.",
    )
    _add_common_args(p_sync)
    _add_godaddy_args(p_sync)
    _add_acme_args(p_sync)
    _add_zscaler_args(p_sync)

    # request
    p_req = subparsers.add_parser(
        "request",
        help="Request/renew wildcard certificate with GoDaddy DNS-01 only (no Zscaler upload).",
    )
    _add_common_args(p_req)
    _add_godaddy_args(p_req)
    _add_acme_args(p_req)

    # deploy
    p_dep = subparsers.add_parser(
        "deploy",
        help="Upload an existing local PEM certificate to Zscaler ZPA and rebind Browser Access & PRA Portals.",
    )
    _add_common_args(p_dep)
    p_dep.add_argument("--privkey", help="Path to unencrypted PEM private key (privkey.pem).")
    p_dep.add_argument("--fullchain", help="Path to PEM fullchain certificate (fullchain.pem).")
    p_dep.add_argument("--domain", "-d", help="Base domain (used to locate certs in --work-dir if --privkey/--fullchain omitted).")
    p_dep.add_argument("--work-dir", help="Certificate work directory (default: ./certs).")
    _add_godaddy_args(p_dep)
    _add_zscaler_args(p_dep)

    # sync-dns
    p_dns = subparsers.add_parser(
        "sync-dns",
        help="Extract ZPA Browser Access web portals & PRA portals using a certificate and create/update GoDaddy CNAMEs.",
    )
    _add_common_args(p_dns)
    p_dns.add_argument(
        "--domain",
        "-d",
        help="Base domain to match portals against (e.g. example.com -> *.example.com, env: CERT_DOMAIN).",
    )
    p_dns.add_argument(
        "--cert-id",
        help="Match portals bound to this exact ZPA certificate ID.",
    )
    p_dns.add_argument(
        "--all-portals",
        action="store_true",
        help="Sync CNAMEs for all ZPA Browser Access and PRA portals regardless of certificate/domain.",
    )
    _add_godaddy_args(p_dns)
    _add_zscaler_args(p_dns)

    # list-zpa
    p_list = subparsers.add_parser(
        "list-zpa",
        help="List ZPA certificates, Browser Access apps, and PRA portals.",
    )
    _add_common_args(p_list)
    _add_zscaler_args(p_list)

    # doctor
    p_doc = subparsers.add_parser(
        "doctor",
        help="Check local environment, Python/Certbot availability, and configured credentials.",
    )
    _add_common_args(p_doc)
    p_doc.add_argument(
        "--backend",
        choices=["auto", "certbot", "acme"],
        help="ACME backend to evaluate.",
    )

    return parser


def _apply_cli_overrides(cfg: AppConfig, args: argparse.Namespace) -> AppConfig:
    cfg.verbose = bool(getattr(args, "verbose", False))
    cfg.dry_run = bool(getattr(args, "dry_run", False))

    # GoDaddy
    if getattr(args, "godaddy_api_key", None):
        cfg.godaddy.api_key = args.godaddy_api_key
    if getattr(args, "godaddy_api_secret", None):
        cfg.godaddy.api_secret = args.godaddy_api_secret
    if getattr(args, "godaddy_root_domain", None):
        cfg.godaddy.root_domain = normalize_base_domain(args.godaddy_root_domain)
    if getattr(args, "propagation_seconds", None) is not None:
        cfg.godaddy.propagation_seconds = args.propagation_seconds
    if getattr(args, "sync_dns", None) is True:
        cfg.godaddy.sync_dns = True
    if getattr(args, "cname_ttl", None) is not None:
        cfg.godaddy.cname_ttl = args.cname_ttl

    # ACME
    if getattr(args, "domain", None):
        cfg.acme.domain = args.domain
    if getattr(args, "email", None):
        cfg.acme.email = args.email
    if getattr(args, "backend", None):
        cfg.acme.backend = args.backend
    if getattr(args, "include_apex", None) is True:
        cfg.acme.include_apex = True
    if getattr(args, "staging", None) is True:
        cfg.acme.staging = True
    if getattr(args, "work_dir", None):
        cfg.acme.work_dir = Path(args.work_dir).expanduser()
    if getattr(args, "key_type", None):
        cfg.acme.key_type = args.key_type
    if getattr(args, "force_renewal", False):
        cfg.acme.force_renewal = True

    # Zscaler
    if getattr(args, "zscaler_auth_mode", None):
        cfg.zscaler.auth_mode = args.zscaler_auth_mode
    if getattr(args, "zscaler_client_id", None):
        cfg.zscaler.client_id = args.zscaler_client_id
    if getattr(args, "zscaler_client_secret", None):
        cfg.zscaler.client_secret = args.zscaler_client_secret
    if getattr(args, "zscaler_vanity_domain", None):
        cfg.zscaler.vanity_domain = args.zscaler_vanity_domain
    if getattr(args, "zscaler_cloud", None):
        cfg.zscaler.cloud = args.zscaler_cloud
    if getattr(args, "zpa_client_id", None):
        cfg.zscaler.zpa_client_id = args.zpa_client_id
    if getattr(args, "zpa_client_secret", None):
        cfg.zscaler.zpa_client_secret = args.zpa_client_secret
    if getattr(args, "zpa_cloud", None):
        cfg.zscaler.zpa_cloud = args.zpa_cloud
    if getattr(args, "zpa_customer_id", None):
        cfg.zscaler.customer_id = args.zpa_customer_id
    if getattr(args, "zpa_microtenant_id", None):
        cfg.zscaler.microtenant_id = args.zpa_microtenant_id
    if getattr(args, "cert_name", None):
        cfg.zscaler.cert_name = args.cert_name
    if getattr(args, "cert_description", None):
        cfg.zscaler.cert_description = args.cert_description
    if getattr(args, "skip_browser_access", False):
        cfg.zscaler.update_browser_access = False
    if getattr(args, "skip_user_portals", False):
        cfg.zscaler.update_user_portals = False
    if getattr(args, "skip_pra_portals", False):
        cfg.zscaler.update_pra_portals = False
    if getattr(args, "ba_app_names", None):
        cfg.zscaler.ba_app_names = parse_csv(args.ba_app_names)
    if getattr(args, "user_portal_names", None):
        cfg.zscaler.user_portal_names = parse_csv(args.user_portal_names)
    if getattr(args, "pra_portal_names", None):
        cfg.zscaler.pra_portal_names = parse_csv(args.pra_portal_names)
    if getattr(args, "delete_old_certs", None) is True:
        cfg.zscaler.delete_old_certs = True

    return cfg


def _print_bundle_summary(bundle: CertificateBundle) -> None:
    print("\n=== Certificate Summary ===")
    print(f"  Domains    : {', '.join(bundle.domains)}")
    print(f"  Serial     : {bundle.serial_number}")
    print(f"  Valid From : {bundle.not_before.isoformat()}")
    print(f"  Valid Until: {bundle.not_after.isoformat()}")
    print(f"  Private Key: {bundle.privkey_path}")
    print(f"  Fullchain  : {bundle.fullchain_path}")


def _print_deployment_summary(result: DeploymentResult) -> None:
    prefix = "[DRY-RUN] " if result.dry_run else ""
    print(f"\n=== {prefix}Zscaler ZPA Deployment Summary ===")
    print(f"  Certificate Name : {result.certificate_name}")
    print(f"  Certificate ID   : {result.certificate_id}")
    print(f"  Browser Access   : {len(result.updated_browser_access_apps)} updated")
    for item in result.updated_browser_access_apps:
        print(f"    - {item}")
    print(f"  User Portals     : {len(result.updated_user_portals)} updated")
    for item in result.updated_user_portals:
        print(f"    - {item}")
    print(f"  PRA Portals      : {len(result.updated_pra_portals)} updated")
    for item in result.updated_pra_portals:
        print(f"    - {item}")
    if result.deleted_certificate_ids:
        print(f"  Deleted Old Certs: {', '.join(result.deleted_certificate_ids)}")


def _print_dns_sync_summary(
    entries: list[PortalCnameEntry],
    results: list[CnameSyncResult],
    *,
    dry_run: bool = False,
) -> None:
    prefix = "[DRY-RUN] " if dry_run else ""
    print(f"\n=== {prefix}GoDaddy CNAME DNS Sync Summary ({len(entries)} portal(s) matched) ===")
    if not entries:
        print("  (no matching Browser Access web portals or PRA portals found)")
        return
    for entry, res in zip(entries, results):
        kind_map = {"pra_portal": "PRA", "user_portal": "WEB", "browser_access": "BA "}
        kind = kind_map.get(entry.resource_type, "APP")
        detail = f" ({res.reason})" if res.reason else ""
        prev = f" [was: {res.previous_target}]" if res.previous_target and res.action == "updated" else ""
        print(
            f"  - [{kind}] {entry.domain} -> {entry.cname or '<none>'} "
            f"=> {res.action.upper()}{prev}{detail}"
        )


def _sync_portal_cnames(
    zpa: ZscalerZPAClient,
    cfg: AppConfig,
    *,
    certificate_id: str | None = None,
    certificate_name: str | None = None,
    cert_domains: list[str] | None = None,
    zone_domain: str | None = None,
    only_with_cname: bool = False,
) -> list[CnameSyncResult]:
    entries = zpa.extract_portal_cnames(
        certificate_id=certificate_id,
        certificate_name=certificate_name,
        cert_domains=cert_domains,
        zone_domain=zone_domain,
        only_with_cname=only_with_cname,
    )
    gd = GoDaddyDNSClient(cfg.godaddy)
    results: list[CnameSyncResult] = []
    for entry in entries:
        results.append(
            gd.upsert_cname_record(
                entry.domain,
                entry.cname,
                ttl=cfg.godaddy.cname_ttl,
                dry_run=cfg.dry_run,
            )
        )
    _print_dns_sync_summary(entries, results, dry_run=cfg.dry_run)
    return results


def _locate_local_cert_files(args: argparse.Namespace, cfg: AppConfig) -> tuple[Path, Path]:
    if args.privkey and args.fullchain:
        return Path(args.privkey).expanduser(), Path(args.fullchain).expanduser()

    base = cfg.acme.base_domain
    if not base:
        raise ValueError("Provide --privkey and --fullchain, or specify --domain / CERT_DOMAIN.")

    work_root = cfg.acme.work_dir.resolve()
    candidates = [
        (work_root / "live" / base / "privkey.pem", work_root / "live" / base / "fullchain.pem"),
        (work_root / "certbot" / "config" / "live" / base / "privkey.pem", work_root / "certbot" / "config" / "live" / base / "fullchain.pem"),
    ]
    for priv, full in candidates:
        if priv.is_file() and full.is_file():
            return priv, full
    raise CertificateIssuanceError(
        f"Could not locate privkey.pem and fullchain.pem for '{base}' under {work_root}. "
        "Pass --privkey and --fullchain explicitly."
    )


def _cmd_doctor(cfg: AppConfig) -> int:
    print("=== zs-certbot Environment Diagnostics ===")
    print(f"  Version        : {__version__}")
    print(f"  OS / Platform  : {platform.system()} {platform.release()} ({sys.platform})")
    print(f"  Python         : {sys.version.split()[0]} ({sys.executable})")
    certbot_path = shutil.which(cfg.acme.certbot_bin)
    print(f"  Certbot Binary : {certbot_path or 'Not found on PATH'}")
    try:
        resolved = resolve_backend(cfg.acme)
        print(f"  ACME Backend   : {resolved} (configured: {cfg.acme.backend})")
    except Exception as exc:
        print(f"  ACME Backend   : ERROR - {exc}")

    print("\n=== Configuration Check ===")
    for label, validator in (
        ("GoDaddy API", cfg.godaddy.validate),
        ("ACME / Domain", cfg.acme.validate),
        (f"Zscaler ({cfg.zscaler.auth_mode})", cfg.zscaler.validate),
    ):
        try:
            validator()
            print(f"  {label:<18}: OK")
        except ValueError as exc:
            print(f"  {label:<18}: INCOMPLETE ({exc})")
    return 0


def _cmd_list_zpa(cfg: AppConfig) -> int:
    client = ZscalerZPAClient(cfg.zscaler)
    certs = client.list_certificates()
    apps = client.list_application_segments()
    user_portals = client.list_user_portals()
    portals = client.list_pra_portals()

    print(f"\n=== ZPA Certificates ({len(certs)}) ===")
    for c in certs:
        print(f"  - ID={c.get('id')} | Name={c.get('name')} | CN={c.get('cname') or c.get('san') or ''}")

    ba_count = 0
    print("\n=== ZPA Browser Access Apps ===")
    for seg in apps:
        for app in seg.get("clientlessApps") or []:
            ba_count += 1
            cname = app.get("cname") or app.get("cName") or "<none>"
            print(
                f"  - Segment='{seg.get('name')}' | Domain={app.get('domain')} "
                f"| CNAME={cname} | CertID={app.get('certificateId') or '<managed/none>'}"
            )
    if ba_count == 0:
        print("  (none)")

    print(f"\n=== ZPA User Portals ({len(user_portals)}) ===")
    for up in user_portals:
        cname = up.get("cName") or up.get("cname") or "<none>"
        print(
            f"  - Portal='{up.get('name')}' | Domain={up.get('domain')} "
            f"| CNAME={cname} | CertID={up.get('certificateId') or '<managed/none>'}"
        )
    if not user_portals:
        print("  (none)")

    print(f"\n=== ZPA PRA Portals ({len(portals)}) ===")
    for p in portals:
        cname = p.get("cName") or p.get("cname") or "<none>"
        print(
            f"  - Portal='{p.get('name')}' | Domain={p.get('domain')} "
            f"| CNAME={cname} | CertID={p.get('certificateId') or '<managed/none>'}"
        )
    if not portals:
        print("  (none)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    env_file = getattr(args, "env_file", None)
    verbose = bool(getattr(args, "verbose", False))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        cfg = load_config_from_env(env_file)
        cfg = _apply_cli_overrides(cfg, args)

        if args.command == "doctor":
            return _cmd_doctor(cfg)

        if args.command == "list-zpa":
            return _cmd_list_zpa(cfg)

        if args.command == "request":
            bundle = request_certificate(cfg.acme, cfg.godaddy, env_file=env_file)
            _print_bundle_summary(bundle)
            return 0

        if args.command == "deploy":
            if cfg.godaddy.sync_dns:
                cfg.godaddy.validate()
            privkey_path, fullchain_path = _locate_local_cert_files(args, cfg)
            bundle = load_certificate_bundle(privkey_path, fullchain_path, base_domain=cfg.acme.base_domain or None)
            _print_bundle_summary(bundle)
            zpa = ZscalerZPAClient(cfg.zscaler)
            result = zpa.deploy_certificate(bundle, dry_run=cfg.dry_run)
            _print_deployment_summary(result)
            if cfg.godaddy.sync_dns:
                _sync_portal_cnames(
                    zpa,
                    cfg,
                    certificate_id=None if cfg.dry_run else result.certificate_id,
                    cert_domains=bundle.domains,
                )
            return 0

        if args.command == "sync":
            # Validate all sections up front before requesting a certificate
            cfg.godaddy.validate()
            cfg.acme.validate()
            cfg.zscaler.validate()

            bundle = request_certificate(cfg.acme, cfg.godaddy, env_file=env_file)
            _print_bundle_summary(bundle)
            zpa = ZscalerZPAClient(cfg.zscaler)
            result = zpa.deploy_certificate(bundle, dry_run=cfg.dry_run)
            _print_deployment_summary(result)
            if cfg.godaddy.sync_dns:
                _sync_portal_cnames(
                    zpa,
                    cfg,
                    certificate_id=None if cfg.dry_run else result.certificate_id,
                    cert_domains=bundle.domains,
                )
            return 0

        if args.command == "sync-dns":
            cfg.godaddy.validate()
            cfg.zscaler.validate()
            zpa = ZscalerZPAClient(cfg.zscaler)

            cert_id = getattr(args, "cert_id", None)
            cert_name = cfg.zscaler.cert_name or None
            zone_domain: str | None = None
            only_with_cname = False
            if not getattr(args, "all_portals", False) and not cert_id and not cert_name:
                base = cfg.acme.base_domain
                if not base:
                    raise ValueError(
                        "Specify --cert-id, --cert-name, --domain (or CERT_DOMAIN), or --all-portals."
                    )
                zone_domain = base
                only_with_cname = True
            elif getattr(args, "all_portals", False):
                only_with_cname = True

            _sync_portal_cnames(
                zpa,
                cfg,
                certificate_id=cert_id,
                certificate_name=cert_name,
                zone_domain=zone_domain,
                only_with_cname=only_with_cname,
            )
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except (ValueError, GoDaddyAPIError, CertificateIssuanceError, ZscalerAPIError) as exc:
        logger.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        logger.warning("Interrupted by user.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

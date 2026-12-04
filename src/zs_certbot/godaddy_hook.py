"""Certbot manual auth/cleanup hook using GoDaddy DNS-01 API.

Invoked by Certbot as:
    python -m zs_certbot.godaddy_hook auth
    python -m zs_certbot.godaddy_hook cleanup

Reads CERTBOT_DOMAIN and CERTBOT_VALIDATION from environment variables set by Certbot.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

from zs_certbot.config import load_config_from_env
from zs_certbot.godaddy import GoDaddyDNSClient


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Certbot GoDaddy DNS-01 hook")
    parser.add_argument("action", choices=["auth", "cleanup"])
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    certbot_domain = os.getenv("CERTBOT_DOMAIN", "").strip()
    certbot_validation = os.getenv("CERTBOT_VALIDATION", "").strip()
    if not certbot_domain or not certbot_validation:
        print(
            "ERROR: CERTBOT_DOMAIN and CERTBOT_VALIDATION environment variables are required.",
            file=sys.stderr,
        )
        return 2

    app_cfg = load_config_from_env(os.getenv("ZS_CERTBOT_ENV_FILE"))
    client = GoDaddyDNSClient(app_cfg.godaddy)

    if args.action == "auth":
        root_domain, record_name = client.add_txt_record(certbot_domain, certbot_validation)
        fqdn = f"{record_name}.{root_domain}"
        client.wait_for_txt_propagation(fqdn, [certbot_validation])
    else:
        client.remove_txt_record(certbot_domain, certbot_validation)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

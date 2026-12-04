"""Tests for Zscaler ZPA client (OneAPI & Legacy auth, cert upload, BA & PRA binding)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import responses

from zs_certbot.acme_client import CertificateBundle
from zs_certbot.config import ZscalerConfig
from zs_certbot.zscaler import ZscalerZPAClient, hostname_matches_cert_domains


def _sample_bundle() -> CertificateBundle:
    now = datetime.now(timezone.utc)
    return CertificateBundle(
        base_domain="example.com",
        domains=["*.example.com"],
        privkey_pem="-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n",
        fullchain_pem="-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
        cert_pem="-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
        chain_pem="",
        privkey_path=Path("privkey.pem"),
        fullchain_path=Path("fullchain.pem"),
        not_before=now,
        not_after=now,
        serial_number="abc123",
    )


def test_hostname_matches_cert_domains():
    assert hostname_matches_cert_domains("app.example.com", ["*.example.com"]) is True
    assert hostname_matches_cert_domains("portal.EXAMPLE.com", ["*.example.com"]) is True
    # RFC 6125: wildcard only matches a single label
    assert hostname_matches_cert_domains("a.b.example.com", ["*.example.com"]) is False
    assert hostname_matches_cert_domains("example.com", ["*.example.com"]) is False
    assert hostname_matches_cert_domains("example.com", ["*.example.com", "example.com"]) is True


@responses.activate
def test_oneapi_deploy_updates_ba_and_pra_and_deletes_old_cert():
    cfg = ZscalerConfig(
        auth_mode="oneapi",
        client_id="cid",
        client_secret="csec",
        vanity_domain="acme",
        cloud="production",
        customer_id="99999",
        delete_old_certs=True,
    )
    client = ZscalerZPAClient(cfg)

    # 1. OneAPI OAuth2 token
    responses.add(
        responses.POST,
        "https://acme.zslogin.net/oauth2/v1/token",
        json={"access_token": "tok-123"},
        status=200,
    )
    base = "https://api.zsapi.net/zpa/mgmtconfig/v1/admin/customers/99999"

    # 2. List existing certs
    responses.add(responses.GET, f"{base}/certificate", json={"list": [], "totalPages": 1}, status=200)

    # 3. Upload new cert
    responses.add(
        responses.POST,
        f"{base}/certificate",
        json={"id": "new-cert-777", "name": "wildcard-example-com"},
        status=200,
    )

    # 4. List application segments (1 matching BA app, 1 non-matching)
    ba_segments = {
        "list": [
            {
                "id": "app-1",
                "name": "Intranet-BA",
                "clientlessApps": [
                    {"id": "ca-1", "name": "intranet", "domain": "intranet.example.com", "certificateId": "old-cert-1"},
                    {"id": "ca-2", "name": "other", "domain": "other.otherdomain.com", "certificateId": "keep-cert-9"},
                ],
            }
        ],
        "totalPages": 1,
    }
    responses.add(responses.GET, f"{base}/application", json=ba_segments, status=200)
    responses.add(responses.PUT, f"{base}/application/app-1", status=204)

    # 4b. List User Portals (1 matching)
    user_portals = {
        "list": [
            {
                "id": "up-1",
                "name": "zweb.example.com",
                "domain": "zweb.example.com",
                "enabled": True,
                "certificateId": "old-cert-1",
            }
        ],
        "totalPages": 1,
    }
    responses.add(responses.GET, f"{base}/userPortal", json=user_portals, status=200)
    responses.add(responses.PUT, f"{base}/userPortal/up-1", status=204)

    # 5. List PRA portals (1 matching, 1 non-matching)
    pra_portals = {
        "list": [
            {
                "id": "pra-1",
                "name": "Corp-PRA",
                "domain": "pra.example.com",
                "enabled": True,
                "certificateId": "old-cert-1",
            },
            {
                "id": "pra-2",
                "name": "Other-PRA",
                "domain": "pra.other.net",
                "enabled": True,
                "certificateId": "keep-cert-9",
            },
        ],
        "totalPages": 1,
    }
    responses.add(responses.GET, f"{base}/praPortal", json=pra_portals, status=200)
    responses.add(responses.PUT, f"{base}/praPortal/pra-1", status=204)

    # 6. Post-update reference check before deleting old-cert-1
    responses.add(
        responses.GET,
        f"{base}/application",
        json={
            "list": [
                {
                    "id": "app-1",
                    "clientlessApps": [
                        {"domain": "intranet.example.com", "certificateId": "new-cert-777"},
                        {"domain": "other.otherdomain.com", "certificateId": "keep-cert-9"},
                    ],
                }
            ],
            "totalPages": 1,
        },
        status=200,
    )
    responses.add(
        responses.GET,
        f"{base}/userPortal",
        json={"list": [{"id": "up-1", "certificateId": "new-cert-777"}], "totalPages": 1},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{base}/praPortal",
        json={
            "list": [
                {"id": "pra-1", "certificateId": "new-cert-777"},
                {"id": "pra-2", "certificateId": "keep-cert-9"},
            ],
            "totalPages": 1,
        },
        status=200,
    )
    responses.add(responses.DELETE, f"{base}/certificate/old-cert-1", status=204)

    result = client.deploy_certificate(_sample_bundle(), dry_run=False)

    assert result.certificate_id == "new-cert-777"
    assert result.updated_browser_access_apps == ["Intranet-BA (intranet.example.com)"]
    assert result.updated_user_portals == ["zweb.example.com (zweb.example.com)"]
    assert result.updated_pra_portals == ["Corp-PRA (pra.example.com)"]
    assert result.deleted_certificate_ids == ["old-cert-1"]

    # Verify PUT payloads updated certificateId properly
    ba_put = [c for c in responses.calls if c.request.method == "PUT" and "/application/app-1" in c.request.url][0]
    ba_body = json.loads(ba_put.request.body)
    assert ba_body["clientlessApps"][0]["certificateId"] == "new-cert-777"
    assert ba_body["clientlessApps"][1]["certificateId"] == "keep-cert-9"

    pra_put = [c for c in responses.calls if c.request.method == "PUT" and "/praPortal/pra-1" in c.request.url][0]
    pra_body = json.loads(pra_put.request.body)
    assert pra_body["certificateId"] == "new-cert-777"


@responses.activate
def test_extract_portal_cnames_by_certificate_id():
    cfg = ZscalerConfig(
        auth_mode="oneapi",
        client_id="cid",
        client_secret="csec",
        vanity_domain="acme",
        cloud="production",
        customer_id="99999",
    )
    client = ZscalerZPAClient(cfg)
    responses.add(
        responses.POST,
        "https://acme.zslogin.net/oauth2/v1/token",
        json={"access_token": "tok-123"},
        status=200,
    )
    base = "https://api.zsapi.net/zpa/mgmtconfig/v1/admin/customers/99999"

    responses.add(
        responses.GET,
        f"{base}/application",
        json={
            "list": [
                {
                    "id": "app-1",
                    "name": "WebApps",
                    "clientlessApps": [
                        {
                            "name": "portal1",
                            "domain": "web.example.com",
                            "cname": "111.222.d.zpa-app.net",
                            "certificateId": "cert-42",
                        },
                        {
                            "name": "other",
                            "domain": "other.example.com",
                            "cname": "333.444.d.zpa-app.net",
                            "certificateId": "cert-99",
                        },
                    ],
                }
            ],
            "totalPages": 1,
        },
        status=200,
    )
    responses.add(
        responses.GET,
        f"{base}/userPortal",
        json={
            "list": [
                {
                    "id": "up-1",
                    "name": "zweb.example.com",
                    "domain": "zweb.example.com",
                    "cName": "777.888.h.p.zpa-app.net",
                    "certificateId": "cert-42",
                }
            ],
            "totalPages": 1,
        },
        status=200,
    )
    responses.add(
        responses.GET,
        f"{base}/praPortal",
        json={
            "list": [
                {
                    "id": "pra-1",
                    "name": "Corp-PRA",
                    "domain": "pra.example.com",
                    "cName": "555.666.pra.d.zpa-app.net",
                    "certificateId": "cert-42",
                }
            ],
            "totalPages": 1,
        },
        status=200,
    )

    entries = client.extract_portal_cnames(certificate_id="cert-42")
    assert len(entries) == 3
    assert entries[0].resource_type == "browser_access"
    assert entries[0].domain == "web.example.com"
    assert entries[0].cname == "111.222.d.zpa-app.net"
    assert entries[1].resource_type == "user_portal"
    assert entries[1].domain == "zweb.example.com"
    assert entries[1].cname == "777.888.h.p.zpa-app.net"
    assert entries[2].resource_type == "pra_portal"
    assert entries[2].domain == "pra.example.com"
    assert entries[2].cname == "555.666.pra.d.zpa-app.net"


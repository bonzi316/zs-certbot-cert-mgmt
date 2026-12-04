"""Tests for GoDaddy DNS-01 TXT record client."""

from __future__ import annotations

import json
import responses

from zs_certbot.config import GoDaddyConfig
from zs_certbot.godaddy import GoDaddyDNSClient


def _make_client(root_domain: str = "") -> GoDaddyDNSClient:
    cfg = GoDaddyConfig(
        api_key="test_key",
        api_secret="test_secret",
        root_domain=root_domain,
        propagation_seconds=0,
        dns_check_timeout=1,
    )
    return GoDaddyDNSClient(cfg)


@responses.activate
def test_resolve_zone_and_record_with_account_domains():
    responses.add(
        responses.GET,
        "https://api.godaddy.com/v1/domains",
        json=[{"domain": "example.com"}, {"domain": "other.co.uk"}],
        status=200,
    )
    client = _make_client()
    assert client.resolve_zone_and_record("*.example.com") == ("example.com", "_acme-challenge")
    assert client.resolve_zone_and_record("sub.example.com") == ("example.com", "_acme-challenge.sub")
    assert client.resolve_zone_and_record("app.other.co.uk") == ("other.co.uk", "_acme-challenge.app")


@responses.activate
def test_add_and_remove_txt_record_preserves_siblings():
    client = _make_client(root_domain="example.com")
    url = "https://api.godaddy.com/v1/domains/example.com/records/TXT/_acme-challenge"

    # First add merges with an existing sibling challenge value
    responses.add(responses.GET, url, json=[{"data": "token-1", "ttl": 600}], status=200)
    responses.add(responses.PUT, url, status=200)

    root, record = client.add_txt_record("example.com", "token-2")
    assert (root, record) == ("example.com", "_acme-challenge")
    put_body = json.loads(responses.calls[1].request.body)
    assert [r["data"] for r in put_body] == ["token-1", "token-2"]
    assert responses.calls[1].request.headers["Authorization"] == "sso-key test_key:test_secret"

    # Cleanup token-2 keeps token-1 via PUT
    responses.add(
        responses.GET,
        url,
        json=[{"data": "token-1", "ttl": 600}, {"data": "token-2", "ttl": 600}],
        status=200,
    )
    responses.add(responses.PUT, url, status=200)
    client.remove_txt_record("example.com", "token-2")
    cleanup_put = json.loads(responses.calls[3].request.body)
    assert [r["data"] for r in cleanup_put] == ["token-1"]

    # Cleanup last token issues DELETE
    responses.add(responses.GET, url, json=[{"data": "token-1", "ttl": 600}], status=200)
    responses.add(responses.DELETE, url, status=204)
    client.remove_txt_record("example.com", "token-1")
    assert responses.calls[5].request.method == "DELETE"


@responses.activate
def test_upsert_cname_create_update_unchanged_and_skip_apex():
    client = _make_client(root_domain="example.com")
    pra_url = "https://api.godaddy.com/v1/domains/example.com/records/CNAME/pra"
    app_url = "https://api.godaddy.com/v1/domains/example.com/records/CNAME/app"

    # 1. Create new CNAME (no existing record)
    responses.add(responses.GET, pra_url, json=[], status=200)
    responses.add(responses.PUT, pra_url, status=200)
    res_create = client.upsert_cname_record("pra.example.com", "123.456.pra.d.zpa-app.net")
    assert res_create.action == "created"
    assert json.loads(responses.calls[1].request.body) == [{"data": "123.456.pra.d.zpa-app.net", "ttl": 600}]

    # 2. Update existing CNAME
    responses.add(responses.GET, app_url, json=[{"data": "old.target.net", "ttl": 600}], status=200)
    responses.add(responses.PUT, app_url, status=200)
    res_update = client.upsert_cname_record("app.example.com", "789.d.zpa-app.net")
    assert res_update.action == "updated"
    assert res_update.previous_target == "old.target.net"

    # 3. Unchanged CNAME (no PUT made)
    responses.add(responses.GET, app_url, json=[{"data": "789.d.zpa-app.net.", "ttl": 600}], status=200)
    before_calls = len(responses.calls)
    res_same = client.upsert_cname_record("app.example.com", "789.d.zpa-app.net")
    assert res_same.action == "unchanged"
    assert len(responses.calls) == before_calls + 1  # only GET, no PUT

    # 4. Apex domain skipped cleanly
    res_apex = client.upsert_cname_record("example.com", "789.d.zpa-app.net")
    assert res_apex.action == "skipped"


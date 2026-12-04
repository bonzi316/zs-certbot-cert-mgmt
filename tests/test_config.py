"""Tests for configuration loading and validation."""

from __future__ import annotations

import pytest

from zs_certbot.config import (
    AcmeConfig,
    GoDaddyConfig,
    ZscalerConfig,
    normalize_base_domain,
    parse_bool,
    parse_csv,
)


def test_normalize_base_domain():
    assert normalize_base_domain("*.Example.COM.") == "example.com"
    assert normalize_base_domain("  example.com  ") == "example.com"
    assert normalize_base_domain("*.sub.example.com") == "sub.example.com"


def test_parse_helpers():
    assert parse_bool("true") is True
    assert parse_bool("YES") is True
    assert parse_bool("0") is False
    assert parse_bool(None, default=True) is True
    assert parse_csv("a, b , ,c") == ["a", "b", "c"]


def test_acme_requested_domains():
    cfg = AcmeConfig(domain="*.example.com", email="admin@example.com", include_apex=False)
    assert cfg.requested_domains == ["*.example.com"]

    cfg_apex = AcmeConfig(domain="example.com", email="admin@example.com", include_apex=True)
    assert cfg_apex.requested_domains == ["*.example.com", "example.com"]


def test_config_validations():
    with pytest.raises(ValueError, match="GODADDY_API_KEY"):
        GoDaddyConfig().validate()

    with pytest.raises(ValueError, match="CERT_DOMAIN"):
        AcmeConfig().validate()

    with pytest.raises(ValueError, match="ZSCALER_VANITY_DOMAIN"):
        ZscalerConfig(
            auth_mode="oneapi",
            client_id="cid",
            client_secret="sec",
            customer_id="12345",
        ).validate()

    # Valid legacy config
    ZscalerConfig(
        auth_mode="legacy",
        zpa_client_id="cid",
        zpa_client_secret="sec",
        customer_id="12345",
    ).validate()

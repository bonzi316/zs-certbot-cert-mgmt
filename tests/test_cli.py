"""Tests for CLI parsing and doctor subcommand."""

from __future__ import annotations

from pathlib import Path

from zs_certbot.cli import main


def test_cli_doctor_runs_cleanly(capsys):
    rc = main(["doctor"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "zs-certbot Environment Diagnostics" in out
    assert "ACME Backend" in out


def test_cli_custom_env_flag_before_and_after_subcommand(tmp_path: Path, monkeypatch, capsys):
    for var in (
        "GODADDY_API_KEY",
        "GODADDY_API_SECRET",
        "CERT_DOMAIN",
        "ACME_EMAIL",
        "ZSCALER_CLIENT_ID",
        "ZSCALER_CLIENT_SECRET",
        "ZSCALER_VANITY_DOMAIN",
        "ZPA_CUSTOMER_ID",
    ):
        monkeypatch.delenv(var, raising=False)

    env_file = tmp_path / ".env custom tenant"
    env_file.write_text(
        "\n".join(
            [
                "GODADDY_API_KEY=gd_key",
                "GODADDY_API_SECRET=gd_secret",
                "CERT_DOMAIN=demo.example.com",
                "ACME_EMAIL=admin@example.com",
                "ZSCALER_AUTH_MODE=oneapi",
                "ZSCALER_CLIENT_ID=zs_id",
                "ZSCALER_CLIENT_SECRET=zs_secret",
                "ZSCALER_VANITY_DOMAIN=demo",
                "ZPA_CUSTOMER_ID=123456",
            ]
        ),
        encoding="utf-8",
    )

    # -e after subcommand
    rc = main(["doctor", "-e", str(env_file)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "GoDaddy API       : OK" in out
    assert "ACME / Domain     : OK" in out
    assert "Zscaler (oneapi)  : OK" in out

    # --env before subcommand
    rc2 = main(["--env", str(env_file), "doctor"])
    assert rc2 == 0
    out2 = capsys.readouterr().out
    assert "GoDaddy API       : OK" in out2


def test_cli_missing_custom_env_returns_error(tmp_path: Path):
    missing = tmp_path / "does-not-exist.env"
    rc = main(["doctor", "-e", str(missing)])
    assert rc == 1

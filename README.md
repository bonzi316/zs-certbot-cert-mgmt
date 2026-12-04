# zs-certbot-cert-mgmt

Cross-platform Python CLI (**Windows, macOS, and Linux**) to automatically request or renew a **wildcard TLS certificate** using **GoDaddy DNS-01** (`API Key / Secret`), deploy and bind it to **Zscaler Private Access (ZPA)** across **Browser Access Application Segments**, **User Portals (Browser Access Web Portals)**, and **Privileged Remote Access (PRA) Portals**, and optionally sync their Zscaler-provided **CNAME** records in GoDaddy DNS.

---

## Features

- **Cross-platform ACME / Certbot support** (Windows, macOS, and Linux).
- **GoDaddy DNS-01 automation** using GoDaddy API Key/Secret (safe TXT merging for multi-domain challenges, public DNS propagation checks, and automatic cleanup).
- **Full Zscaler ZPA certificate lifecycle**:
  - Supports both **Zscaler OneAPI (ZIdentity OAuth 2.0)** and **Legacy ZPA API** authentication.
  - Uploads PEM bundles (`unencrypted private key + fullchain`) via `POST /certificate`.
  - Automatically binds the new certificate to matching:
    - **Browser Access Application Segments** (`/application` -> `clientlessApps`)
    - **User Portals / Browser Access Web Portals** (`/userPortal`)
    - **Privileged Remote Access (PRA) Portals** (`/praPortal`)
  - Optional safe cleanup of replaced old certificates (`--delete-old-certs`) only when no longer referenced.
- **GoDaddy CNAME DNS sync** (`--sync-dns` or standalone `zs-certbot sync-dns`):
  - Extracts Zscaler-provided CNAMEs (`cname` / `cName`) from Browser Access apps, User Portals, and PRA Portals and creates/updates matching CNAME records in GoDaddy.
- **Multi-tenant `.env` file support** via `-e` / `--env` / `--env-file`.

---

## How Cross-Platform Certbot Support Works

Because EFF Certbot discontinued native Windows support in February 2024, this tool supports **two seamless ACME backends** (`--backend auto`, the default):

| Platform | Default (`--backend auto`) | Details |
| :--- | :--- | :--- |
| **macOS & Linux** | **Certbot CLI** (if installed) -> fallback to **EFF `acme`** | Runs `certbot certonly --manual --preferred-challenges dns` with the built-in Python GoDaddy DNS-01 auth/cleanup hook (`zs-certbot-godaddy-hook`). No `sudo` required (stores state in `./certs/certbot`). |
| **Windows** | **Pure-Python EFF `acme`** | Uses the official EFF Certbot `acme` Python library + `cryptography` + the exact same GoDaddy DNS-01 API client — runs natively in `cmd.exe` / PowerShell with **zero WSL or Docker required**. |

You can explicitly choose `--backend certbot` (macOS/Linux) or `--backend acme` (Windows/macOS/Linux) at any time.

---

## Installation

Requires **Python 3.10+**.

### Windows (PowerShell or CMD)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

### macOS & Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
# Install with optional Certbot CLI support:
pip install -e ".[certbot]"
# Or pure-Python ACME only (lighter):
pip install -e .
```

Verify your environment:
```bash
zs-certbot doctor
```

---

## Configuration

Copy `.env.example` to `.env` and fill in your credentials (or pass them via environment variables / CLI flags):

```bash
cp .env.example .env
```

To use a custom `.env` file (for example, per-tenant `.env` files), pass `-e`, `--env`, or `--env-file` either before or after the subcommand:

```bash
zs-certbot -e .env.tenant1 doctor
zs-certbot sync --env "./envs/prod.env"
```

### 1. GoDaddy API Credentials
Create a Production API Key and Secret at [GoDaddy Developer Portal](https://developer.godaddy.com/keys):
- `GODADDY_API_KEY`
- `GODADDY_API_SECRET`
- Optional: `GODADDY_ROOT_DOMAIN` (override root zone for nested wildcards like `*.corp.example.com`)
- Optional: `GODADDY_SYNC_DNS=true` and `GODADDY_CNAME_TTL=600`

### 2. Zscaler ZPA Credentials

#### Option A: Zscaler OneAPI (Recommended — ZIdentity OAuth 2.0)
- `ZSCALER_AUTH_MODE=oneapi`
- `ZSCALER_CLIENT_ID`
- `ZSCALER_CLIENT_SECRET`
- `ZSCALER_VANITY_DOMAIN` (e.g. `mycompany` for `mycompany.zslogin.net`)
- `ZSCALER_CLOUD=production` (`production`, `beta`, `gov`, `govus`, `zspreview`)
- `ZPA_CUSTOMER_ID`

#### Option B: Legacy ZPA API
- `ZSCALER_AUTH_MODE=legacy`
- `ZPA_CLIENT_ID`
- `ZPA_CLIENT_SECRET`
- `ZPA_CLOUD=PRODUCTION` (`PRODUCTION`, `BETA`, `GOV`, `GOVUS`, `PREVIEW`, `ZPATWO`)
- `ZPA_CUSTOMER_ID`

---

## Usage

### 1. Inspect existing ZPA certificates, Browser Access apps, User Portals, and PRA Portals
```bash
zs-certbot list-zpa -e .env
```

### 2. Safe dry-run with Let's Encrypt Staging (recommended first test)
```bash
zs-certbot sync -e .env --domain example.com --email admin@example.com --staging --dry-run
```

### 3. Full production sync (issue wildcard cert + upload to ZPA + update portals)
```bash
zs-certbot sync -e .env --domain example.com --email admin@example.com
# Include automatic GoDaddy CNAME sync for bound portals:
zs-certbot sync -e .env --sync-dns
```

Common flags:
- `-e` / `--env` / `--env-file <PATH>` — load credentials and defaults from a custom `.env` file.
- `--include-apex` — include both `*.example.com` and `example.com` in the certificate.
- `--sync-dns` — after uploading/rebinding, extract all Browser Access apps, User Portals, and PRA Portals using the certificate and create/update their GoDaddy CNAME records to match Zscaler's provided CNAME.
- `--cname-ttl 600` — TTL in seconds for synced GoDaddy CNAME records (default: `600`).
- `--ba-app-names "App1,app2.example.com"` — restrict Browser Access app updates to specific segments/domains.
- `--user-portal-names "web.example.com"` — restrict User Portal updates to specific portals.
- `--pra-portal-names "PRA-Portal-1"` — restrict PRA Portal updates to specific portals.
- `--skip-browser-access` / `--skip-user-portals` / `--skip-pra-portals` — exclude specific portal types.
- `--delete-old-certs` — automatically delete replaced ZPA certificates once no longer referenced by any portal/app.
- `--cert-name "my-wildcard-cert"` — custom certificate name in ZPA.
- `--dry-run` — preview ZPA and GoDaddy CNAME changes without making modifications.

### 4. Request certificate only (no Zscaler upload)
```bash
zs-certbot request -e .env --domain example.com --email admin@example.com
```

### 5. Deploy an already-issued local certificate to Zscaler ZPA
```bash
zs-certbot deploy -e .env --domain example.com
# Deploy and also sync GoDaddy CNAME records:
zs-certbot deploy -e .env --domain example.com --sync-dns
# Or specify certificate paths explicitly:
zs-certbot deploy -e .env --privkey ./certs/live/example.com/privkey.pem --fullchain ./certs/live/example.com/fullchain.pem
```

### 6. Sync GoDaddy CNAME records for ZPA portals (standalone)
```bash
# Preview CNAME changes for all custom-CNAME portals in your DNS zone (including nested subdomains like app1.corp.example.com):
zs-certbot sync-dns -e .env --dry-run

# Apply CNAME changes for your zone:
zs-certbot sync-dns -e .env

# Sync only portals bound to a specific ZPA certificate ID or name:
zs-certbot sync-dns -e .env --cert-id 217246660303022046
zs-certbot sync-dns -e .env --cert-name wildcard-example-com-20261204

# Or sync every custom-CNAME portal in the tenant:
zs-certbot sync-dns -e .env --all-portals
```

> **TLS Wildcard Note (RFC 6125):** A wildcard certificate for `*.example.com` covers single-level hostnames (e.g., `web.example.com`, `pra.example.com`), not multi-level hostnames like `app1.corp.example.com`. While `sync-dns` will sync GoDaddy CNAMEs for all subdomains in your zone (including `app1.corp`), you should issue a `*.corp.example.com` certificate (`--domain corp.example.com`) for multi-level hostnames.

You can also invoke via `python -m zs_certbot ...` on any OS.

---

## Running Tests

```bash
pip install -e ".[dev]"
pytest
```

---

## License

This project is licensed under the **Apache License 2.0** — see the [LICENSE](LICENSE) file for details.

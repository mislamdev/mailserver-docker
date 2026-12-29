# Mail Server Docker — Production Mail Control Panel, API & Webmail Stack

A lightweight, production-ready, hosting-grade email platform built around [`docker-mailserver`](https://github.com/docker-mailserver/docker-mailserver) (Postfix + Dovecot 2.4 + Rspamd + Valkey + Fail2ban), wrapped with a **pure-Go REST Control API + Embedded Web Admin Panel** and **Roundcube Webmail**—designed for direct browser management, mobile/external app integrations, and **1Panel / Standalone VPS** deployments.

- **Embedded Web Admin Panel + REST API:** Browse and manage everything visually at `/` (with **Username/Password login**, **RFC 6238 TOTP 2FA**, and a **`mc_live_...` Special Token Generator**), while mobile apps and external Web Terminals call `/api/v1/*` and `/api/v1/openapi.yaml`.
- **Zero SQL Database for Mail:** 100% file-based DMS configs hot-reloaded in ~2 seconds via `changedetector`, plus a tiny embedded SQLite DB inside the Go binary for domain metadata, admin users/2FA, scoped API tokens, and audit logs.
- **Ultra-Lightweight:** Single ~17 MB Go static binary (`CGO_ENABLED=0`, ~15–25 MB RAM at idle), Roundcube on SQLite, and least-privilege `docker-socket-proxy` on an internal-only Docker network.
- **Zero Obstruction to DMS:** Never forks or patches upstream `docker-mailserver`.

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| [`ARCHITECTURE_PLAN.md`](./ARCHITECTURE_PLAN.md) | Complete system design, security model, feature matrix, and 8-phase roadmap |
| [`PROJECT_TASKS.md`](./PROJECT_TASKS.md) | Resumable 34-task tracker with status dashboard, decision log, and resume protocol |
| [`PROJECT_STRUCTURE.md`](./PROJECT_STRUCTURE.md) | Deep-dive analysis of upstream `docker-mailserver` internals |
| [`1PANEL_DEPLOYMENT_GUIDE.md`](./1PANEL_DEPLOYMENT_GUIDE.md) | Step-by-step VPS deployment with **1Panel OpenResty** & automatic SSL cert mapping |
| [`DEPLOYMENT_GUIDE.md`](./DEPLOYMENT_GUIDE.md) | General VPS deployment, firewall rules, Web Terminal examples, and maintenance |
| [`api/openapi/openapi.yaml`](./api/openapi/openapi.yaml) | Full **OpenAPI 3.1** specification (33 endpoints) for Web Terminal integration |

---

## System Architecture

```mermaid
flowchart LR
    subgraph Clients["Clients & Web Terminal"]
        WT["Web Terminal / Admin UI"]
        Browser["Webmail Users (Browser)"]
        MUA["Mail Clients\n(Outlook • Apple Mail • Thunderbird)"]
    end

    subgraph Proxy["Reverse Proxy (1Panel OpenResty / Caddy / Nginx)"]
        RP["HTTPS + Auto TLS\napi.* • webmail.* • autoconfig.*\nautodiscover.* • mta-sts.*"]
    end

    subgraph Stack["Docker Stack (mail-internal & mail-control)"]
        API["Mail Control Panel & API (Go)\nEmbedded Web UI (/) + REST (/api/v1)\nTOTP 2FA • Special Tokens • SSE Logs • SQLite"]
        SP["Docker Socket Proxy\nInternal-Only (CONTAINERS+EXEC)"]
        DMS["docker-mailserver (DMS)\nPostfix • Dovecot 2.4 • Rspamd\nValkey • Fail2ban • Changedetector"]
        RC["Roundcube Webmail\n127.0.0.1:8081\nIMAP • SMTP • ManageSieve • Password"]
    end

    WT --> RP
    Browser --> RP
    MUA -->|"SMTP 25/465/587\nIMAP 143/993"| DMS
    MUA -->|"Autoconfig / Autodiscover"| RP

    RP --> API
    RP --> RC

    API -->|"Atomic Locked Config R/W\n(/tmp/docker-mailserver)"| DMS
    API -->|"Scoped Parameterized Exec"| SP
    SP --> DMS
    RC -->|"IMAP 143 • SMTP 587\nManageSieve 4190"| DMS
    RC -->|"Password Plugin (PATCH)"| API
```

### Multi-Domain Onboarding Flow

```mermaid
sequenceDiagram
    participant UI as Web Terminal / Admin
    participant API as Mail Control API
    participant DMS as docker-mailserver
    participant DNS as Public DNS

    UI->>API: POST /api/v1/domains (clientdomain.com)
    API->>DMS: setup config dkim domain clientdomain.com
    DMS-->>API: Writes rspamd/dkim/clientdomain.com-mail.public.txt
    UI->>API: GET /api/v1/domains/clientdomain.com/dns
    API-->>UI: Copy-ready A, MX, PTR, SPF, DKIM, DMARC, MTA-STS, TLS-RPT
    UI->>DNS: User adds DNS records
    UI->>API: POST /api/v1/domains/clientdomain.com/dns/verify
    API->>DNS: Live MX / TXT / A / PTR lookups
    API-->>UI: PASS / WARN / MISSING / MISMATCH report + fix hints
```

---

## Hosting-Grade Features

- **Embedded Web Admin Panel & Auth:** Built-in browser UI at `/` with **Username/Password login** (PBKDF2-HMAC-SHA256), **RFC 6238 TOTP 2FA** (Google Authenticator / Authy / 1Password), and a **Special API Token Generator (`mc_live_...`)** with RBAC (`superadmin`, `domain_admin`, `mailbox_user`) for mobile apps & external integrations.
- **Multi-Domain Management:** Add/update/delete unlimited mail domains with per-domain limits (`max_mailboxes`, `max_aliases`, `default_quota`) and safe delete protection (`409 Conflict` unless `?force=true`).
- **DNS Generator & Live Verifier:** Generates exact **A/AAAA, MX, PTR, SPF, DKIM (RSA 2048/4096 & Ed25519), DMARC, MTA-STS, TLS-RPT, Autoconfig, and Autodiscover** records, plus live DNS verification and zero-downtime DKIM key rotation.
- **Email Accounts & Quotas:** Mailbox CRUD, SHA512-CRYPT password updates, live storage usage (`doveadm quota get`), quota limits, Trash/Junk expunge, and send/receive suspension (`restrict-access`).
- **Forwarders, Aliases & Routing:** Single & multi-recipient forwarders, domain catch-all (preserving real mailboxes), PCRE regex aliases, authorized Send-As (`postfix-senders.cf` with spoof protection), and external SMTP relays (Amazon SES, SendGrid, Mailgun).
- **Auto-Responder (Vacation / Out-of-Office) & Sieve Filters:** Date-scheduled vacation replies, **Forward + Keep Local Copy** (`redirect :copy`), custom per-mailbox Sieve scripts, and global `before`/`after` rules—pre-validated with `sievec` before activation.
- **Collaboration:** Shared mailboxes with granular IMAP ACLs (`lookup`, `read`, `write-seen`, etc.) and Dovecot Master Accounts.
- **Webmail (Roundcube):** Pre-configured with `managesieve` (vacation/filters), `markasjunk` (trains Rspamd), `archive`, `zipdownload`, API-backed `password` plugin, and Web Terminal SSO launch URLs.
- **Mail Client Auto-Setup:** Built-in Mozilla `autoconfig.xml`, Microsoft `autodiscover.xml`, Apple Mail `.mobileconfig` download, and RFC 8461 `/.well-known/mta-sts.txt`.
- **Operations & Security:** Postfix mail queue (`postqueue -j`, flush, delete), Fail2ban ban/unban/ignore, `pflogsumm` traffic stats, live filtered SSE mail log streaming, RBAC (`superadmin`, `domain_admin`, `mailbox_user`), rate limiting, and SQLite audit logs.

---

## Repository Layout

```text
Mail-Server-Docker/
├── README.md                     # Project overview & all-platform setup guide
├── ARCHITECTURE_PLAN.md          # Detailed system architecture & roadmap
├── PROJECT_TASKS.md              # Resumable 8-phase task tracker (33/34 complete)
├── PROJECT_STRUCTURE.md          # Analysis of upstream docker-mailserver
├── 1PANEL_DEPLOYMENT_GUIDE.md    # Step-by-step 1Panel VPS deployment guide
├── DEPLOYMENT_GUIDE.md           # General VPS & Web Terminal integration guide
├── api/                          # Lightweight Go Mail Control API Wrapper
│   ├── Dockerfile                # Multi-stage Alpine static binary (non-root)
│   ├── cmd/server/main.go        # Entrypoint with graceful shutdown
│   ├── openapi/openapi.yaml      # OpenAPI 3.1 contract (33 endpoints)
│   ├── internal/
│   │   ├── auth/                 # PBKDF2 passwords, RFC 6238 TOTP 2FA, JWT, API Keys, RBAC, Audit
│   │   ├── autoconfig/           # Mozilla, Microsoft, Apple & MTA-STS generators
│   │   ├── config/               # Environment configuration loader
│   │   ├── dms/                  # Atomic locked config R/W, validators & Docker exec bridge
│   │   ├── dns/                  # DKIM parser, DNS record generator & live verifier
│   │   ├── handlers/             # REST + SSE + Auth HTTP handlers & unit tests
│   │   ├── sieve/                # Vacation auto-responder & Sieve builder/parser
│   │   ├── store/                # Pure-Go SQLite store (WAL mode + migrations)
│   │   └── webui/                # Embedded Web Admin Panel (//go:embed HTML/CSS/JS)
│   └── tests/                    # End-to-end hosting lifecycle integration test
└── deploy/                       # Production & local Docker Compose deployment
    ├── compose.yaml              # Standalone / Caddy stack (DMS + Socket Proxy + Roundcube + API)
    ├── compose.1panel.yaml       # 1Panel network overlay (attaches to existing `1panel-network`)
    ├── .env.example              # Complete environment template
    ├── 1panel/README.md          # 1Panel OpenResty & SSL push quick reference
    ├── caddy/Caddyfile           # Optional standalone Caddy reverse proxy
    ├── roundcube/config.inc.php  # Roundcube plugins (managesieve, markasjunk, password)
    └── scripts/                  # bootstrap.sh, smoke-test.sh, backup.sh, restore.sh
```

---

## Setup & Deployment Guides (All Platforms)

### 1. Linux VPS with 1Panel (Recommended Production)
1Panel manages OpenResty reverse proxies and Let's Encrypt SSL renewals automatically.
1. In **1Panel → Websites → Certificates**, issue SSL for `mail.yourdomain.com` and enable **Push Certificate to Local Directory** → `/opt/1panel/ssl/mailserver`.
2. Copy `deploy/.env.example` to `deploy/.env`, uncomment `COMPOSE_FILE=compose.yaml:compose.1panel.yaml` (attaches to `1panel-network` while keeping `dms-socket-proxy` isolated), and set `DMS_SSL_TYPE=manual`, `SSL_CERT_DIR=/opt/1panel/ssl/mailserver`, `DMS_FQDN`, `SERVER_PUBLIC_IP`, `API_ADMIN_PASSWORD`, and secrets.
3. Open firewall ports `25, 143, 465, 587, 993` in **1Panel → System → Firewall**.
4. Bootstrap the first `postmaster@` account, start the stack, and verify:
   ```bash
   cd deploy
   ./scripts/bootstrap.sh
   ./scripts/smoke-test.sh
   ```
5. Create 1Panel Reverse Proxy websites for `webmail.yourdomain.com` (`http://mail-roundcube:80`) and `api.mail.yourdomain.com` (`http://mail-control-api:8080`).
6. Open `https://api.mail.yourdomain.com/`, sign in with your username/password, enable **TOTP 2FA**, and generate **`mc_live_...`** tokens for mobile apps or external integrations.

> Full walkthrough: [`1PANEL_DEPLOYMENT_GUIDE.md`](./1PANEL_DEPLOYMENT_GUIDE.md)

---

### 2. Standalone Linux VPS (Ubuntu / Debian / Rocky / AlmaLinux)
For a clean Linux VPS **without** 1Panel, use the built-in `--profile caddy` reverse proxy for automatic HTTPS:
```bash
cd deploy
cp .env.example .env
# Edit .env: set DMS_FQDN, domains, SERVER_PUBLIC_IP, SSL paths, and secrets
docker compose --profile caddy up -d --build
./scripts/smoke-test.sh
```
Open ports `25, 80, 143, 443, 465, 587, 993` in `ufw` or `firewalld`:
```bash
sudo ufw allow 25,80,143,443,465,587,993/tcp
```

> Full walkthrough: [`DEPLOYMENT_GUIDE.md`](./DEPLOYMENT_GUIDE.md)

---

### 3. Cloud VPS Providers (AWS EC2, DigitalOcean, Hetzner, Vultr, Linode, Contabo)
- **Port 25 Outbound Restriction:** AWS EC2, GCP, Azure, and some new DigitalOcean/Vultr accounts block outbound TCP port 25 by default.
  - Option A: Request a Port 25 unblock ticket from your provider and configure **Reverse DNS (PTR)** to match `DMS_FQDN`.
  - Option B: Keep Port 25 blocked and route outbound mail via Amazon SES, SendGrid, Postmark, or Mailgun using the built-in relay endpoint:
    ```bash
    curl -X POST https://api.mail.yourdomain.com/api/v1/relays \
      -H "X-API-Key: $API_ADMIN_KEY" \
      -H "Content-Type: application/json" \
      -d '{"domain":"yourdomain.com","host":"email-smtp.us-east-1.amazonaws.com","port":587,"username":"AKIA...","password":"..."}'
    ```

---

### 4. macOS (Apple Silicon & Intel — Local Development & Testing)
Requires **Go 1.24+** and **Docker Desktop** (or OrbStack / Colima).
```bash
# Run full unit + E2E integration test suite with race detector (no Docker daemon needed)
cd api
go test -v -race -count=1 ./...

# Start full local stack (requires Docker Desktop / OrbStack running)
cd ../deploy
cp .env.example .env
# Set DMS_SSL_TYPE=none in deploy/.env for local testing without TLS certs
docker compose up -d --build
./scripts/smoke-test.sh
```
Access locally:
- **Embedded Web Admin Panel:** `http://127.0.0.1:8080/`
- **REST API (for mobile apps / Web Terminal):** `http://127.0.0.1:8080/api/v1` (OpenAPI spec at `/api/v1/openapi.yaml`)
- **Roundcube Webmail:** `http://127.0.0.1:8081`

---

### 5. Windows (WSL2 + Docker Desktop — Local Development & Testing)
1. Install **WSL2 (Ubuntu)** and **Docker Desktop** with WSL2 backend enabled.
2. Clone the repository inside your WSL2 filesystem (e.g., `~/Mail-Server-Docker`, not `/mnt/c/` for fast I/O and proper Linux file permissions).
3. Inside the WSL2 Ubuntu terminal:
   ```bash
   cd ~/Mail-Server-Docker/api
   go test -v -race ./...

   cd ../deploy
   cp .env.example .env
   # Set DMS_SSL_TYPE=none for local dev
   docker compose up -d --build
   ./scripts/smoke-test.sh
   ```

---

## Terminal / API Response Previews

### Live DNS Verification Output (`POST /api/v1/domains/acme.test/dns/verify`)
```json
{
  "domain": "acme.test",
  "overall_status": "PASS",
  "checked_at": "2026-12-29T00:48:00Z",
  "results": [
    { "purpose": "Mail Server Host", "type": "A",   "host": "mail.acme.test",            "status": "PASS" },
    { "purpose": "MX",               "type": "MX",  "host": "acme.test",                 "status": "PASS" },
    { "purpose": "SPF",              "type": "TXT", "host": "acme.test",                 "status": "PASS" },
    { "purpose": "DKIM",             "type": "TXT", "host": "mail._domainkey.acme.test", "status": "PASS" },
    { "purpose": "DMARC",            "type": "TXT", "host": "_dmarc.acme.test",          "status": "PASS" },
    { "purpose": "PTR (Reverse DNS)","type": "PTR", "host": "203.0.113.50",              "status": "PASS" }
  ]
}
```

### Live Smoke Test Preview (`./deploy/scripts/smoke-test.sh`)
```text
==> 1. Checking docker-mailserver healthcheck...
==> 2. Checking Mail Control API /api/v1/health...
==> 3. Checking authenticated /api/v1/system/status...
==> 4. Checking Roundcube HTTP response...
HTTP/1.1 200 OK
==> 5. Checking MTA-STS & Mozilla Autoconfig endpoints...
ALL LIVE SMOKE CHECKS PASSED.
```

> **Screenshots:** Because this repository provides the backend Mail Control API and Docker stack, live UI screenshots depend on your deployed Roundcube theme and Web Terminal frontend. Once deployed on your VPS, you can optionally store screenshots under `docs/screenshots/` and embed them here.

---

## Project Plan & Roadmap Status

Tracked in [`PROJECT_TASKS.md`](./PROJECT_TASKS.md) (`33 / 34` tasks complete):

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 0** | Architecture Sign-Off, 1Panel Strategy & OpenAPI 3.1 Spec | Completed (`3/3`) |
| **Phase 1** | Unified Docker Compose Stack (DMS + Socket Proxy + Roundcube + Proxy) | `4/5` *(live smoke test ready)* |
| **Phase 2** | Core Go API, SQLite Store, RBAC/JWT/Audit & Atomic DMS Bridge | Completed (`5/5`) |
| **Phase 3** | Domains CRUD, DKIM Generate/Rotate, DNS Generator/Verifier & Autoconfig | Completed (`5/5`) |
| **Phase 4** | Mailboxes, Quotas, Expunge, Restrictions, Aliases, Catch-All & Relays | Completed (`5/5`) |
| **Phase 5** | Vacation Auto-Responder, Sieve Filters, Shared Mailboxes & Masters | Completed (`4/4`) |
| **Phase 6** | Roundcube Password/SSO, Postfix Queue, Fail2ban & SSE Log Streaming | Completed (`4/4`) |
| **Phase 7** | E2E Lifecycle Tests, Backup/Restore Scripts & Production Guides | Completed (`3/3`) |

---

## Backup, Restore & Testing

```bash
# Run all Go unit & end-to-end tests with race detector
cd api && go test -v -race -count=1 ./...

# Create timestamped backup (DMS configs, mailboxes, state, Roundcube & API SQLite DBs)
./deploy/scripts/backup.sh

# Restore from backup archive
./deploy/scripts/restore.sh ./deploy/backups/mailserver-backup-YYYYMMDDTHHMMSSZ.tar.gz
```

## License

MIT — built on top of [`docker-mailserver`](https://github.com/docker-mailserver/docker-mailserver) (MIT).

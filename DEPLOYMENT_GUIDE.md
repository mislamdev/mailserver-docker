# Production Deployment & Web Terminal Integration Guide

This guide covers deploying the complete **Docker Mailserver + Mail Control API + Roundcube Webmail** stack on a Linux VPS (with **1Panel OpenResty** or optional **Caddy**), configuring DNS, and integrating with your Web Terminal.

---

## 1. Prerequisites & Firewall Ports

- Linux VPS (Debian/Ubuntu recommended) with Docker Engine + Docker Compose v2.
- Minimum **2 GB RAM** (4 GB+ if enabling ClamAV).
- Ensure your VPS provider allows outbound/inbound **Port 25** and supports setting a **PTR (Reverse DNS)** record matching `DMS_FQDN`.

### Required Host Firewall Ports
| Port | Protocol | Purpose | Exposure |
| :--- | :--- | :--- | :--- |
| **25** | TCP | SMTP (Server-to-Server, STARTTLS) | Public |
| **465** | TCP | SMTPS (Implicit TLS submission) | Public |
| **587** | TCP | SMTP Submission (STARTTLS) | Public |
| **143** | TCP | IMAP (STARTTLS) | Public |
| **993** | TCP | IMAPS (Implicit TLS) | Public |
| **80 / 443** | TCP | HTTPS Reverse Proxy (1Panel OpenResty or Caddy) | Public |
| **8080 / 8081** | TCP | Mail Control API & Roundcube | **127.0.0.1 only** (never public) |

---

## 2. Quick Deployment (1Panel Recommended)

### Step 1: Configure Environment
```bash
cd deploy
cp .env.example .env
```
Edit `deploy/.env` and set:
- `DMS_FQDN=mail.yourdomain.com`
- `PRIMARY_DOMAIN=yourdomain.com`
- `SERVER_PUBLIC_IP=<your-vps-ipv4>`
- `SSL_CERT_DIR=/opt/1panel/ssl/mailserver` (see [`deploy/1panel/README.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/deploy/1panel/README.md))
- Generate strong secrets:
  - `ROUNDCUBE_DES_KEY=$(openssl rand -base64 18)`
  - `API_ADMIN_KEY=$(openssl rand -hex 32)`
  - `API_JWT_SECRET=$(openssl rand -hex 32)`

### Step 2: Configure 1Panel SSL & Reverse Proxy
Follow [`deploy/1panel/README.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/deploy/1panel/README.md) to:
1. Push your 1Panel Let's Encrypt certificate (`fullchain.pem` & `privkey.pem`) to `SSL_CERT_DIR`.
2. Proxy `webmail.yourdomain.com` → `http://127.0.0.1:8081`.
3. Proxy `api.mail.yourdomain.com`, `autoconfig.*`, `autodiscover.*`, `mta-sts.*` → `http://127.0.0.1:8080` (with SSE `proxy_buffering off;` on `/api/v1/system/logs/stream`).

*(Standalone non-1Panel VPS? Skip 1Panel and run `docker compose --profile caddy up -d` instead.)*

### Step 3: Build & Start Stack
```bash
docker compose up -d --build
```

### Step 4: Verify Stack Health
```bash
./scripts/smoke-test.sh
```

---

## 3. Web Terminal Integration Examples

All API endpoints are documented in [`api/openapi/openapi.yaml`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/api/openapi/openapi.yaml) and served live at `GET /api/v1/openapi.yaml`.

### Authenticate
Include either:
- `X-API-Key: <API_ADMIN_KEY>` (or a domain-scoped key from SQLite)
- `Authorization: Bearer <HS256_JWT>`

### A. Onboard a New Domain & Fetch Required DNS Records
```bash
# 1. Create domain (automatically generates 2048-bit RSA DKIM key in DMS Rspamd)
curl -X POST https://api.mail.yourdomain.com/api/v1/domains \
  -H "X-API-Key: $API_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"clientdomain.com","max_mailboxes":25,"default_quota":"2G"}'

# 2. Fetch exact DNS records (A, MX, PTR, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, Autoconfig)
curl https://api.mail.yourdomain.com/api/v1/domains/clientdomain.com/dns \
  -H "X-API-Key: $API_ADMIN_KEY"

# 3. Verify live DNS propagation after user adds records
curl -X POST https://api.mail.yourdomain.com/api/v1/domains/clientdomain.com/dns/verify \
  -H "X-API-Key: $API_ADMIN_KEY"
```

### B. Manage Mailboxes, Forwarders, Catch-All & Vacation Auto-Responder
```bash
# Create mailbox
curl -X POST https://api.mail.yourdomain.com/api/v1/mailboxes \
  -H "X-API-Key: $API_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email":"hello@clientdomain.com","password":"StrongPassword123!","quota":"5G"}'

# Add multi-recipient forwarder / alias
curl -X POST https://api.mail.yourdomain.com/api/v1/aliases \
  -H "X-API-Key: $API_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source":"sales@clientdomain.com","destinations":["hello@clientdomain.com","backup@gmail.com"]}'

# Enable Out-of-Office auto-responder (+ optional forward with keep-copy)
curl -X PUT https://api.mail.yourdomain.com/api/v1/mailboxes/hello@clientdomain.com/autoresponder \
  -H "X-API-Key: $API_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"subject":"Out of Office","body":"Back on Monday.","days":2,"start_date":"2026-12-29","end_date":"2027-01-04","forward_to":"team@clientdomain.com","keep_copy":true}'

# Launch Roundcube Webmail from Web Terminal
curl -X POST https://api.mail.yourdomain.com/api/v1/webmail/sso-token \
  -H "X-API-Key: $API_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"email":"hello@clientdomain.com"}'
```

### C. Live Filtered Mail Logs in Web Terminal (SSE)
```javascript
// Stream live mail logs filtered by domain or service (e.g. postfix, dovecot, rspamd)
const url = "https://api.mail.yourdomain.com/api/v1/system/logs/stream?query=clientdomain.com&lines=50";
const resp = await fetch(url, { headers: { "X-API-Key": API_KEY } });
const reader = resp.body.getReader();
const decoder = new TextDecoder();
while (true) {
  const { value, done } = await reader.read();
  if (done) break;
  console.log(decoder.decode(value));
}
```

---

## 4. Backup, Restore & Maintenance

- **Automated Daily Backup (cron):**
  ```cron
  0 3 * * * /path/to/Mail-Server-Docker/deploy/scripts/backup.sh >> /var/log/mail-backup.log 2>&1
  ```
- **Restore from Archive:**
  ```bash
  ./deploy/scripts/restore.sh ./deploy/backups/mailserver-backup-YYYYMMDDTHHMMSSZ.tar.gz
  ```
- **Zero-Downtime Updates:**
  ```bash
  cd deploy
  docker compose pull mailserver roundcube docker-socket-proxy
  docker compose up -d --build
  ```

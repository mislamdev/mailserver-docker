# 1Panel VPS Deployment & Multi-Domain Management Guide

This step-by-step guide explains how to deploy the **Docker Mailserver + Mail Control API + Roundcube Webmail** stack on a Linux VPS running **1Panel**, map 1Panel-managed SSL certificates directly into `docker-mailserver`, configure 1Panel OpenResty reverse proxies, and manage multiple mail domains.

---

## Architecture on a 1Panel VPS

- **Shared `1panel-network` (`compose.1panel.yaml`):** Attaches `mailserver`, `mail-roundcube`, and `mail-control-api` directly to 1Panel's existing `1panel-network` so **1Panel OpenResty** and any other 1Panel apps can connect directly by container name (`http://mail-control-api:8080`, `http://mail-roundcube:80`, `mailserver:587`).
- **1Panel OpenResty (Nginx)** owns ports `80` and `443` and handles HTTPS + automatic Let's Encrypt renewals.
- **`mailserver` (`docker-mailserver`)** binds mail ports `25`, `143`, `465`, `587`, `993` directly and reads the SSL certificate pushed by 1Panel (auto-reloading Postfix & Dovecot whenever 1Panel renews it).
- **`dms-socket-proxy`** stays strictly isolated on the private `mail-control` (`internal: true`) network — never attached to `1panel-network`.
- *(On standalone VPS without 1Panel, omit `compose.1panel.yaml` and run `docker compose --profile caddy up -d` using the normal self-managed `mail-internal` network.)*

---

## Step 1: VPS Prerequisites, Firewall & Reverse DNS (PTR)

1. Ensure your VPS has:
   - **1Panel** installed (includes Docker Engine, Docker Compose v2, and OpenResty).
   - At least **2 GB RAM** (4 GB+ if you later enable ClamAV).
   - Outbound & inbound **TCP port 25** unblocked by your VPS provider.
2. Set **Reverse DNS (PTR)** in your VPS provider's network panel:
   - Point your VPS public IPv4 (and IPv6 if used) to your primary mail FQDN, e.g. `mail.yourdomain.com`.
3. Open required ports in **1Panel → System → Firewall** (and your cloud security group):

| Port | Protocol | Service | Exposure |
| :--- | :--- | :--- | :--- |
| `25` | TCP | SMTP (Server-to-Server, STARTTLS) | Public |
| `143` | TCP | IMAP (STARTTLS) | Public |
| `465` | TCP | SMTPS (Implicit TLS) | Public |
| `587` | TCP | SMTP Submission (STARTTLS) | Public |
| `993` | TCP | IMAPS (Implicit TLS) | Public |
| `80`, `443` | TCP | 1Panel OpenResty HTTPS | Public |
| `8080`, `8081` | TCP | API & Roundcube | **Do NOT open publicly** (`127.0.0.1` only) |

---

## Step 2: Issue & Push SSL Certificate in 1Panel

Because all hosted mail domains use your single mail server FQDN (`mail.yourdomain.com`) as their MX host, you only need **one** certificate for `mail.yourdomain.com` (or a wildcard `*.yourdomain.com`) for SMTP/IMAP TLS.

1. In **1Panel**, navigate to **Websites → Certificates**.
2. Create an ACME account (Let's Encrypt) if you haven't already, then click **Apply for Certificate**:
   - **Primary Domain:** `mail.yourdomain.com`
   - *(Optional)* Add SANs or use DNS-01 wildcard `*.yourdomain.com` to cover `webmail.`, `api.mail.`, `autoconfig.`, `autodiscover.`, and `mta-sts.`.
3. Enable **Auto Renew**.
4. Enable **Push Certificate to Local Directory** (Sync):
   - **Target Directory:** `/opt/1panel/ssl/mailserver`
   - This writes `fullchain.pem` and `privkey.pem` into `/opt/1panel/ssl/mailserver/` and automatically overwrites them on every renewal.
5. Verify on SSH that the certificate files exist:
   ```bash
   ls -la /opt/1panel/ssl/mailserver/
   # Expected: fullchain.pem, privkey.pem
   ```

---

## Step 3: Clone Project & Configure `deploy/.env`

SSH into your VPS:

```bash
mkdir -p /opt/mailserver
cd /opt/mailserver
# Clone your repository into /opt/mailserver (or copy the project files here)
cd /opt/mailserver/deploy
cp .env.example .env
```

Generate strong secrets:
```bash
echo "ROUNDCUBE_DES_KEY=$(openssl rand -base64 18)"
echo "API_ADMIN_KEY=$(openssl rand -hex 32)"
echo "API_JWT_SECRET=$(openssl rand -hex 32)"
```

Edit `/opt/mailserver/deploy/.env`:
```env
# Attach mailserver, roundcube, and api to 1Panel's existing network
COMPOSE_FILE=compose.yaml:compose.1panel.yaml
ONEPANEL_NETWORK=1panel-network

# Primary Mail Server Identity
DMS_FQDN=mail.yourdomain.com
PRIMARY_DOMAIN=yourdomain.com
API_DOMAIN=api.mail.yourdomain.com
WEBMAIL_DOMAIN=webmail.yourdomain.com
SERVER_PUBLIC_IP=<YOUR_VPS_PUBLIC_IP>
TZ=UTC

# 1Panel Mapped SSL Certificate
DMS_SSL_TYPE=manual
SSL_CERT_DIR=/opt/1panel/ssl/mailserver
DMS_SSL_CERT_PATH=/etc/dms/custom-certs/fullchain.pem
DMS_SSL_KEY_PATH=/etc/dms/custom-certs/privkey.pem
DMS_TLS_LEVEL=modern

# Localhost Bindings (for 1Panel OpenResty Reverse Proxy)
API_BIND_IP=127.0.0.1
API_PORT=8080
WEBMAIL_BIND_IP=127.0.0.1
WEBMAIL_PORT=8081

# Initial Web Admin Panel Login (seeded into SQLite on first boot)
API_ADMIN_USERNAME=admin
API_ADMIN_PASSWORD=<STRONG_PANEL_ADMIN_PASSWORD>

# Secrets (paste generated values above)
ROUNDCUBE_DES_KEY=<GENERATED_24_CHAR_KEY>
API_ADMIN_KEY=<GENERATED_ADMIN_API_KEY>
API_JWT_SECRET=<GENERATED_JWT_SECRET>
API_CORS_ORIGINS=https://your-web-terminal-domain.com
```

---

## Step 4: Bootstrap First Account, Start & Smoke-Test the Stack

`docker-mailserver` requires **at least one mail account** on first boot before Dovecot will start (otherwise it waits 120 seconds and exits). Run the bootstrap script once — it creates your initial `postmaster@` account if none exists and brings up the entire stack:

```bash
cd /opt/mailserver/deploy
./scripts/bootstrap.sh
```

*(Alternatively, if you already started `docker compose up -d`, run `docker exec mailserver setup email add postmaster@yourdomain.com 'StrongPass123!'` during the 120-second startup window.)*

Wait ~30 seconds for `docker-mailserver` to finish first-time initialization, then run the built-in smoke test:

```bash
./scripts/smoke-test.sh
```

Expected output:
```text
==> 1. Checking docker-mailserver healthcheck...
==> 2. Checking Mail Control API /api/v1/health...
==> 3. Checking authenticated /api/v1/system/status...
==> 4. Checking Roundcube HTTP response...
==> 5. Checking MTA-STS & Mozilla Autoconfig endpoints...
ALL LIVE SMOKE CHECKS PASSED.
```

You can now inspect container health, CPU, RAM, and logs in **1Panel → Containers** (`mailserver`, `dms-socket-proxy`, `mail-roundcube`, `mail-control-api`).

---

## Step 5: Configure 1Panel OpenResty Reverse Proxies

### 5.1 Roundcube Webmail (`webmail.yourdomain.com`)
1. Go to **1Panel → Websites → Create Website → Reverse Proxy**:
   - **Primary Domain:** `webmail.yourdomain.com`
   - **Proxy Address:** `http://mail-roundcube:80` *(over `1panel-network`, or `http://127.0.0.1:8081`)*
2. Open the newly created website → **HTTPS**:
   - Enable HTTPS and select your 1Panel certificate.
3. Open **Configuration → Config File** and add inside the `server { ... }` block (matches Roundcube's 25 MB upload limit):
   ```nginx
   client_max_body_size 30m;
   ```

### 5.2 Mail Control Panel & API (`api.mail.yourdomain.com`)
1. Go to **1Panel → Websites → Create Website → Reverse Proxy**:
   - **Primary Domain:** `api.mail.yourdomain.com`
   - **Proxy Address:** `http://mail-control-api:8080` *(over `1panel-network`, or `http://127.0.0.1:8080`)*
2. Enable **HTTPS** with your 1Panel certificate.
3. Open **Configuration → Config File** and add this `location` block inside `server { ... }` so live mail log streaming works smoothly without Nginx buffering:
   ```nginx
   location /api/v1/system/logs/stream {
       proxy_pass http://mail-control-api:8080;
       proxy_http_version 1.1;
       proxy_set_header Upgrade $http_upgrade;
       proxy_set_header Connection "upgrade";
       proxy_set_header Host $host;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_buffering off;
       proxy_cache off;
       proxy_read_timeout 3600s;
   }
   ```
4. Verify over HTTPS:
   ```bash
   curl https://api.mail.yourdomain.com/api/v1/health
   ```

### 5.3 Autoconfig, Autodiscover & MTA-STS (Optional — Recommended)
Create a Reverse Proxy website (or add these as domain aliases on the API proxy site) pointing to `http://127.0.0.1:8080` with HTTPS enabled:
- `autoconfig.yourdomain.com` → Mozilla Thunderbird / K-9 / FairEmail
- `autodiscover.yourdomain.com` → Microsoft Outlook
- `mta-sts.yourdomain.com` → RFC 8461 MTA-STS policy

---

## Step 6: Using the Embedded Web Admin Panel, 2FA & Special Tokens

`mail-control-api` includes a built-in **Web Admin Panel** served directly at the root URL (`https://api.mail.yourdomain.com/`) while keeping `/api/v1/*` available for mobile apps, billing systems, and external Web Terminals.

### 6.0 Sign In, Enable TOTP 2FA & Generate Special Tokens
1. Open **`https://api.mail.yourdomain.com/`** in your browser.
2. Sign in on the **Username & Password** tab using `API_ADMIN_USERNAME` (default `admin`) and `API_ADMIN_PASSWORD` from `deploy/.env`. *(You can also switch to the **API Key / JWT** tab to sign in with a token.)*
3. **Enable TOTP 2FA (Recommended):**
   - Go to **Access, 2FA & Tokens → Setup TOTP 2FA**.
   - Copy the **Secret** or `otpauth://` URI into Google Authenticator, Authy, 1Password, or Apple Passwords.
   - Enter the 6-digit code and click **Verify & Enable 2FA**. Future logins will automatically prompt for your 6-digit TOTP code.
4. **Generate Special API Tokens for Mobile Apps / External Apps:**
   - In **Access, 2FA & Tokens**, enter a token name (e.g., `ios-app` or `web-terminal`), pick a role (`superadmin` or `domain_admin` with optional allowed domains), and click **Generate Special Token**.
   - Copy the generated `mc_live_...` token (shown once) and pass it as `X-API-Key: mc_live_...` from your mobile app or external service. You can revoke any token at any time from the same table.
5. **Manage Everything Visually from the Panel:**
   - **Overview:** DMS health, live `supervisorctl` service states, domain/mailbox/alias counts, and today's delivered count.
   - **Domains & DNS:** Add/delete domains, copy exact DNS records (MX, SPF, DKIM, DMARC, PTR, MTA-STS, TLS-RPT, Autoconfig), run **Verify Live DNS**, and **Rotate DKIM Key**.
   - **Mailboxes:** Create/delete accounts, view live quota usage, update password/quota, launch **Roundcube Webmail** in 1 click, or jump straight to Auto-Reply settings.
   - **Forwarders & Routing:** Manage multi-recipient aliases/forwarders, domain Catch-All, and External SMTP Relays.
   - **Auto-Responder & Sieve:** Configure date-scheduled vacation replies and **Forward + Keep Local Copy**.
   - **Shared Mailboxes, Queue & Fail2ban, Live Logs & Audit:** Manage IMAP folder shares, Postfix queue, Fail2ban IP bans, real-time SSE `/var/log/mail/mail.log` streaming, and audit logs.

---

### Managing Domains & Email Services via REST API / CLI

You can also automate all operations from your Web Terminal, mobile app, or `curl` using your `mc_live_...` special token (or `API_ADMIN_KEY` / JWT):

Export your API details locally or in your Web Terminal:
```bash
export API_URL="https://api.mail.yourdomain.com/api/v1"
export API_KEY="<YOUR_API_ADMIN_KEY>"
```

### 6.1 Add a New Domain (Auto-Generates DKIM Key)
```bash
curl -X POST "${API_URL}/domains" \
  -H "X-API-Key: ${API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "clientdomain.com",
    "max_mailboxes": 25,
    "max_aliases": 50,
    "default_quota": "2G",
    "generate_dkim": true,
    "dkim_selector": "mail"
  }'
```

### 6.2 Fetch Required DNS Records for That Domain
```bash
curl "${API_URL}/domains/clientdomain.com/dns" \
  -H "X-API-Key: ${API_KEY}"
```
Add the returned **MX**, **SPF**, **DKIM**, **DMARC**, **MTA-STS**, **TLS-RPT**, and **Autoconfig/Autodiscover** records at the domain's DNS provider (Cloudflare, Namecheap, Route53, etc.).

### 6.3 Verify Live DNS Propagation
```bash
curl -X POST "${API_URL}/domains/clientdomain.com/dns/verify" \
  -H "X-API-Key: ${API_KEY}"
```
Each record returns `PASS`, `WARN`, `MISSING`, or `MISMATCH` with an exact fix hint.

### 6.4 Common Hosting Operations
| Task | Method & Endpoint | Example Body |
| :--- | :--- | :--- |
| **Create Mailbox** | `POST /mailboxes` | `{"email":"info@clientdomain.com","password":"StrongPassword123!","quota":"5G"}` |
| **Change Password** | `PATCH /mailboxes/{email}/password` | `{"password":"NewStrongPassword456!"}` |
| **Update Quota** | `PUT /mailboxes/{email}/quota` | `{"quota":"10G"}` |
| **Suspend Send/Receive** | `PUT /mailboxes/{email}/restrictions` | `{"send_blocked":true,"receive_blocked":false}` |
| **Add Forwarder / Alias** | `POST /aliases` | `{"source":"sales@clientdomain.com","destinations":["info@clientdomain.com","ext@gmail.com"]}` |
| **Set Catch-All** | `PUT /domains/{domain}/catchall` | `{"destination":"info@clientdomain.com"}` |
| **Auto-Responder (Vacation) + Keep-Copy Forward** | `PUT /mailboxes/{email}/autoresponder` | `{"enabled":true,"subject":"Out of Office","body":"Back Monday.","days":2,"start_date":"2026-12-29","end_date":"2027-01-05","forward_to":"team@clientdomain.com","keep_copy":true}` |
| **Share Mailbox (ACL)** | `POST /shares` | `{"owner":"info@clientdomain.com","mailbox":"INBOX","user":"staff@clientdomain.com","rights":["lookup","read","write-seen"]}` |
| **External SMTP Relay** | `POST /relays` | `{"domain":"clientdomain.com","host":"email-smtp.us-east-1.amazonaws.com","port":587,"username":"AKIA...","password":"..."}` |
| **Rotate DKIM Key** | `POST /domains/{domain}/dkim/rotate` | `{"selector":"mail2027","keytype":"rsa","keysize":2048}` |
| **View / Flush Mail Queue** | `GET /queue` / `POST /queue/flush` | — |
| **Fail2ban Ban / Unban** | `POST /fail2ban/ban` / `/unban` | `{"ip":"198.51.100.42"}` |
| **Live Filtered Logs (SSE)** | `GET /system/logs/stream?query=clientdomain.com` | — |
| **Webmail Launch URL** | `POST /webmail/sso-token` | `{"email":"info@clientdomain.com"}` |
| **Apple Mail Auto-Setup** | `GET /mailboxes/{email}/mobileconfig` | Downloads `.mobileconfig` |

### 6.5 Roundcube Webmail Access
Users from **any** managed domain log in at `https://webmail.yourdomain.com` with their full email address (`info@clientdomain.com`) and password. Built-in plugins allow users to:
- Change their own password (`Settings → Password`, backed by the Mail Control API)
- Manage vacation auto-responders & custom filters (`Settings → Filters` via ManageSieve)
- Mark messages as Spam/Not Spam (`markasjunk` → automatically trains Rspamd via Dovecot IMAPSieve)

---

## Step 7: Automated Backups & Maintenance in 1Panel

### Daily Backup Cronjob
1. Go to **1Panel → Cronjobs → Create Cronjob**:
   - **Type:** Shell Script
   - **Name:** `Mailserver Daily Backup`
   - **Schedule:** Daily at `03:00`
   - **Script:**
     ```bash
     /opt/mailserver/deploy/scripts/backup.sh
     ```
2. Backups are saved to `/opt/mailserver/deploy/backups/mailserver-backup-YYYYMMDDTHHMMSSZ.tar.gz` (with `chmod 600` and automatic 14-day retention pruning).

### Restore from Backup
```bash
/opt/mailserver/deploy/scripts/restore.sh /opt/mailserver/deploy/backups/mailserver-backup-YYYYMMDDTHHMMSSZ.tar.gz
```

### Zero-Downtime Image Updates
```bash
cd /opt/mailserver/deploy
docker compose pull mailserver roundcube docker-socket-proxy
docker compose up -d --build
```

---

## Step 8: Quick Troubleshooting

- **SSL Certificate Renewal Verification:** After 1Panel renews `/opt/1panel/ssl/mailserver/fullchain.pem`, check DMS logs (`docker logs --tail 50 mailserver`) — you should see `Manual certificates have changed - extracting certificates` followed by Postfix & Dovecot reload.
- **Outbound Mail Stuck in Deferred Queue:** Check `GET /api/v1/queue` or `docker exec mailserver postqueue -p`. If connections to port 25 time out, your VPS provider is blocking outbound port 25 (open a ticket with them or configure an SMTP relay via `POST /api/v1/relays`).
- **OpenAPI Spec Reference:** Download the full machine-readable schema at `https://api.mail.yourdomain.com/api/v1/openapi.yaml` (or [`api/openapi/openapi.yaml`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/api/openapi/openapi.yaml)).

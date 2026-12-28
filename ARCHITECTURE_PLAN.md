# Mail Server Wrapper API & Webmail Integration — Architecture & Implementation Plan

- **Workspace:** `/Users/mislam/Projects/Aziz Vai Projects/Mail-Server-Docker`
- **Core Engine:** [`docker-mailserver`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/docker-mailserver) (v18.1.1+, Debian 13-slim, Postfix + Dovecot 2.4 + Rspamd + Valkey)
- **Related Files:** [`PROJECT_STRUCTURE.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/PROJECT_STRUCTURE.md) | [`PROJECT_TASKS.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/PROJECT_TASKS.md)
- **Status:** Phase 0 Complete — Ready for Phase 1 Implementation

---

## 1. Goals & Design Principles

We are building a **production-ready, lightweight Mail Control API (Wrapper)** and **Webmail stack** around `docker-mailserver` (DMS) so an external **Web Terminal / Admin Panel** can manage everything a hosting-grade email platform offers—without modifying or obstructing DMS's upstream image.

### Core Principles
1. **Zero Obstruction to DMS:** Never fork or patch `docker-mailserver`'s core image unless strictly necessary. Interact strictly through DMS's documented contracts: `/tmp/docker-mailserver/` config files, DMS lockfile semantics, `changedetector` hot-reloads, and scoped CLI commands (`setup`, `doveadm`, `postqueue`, `supervisorctl`).
2. **Lightweight for Production:** Keep the API wrapper's footprint minimal (target: **< 30 MB RAM** at idle, single static binary or slim container, zero heavy external databases required—SQLite for API metadata/audit logs/tokens).
3. **Race-Free & Atomic:** DMS's `changedetector` polls `/tmp/docker-mailserver/` every `DMS_CONFIG_POLL` seconds (default `2s`). All file writes must use atomic write-and-rename and respect DMS locking so partial writes never corrupt Postfix/Dovecot configs.
4. **Hosting-Platform Feature Parity:** Cover every feature users expect from cPanel / Plesk / hosting email panels (domains, DNS records & live verification, accounts, quotas, forwarders, aliases, catch-all, auto-responders/vacation, Sieve filters, shared mailboxes, access restrictions, relay hosts, webmail, client autoconfig, queue & Fail2ban management).
5. **Security-First:** No direct root `docker.sock` exposure to the public internet. API communicates via a scoped Docker Socket Proxy (or dedicated internal exec bridge), enforces JWT/API-key auth, RBAC, strict input validation (preventing shell/config injection), and full audit logging.

---

## 2. System Architecture

```mermaid
flowchart LR
    subgraph External["External Clients & Web Terminal"]
        WT["Web Terminal / Admin UI"]
        MUA["Mail Clients (Outlook, Apple Mail, Thunderbird)"]
        Browser["Webmail Users (Browser)"]
    end

    subgraph Proxy["Reverse Proxy (Caddy / Nginx / Traefik)"]
        RP["HTTPS Termination + Routing\n(api.*, webmail.*, autoconfig.*, mta-sts.*)"]
    end

    subgraph InternalNet["Internal Docker Network (mail-internal)"]
        API["Mail Control API (Wrapper)\nREST + OpenAPI + WS/SSE\nSQLite (Metadata & Audit)"]
        SP["Docker Socket Proxy\n(Scoped Exec / Inspect Only)"]
        DMS["docker-mailserver (DMS)\nPostfix • Dovecot 2.4 • Rspamd\nValkey • Fail2ban • Changedetector"]
        RC["Roundcube Webmail\n(IMAP + SMTP + ManageSieve)"]
        AC["Autoconfig / Autodiscover\n& MTA-STS Policy Endpoints\n(Served by API)"]
    end

    subgraph Volumes["Persistent Volumes"]
        V_CFG[("dms-config\n/tmp/docker-mailserver")]
        V_DATA[("dms-mail-data\n/var/mail")]
        V_STATE[("dms-mail-state\n/var/mail-state")]
        V_LOGS[("dms-mail-logs\n/var/log/mail")]
        V_API[("api-data\nSQLite DB")]
    end

    WT --> RP
    Browser --> RP
    MUA -->|"SMTP 25/465/587\nIMAP 143/993"| DMS
    MUA -->|"Autoconfig/Autodiscover"| RP

    RP --> API
    RP --> RC
    RP --> AC

    API -->|"Atomic Config R/W"| V_CFG
    API -->|"Read Logs"| V_LOGS
    API -->|"Metadata/Audit"| V_API
    API -->|"Scoped Exec (setup, doveadm,\npostqueue, fail2ban)"| SP
    SP --> DMS

    DMS --> V_CFG
    DMS --> V_DATA
    DMS --> V_STATE
    DMS --> V_LOGS

    RC -->|"IMAP 143/993\nSMTP 587\nManageSieve 4190"| DMS
```

### Confirmed Lightweight Tech Stack (Phase 0)
- **API Wrapper Service:** **Go (`net/http` + `chi` + `modernc.org/sqlite`)** — compiles to a ~15 MB static binary, ~15–25 MB RAM at runtime, native DNS resolver (`net` / `miekg/dns`), native `crypto` & WebSocket support.
- **DMS Execution Bridge:** `tecnativa/docker-socket-proxy` allowing **only** `CONTAINERS=1`, `EXEC=1` on an internal-only Docker network — never exposing full Docker daemon privileges to the API.
- **Webmail:** Official `roundcube/roundcubemail:latest-fpm-alpine` (or Apache Alpine) backed by **SQLite** (zero extra database container).
- **Reverse Proxy & SSL (1Panel-First + Optional Caddy Profile):**
  - **1Panel (Primary / Default):** API (`127.0.0.1:8080`) and Roundcube (`127.0.0.1:8081`) bind strictly to localhost so **1Panel's OpenResty (Nginx)** proxies `api.*`, `webmail.*`, `autoconfig.*`, `autodiscover.*`, and `mta-sts.*` with 1Panel-managed SSL. 1Panel's SSL certificate directory (pushed via 1Panel SSL "Push to local directory" or site SSL path) is bind-mounted read-only into DMS (`/etc/dms/custom-certs:ro`) with `DMS_SSL_TYPE=manual`, `DMS_SSL_CERT_PATH=/etc/dms/custom-certs/fullchain.pem`, and `DMS_SSL_KEY_PATH=/etc/dms/custom-certs/privkey.pem`. DMS's `changedetector` watches these files and hot-reloads Postfix & Dovecot automatically on every 1Panel certificate renewal.
  - **Standalone Fallback (`--profile caddy`):** Optional built-in Caddy service for non-1Panel VPS deployments.
- **API Authentication:** **API Key + JWT (RBAC)** with `superadmin`, `domain_admin`, and `mailbox_user` roles.

---

## 3. Complete Hosting-Grade Feature Matrix (Mapped to DMS)

Every feature below maps directly to native `docker-mailserver` capabilities so nothing fights the underlying mail server.

### 3.1 Domain Management
| Feature | How It Works in DMS / Wrapper |
| :--- | :--- |
| Add / List / Delete Mail Domains | Tracked in API SQLite metadata + automatically synced with DMS `/etc/postfix/vhost` (derived from `postfix-accounts.cf` & `postfix-virtual.cf`). Deleting a domain safely checks for active accounts/aliases first (or supports `?force=true`). |
| Domain Quotas & Limits | Enforced at API layer (max mailboxes, max aliases, default mailbox quota per domain) + per-account enforcement in `dovecot-quotas.cf`. |
| Domain Status & Health | Aggregates DNS check status (MX, SPF, DKIM, DMARC, PTR, MTA-STS), account count, alias count, and total disk usage. |

### 3.2 DNS Record Generator & Live Verifier
For every managed domain, the API generates the **exact DNS records** to add at the user's DNS provider (Cloudflare, Route53, GoDaddy, etc.) and provides a **live DNS checker** (`Verify DNS`) that queries authoritative/public resolvers and reports `PASS / WARN / MISSING / MISMATCH`:

| Record Type | Host / Name | Generated Value & Purpose |
| :--- | :--- | :--- |
| **A / AAAA** | `mail.<primary-domain>` | Mail server public IPv4 / IPv6 |
| **MX** | `@` (domain root) | `10 mail.<primary-domain>.` |
| **PTR (rDNS)** | Server IP | Verified to match `DMS_FQDN` (`mail.<primary-domain>`) |
| **SPF (TXT)** | `@` | `v=spf1 mx a:<DMS_FQDN> ip4:<IP> ~all` (configurable `-all` / `~all` + extra includes) |
| **DKIM (TXT)** | `<selector>._domainkey` | Auto-generated via `setup config dkim domain <domain> keytype rsa keysize 2048 selector mail` (or `ed25519`); parsed directly from `/tmp/docker-mailserver/rspamd/dkim/*.public.txt` |
| **DMARC (TXT)** | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>; sp=quarantine; adkim=r; aspf=r` (configurable policy `none`/`quarantine`/`reject`) |
| **MTA-STS (TXT + HTTPS)** | `_mta-sts` + `mta-sts.<domain>` | `v=STSv1; id=<timestamp>` + API serves `https://mta-sts.<domain>/.well-known/mta-sts.txt` |
| **TLS-RPT (TXT)** | `_smtp._tls` | `v=TLSRPTv1; rua=mailto:tlsrpt@<domain>` |
| **Autoconfig / Autodiscover** | `autoconfig`, `autodiscover` / `_autodiscover._tcp` | CNAME/SRV pointing to API's autoconfig/autodiscover endpoints for automatic mail client setup |

### 3.3 Email Account (Mailbox) Management
| Feature | DMS Native Mechanism |
| :--- | :--- |
| Create / Update / Delete Mailbox | `setup email add|update|del <email> <password>` (writes SHA512-CRYPT hash to `postfix-accounts.cf`; `changedetector` hot-reloads Dovecot & Postfix in ~2s) |
| List Mailboxes + Live Usage | Combines `postfix-accounts.cf`, `dovecot-quotas.cf`, and live `doveadm quota get -u <email>` (used bytes, limit bytes, message count, % used) |
| Mailbox Quota Management | `setup quota set <email> <quota>` / `setup quota del <email>` (`dovecot-quotas.cf`) |
| Suspend / Restrict Account | `setup email restrict add|del|list send|receive <email>` (`postfix-send-access.cf`, `postfix-receive-access.cf`) — allows suspending outbound spammer or disabling inbound delivery without deleting the mailbox |
| Force Password Change / Reset | Updates hash in `postfix-accounts.cf`; optional Roundcube `password` plugin integration |
| Mailbox Cleanup / Expunge | `doveadm expunge` (e.g., clear Trash/Junk older than N days) |

### 3.4 Forwarders, Aliases & Routing
| Feature | DMS Native Mechanism |
| :--- | :--- |
| **Email Aliases & Forwarders** | `setup alias add|del|list <source> <destination>` (`postfix-virtual.cf`). Supports single and multi-recipient forwarding (`a@d.com b@d.com,c@ext.com`). |
| **Forward + Keep Local Copy** | For an existing mailbox, configured via per-account Sieve `redirect :copy "<target>";` (preferred, preserves quota & spam checks) or `postfix-virtual.cf` self+target entry. |
| **Catch-All Address** | `postfix-virtual.cf` entry `@domain.com catchall@domain.com` (DMS automatically injects identity aliases for existing mailboxes so real users still receive their own mail). |
| **Regex / Pattern Aliases** | `postfix-regexp.cf` (PCRE rules, hot-reloaded by `changedetector`). |
| **Authorized Send-As (Aliases)** | `postfix-senders.cf` — lets a mailbox send from an alias address while keeping `DMS_SPOOF_PROTECTION=1` enabled. |
| **External SMTP Relay Hosts** | `setup relay add-domain|add-auth|exclude-domain|del|list` (`postfix-relaymap.cf`, `postfix-sasl-password.cf`) — e.g., route a domain through Amazon SES, SendGrid, or Mailgun. |

### 3.5 Auto-Responder (Vacation / Out-of-Office) & Mail Filters
| Feature | DMS Native Mechanism |
| :--- | :--- |
| **Auto-Responder (Vacation / OOO)** | Managed via Dovecot Sieve (`require ["vacation", "date", "relational"];`) in `/tmp/docker-mailserver/<email>.dovecot.sieve` (or via ManageSieve port 4190). Supports start/end dates, subject, body, reply interval (`:days`), and auto-ignoring mailing lists/bulk mail. |
| **Custom Server-Side Filters** | Sieve rules (`fileinto`, `redirect`, `discard`, `reject`, `addflag "\\Seen"`) compiled and validated with `sievec` before activation (DMS keeps previous script active if compilation fails). |
| **Global Domain/Server Rules** | `/tmp/docker-mailserver/before.dovecot.sieve` and `after.dovecot.sieve` (hot-reloaded by `changedetector`). |
| **Spam Handling Preferences** | Per-server / per-user Junk folder routing (`DMS_MOVE_SPAM_TO_JUNK`, `DMS_MARK_SPAM_AS_READ`, Rspamd `markasjunk` learning when users move mail in/out of Junk). |

### 3.6 Collaboration & Hosting Extras
| Feature | DMS Native Mechanism |
| :--- | :--- |
| **Shared Mailboxes (ACLs)** | `setup share add|del|list <owner> <mailbox> <user> [rights...]` (`dovecot-shares.cf` + `DMS_ENABLE_SHARED_MAILBOXES=1`) |
| **Master Admin Accounts** | `setup dovecot-master add|update|del|list` (`dovecot-masters.cf`) — enables admin impersonation or Roundcube SSO login |
| **External Mail Fetching** | Fetchmail (`fetchmail.cf`) / Getmail6 (`getmail/`) config management for migrating or polling external POP3/IMAP accounts |
| **Plus Addressing (`user+tag@`)** | Enabled natively in Postfix (`recipient_delimiter = +`) and Dovecot |
| **Mail Client Auto-Setup** | API serves Mozilla `autoconfig.xml`, Microsoft `autodiscover.xml`, and downloadable Apple `.mobileconfig` profile per email account |

### 3.7 Webmail Integration (Roundcube)
- **Container:** `roundcube/roundcubemail` on internal Docker network `mail-internal`.
- **Direct Internal Connectivity:**
  - IMAP: `tls://mailserver:143` (or `ssl://mailserver:993`)
  - SMTP: `tls://mailserver:587` (authenticated with user's credentials)
  - ManageSieve: `mailserver:4190` (`DMS_ENABLE_MANAGESIEVE=1`)
- **Pre-Enabled Roundcube Plugins:**
  - `managesieve` — Web UI for vacation auto-responders & mail filters (stays in sync with API!)
  - `markasjunk` — Moving messages to/from Junk trains Rspamd (`DMS_RSPAMD_LEARN=1`)
  - `archive` — One-click Archive folder
  - `zipdownload` — Download multiple attachments as ZIP
  - `password` (via API HTTP driver) — Lets users change their own password inside Roundcube, calling the Mail Control API securely
- **Web Terminal "Open Webmail" Integration:** Optional short-lived signed SSO token endpoint (or pre-filled login URL) so admins/users can click "Open Webmail" from the web terminal.

### 3.8 Security, Queue & Web Terminal Observability
| Feature | DMS Native Mechanism |
| :--- | :--- |
| **Health & Service Status** | `dms-healthcheck` + `supervisorctl status` (Postfix, Dovecot, Rspamd, Valkey, Fail2ban, ClamAV, etc.) |
| **Postfix Mail Queue** | `postqueue -j` (JSON output!) for viewing queued/deferred messages, `postqueue -f` (flush), `postsuper -d <id>` (delete) |
| **Fail2ban Management** | `setup fail2ban status|ban|unban|ignore|consider` |
| **DKIM Key Rotation** | Generate new key with new selector (`setup config dkim selector <new> domain <domain>`), verify DNS, then switch active selector |
| **Live Mail Logs (Web Terminal)** | SSE / WebSocket endpoint tailing `/var/log/mail/mail.log` with filtering (by domain, email, service, severity) |
| **Mail Traffic Summary** | `postfix-summary` / `pflogsumm` parsed into structured JSON stats (sent, received, bounced, rejected, deferred) |

---

## 4. REST API & Web Terminal Interface Design

Base Path: `/api/v1` (OpenAPI 3.1 spec served at `/api/v1/openapi.json`)  
Authentication: `Authorization: Bearer <JWT>` or `X-API-Key: <token>` (scoped roles: `superadmin`, `domain_admin`, `mailbox_user`)

| Resource Group | Endpoints |
| :--- | :--- |
| **System & Health** | `GET /health`, `GET /system/status`, `GET /system/services`, `GET /system/summary`, `WS /system/logs/stream` |
| **Domains** | `GET /domains`, `POST /domains`, `GET /domains/{domain}`, `DELETE /domains/{domain}` |
| **DNS & DKIM** | `GET /domains/{domain}/dns`, `POST /domains/{domain}/dns/verify`, `POST /domains/{domain}/dkim/generate`, `POST /domains/{domain}/dkim/rotate` |
| **Mailboxes** | `GET /mailboxes`, `POST /mailboxes`, `GET /mailboxes/{email}`, `PATCH /mailboxes/{email}/password`, `PUT /mailboxes/{email}/quota`, `DELETE /mailboxes/{email}` |
| **Restrictions** | `GET /mailboxes/{email}/restrictions`, `PUT /mailboxes/{email}/restrictions` (toggle `send` / `receive`) |
| **Aliases & Forwarders** | `GET /aliases`, `POST /aliases`, `DELETE /aliases`, `PUT /domains/{domain}/catchall`, `DELETE /domains/{domain}/catchall` |
| **Auto-Responder & Filters** | `GET /mailboxes/{email}/autoresponder`, `PUT /mailboxes/{email}/autoresponder`, `GET /mailboxes/{email}/sieve`, `PUT /mailboxes/{email}/sieve` |
| **Shared Mailboxes** | `GET /shares`, `POST /shares`, `DELETE /shares` |
| **Relays & Send-As** | `GET /relays`, `POST /relays`, `DELETE /relays/{domain}`, `GET /senders`, `POST /senders`, `DELETE /senders` |
| **Queue & Security** | `GET /queue`, `POST /queue/flush`, `DELETE /queue/{id}`, `GET /fail2ban`, `POST /fail2ban/ban`, `POST /fail2ban/unban` |
| **Webmail & Autoconfig** | `POST /webmail/sso-token`, `GET /.well-known/autoconfig/mail/config-v1.1.xml`, `POST /autodiscover/autodiscover.xml`, `GET /mailboxes/{email}/mobileconfig`, `GET /.well-known/mta-sts.txt` |
| **Audit Log** | `GET /audit-logs` |

---

## 5. Planned Workspace Directory Layout

To keep the upstream `docker-mailserver/` clone untouched and clean, all new components live alongside it in the workspace root:

```text
Mail-Server-Docker/
├── PROJECT_STRUCTURE.md          # Analysis of upstream docker-mailserver
├── ARCHITECTURE_PLAN.md          # This architectural plan
├── PROJECT_TASKS.md              # Resumable task checklist & progress tracker
├── docker-mailserver/            # Upstream cloned repo (git-ignored, unmodified)
│
├── deploy/                       # Production & local Docker Compose stacks
│   ├── compose.yaml              # Unified stack: DMS + Socket Proxy + API + Roundcube + Caddy
│   ├── .env.example              # Environment template (FQDN, TLS, API secrets, ports)
│   ├── caddy/Caddyfile           # Reverse proxy + automatic TLS + cert sharing
│   └── roundcube/                # Custom Roundcube config & plugin overrides
│       └── config.inc.php
│
└── api/                          # Lightweight Mail Control API Wrapper
    ├── Dockerfile                # Multi-stage minimal Alpine/distroless build
    ├── cmd/server/               # Entrypoint
    ├── internal/
    │   ├── config/               # App config & env parsing
    │   ├── auth/                 # API Key / JWT / RBAC middleware
    │   ├── dms/                  # DMS bridge (atomic config R/W, lockfile, scoped exec)
    │   ├── dns/                  # DNS record generator & live resolver verifier
    │   ├── sieve/                # Vacation auto-responder & Sieve script builder/validator
    │   ├── store/                # SQLite store (domains metadata, audit logs, API keys)
    │   ├── handlers/             # HTTP + WebSocket/SSE handlers
    │   └── autoconfig/           # Mozilla/Microsoft/Apple mail client profile generators
    ├── openapi/                  # OpenAPI 3.1 specification
    └── tests/                    # Unit & integration tests
```

---

## 6. Production Compliance & Hardening Checklist

- **Non-Root & Least Privilege:** API container runs as non-root UID; `docker-socket-proxy` exposes only `CONTAINERS=1` and `EXEC=1` on an internal-only Docker network (never bound to host).
- **Input Sanitization:** Strict RFC 5322 email / RFC 1035 domain validation, parameterized exec args (never `sh -c` with user input), Sieve compilation check via `sievec` before committing scripts.
- **TLS Synchronization:** Automated Let's Encrypt certificates (via Caddy or Certbot) mounted into DMS (`DMS_SSL_TYPE=letsencrypt` or `manual`), auto-reloaded by DMS `changedetector` with zero downtime.
- **Rate Limiting & Audit Trail:** Every mutating API call is rate-limited and recorded in SQLite (`actor`, `action`, `target`, `timestamp`, `ip`, `result`).
- **Backup & Disaster Recovery:** Simple volume backup script covering `/var/mail`, `/tmp/docker-mailserver`, `/var/mail-state`, Roundcube data, and API SQLite DB.
- **Resource Limits:** Explicit Docker memory/CPU limits and healthchecks on every container (`dms-healthcheck`, API `/health`, Roundcube HTTP check).

---

## 7. Phased Delivery Roadmap

- **Phase 0 — Architecture Sign-Off & Decisions:** Finalize tech stack (Go vs Python/Node), reverse proxy, Roundcube DB, and auth model.
- **Phase 1 — Unified Docker Stack Foundation:** Build `deploy/compose.yaml` with DMS, Docker Socket Proxy, Roundcube, and reverse proxy; verify clean startup and mail delivery.
- **Phase 2 — Core API & DMS Bridge:** Scaffold API service, SQLite store, auth/RBAC, atomic config file writer with DMS locking, and scoped container exec client.
- **Phase 3 — Domains, DNS Generator & Live Verifier:** Implement domain CRUD, DKIM generation/rotation, full DNS record generator, live DNS verification, and MTA-STS/Autoconfig endpoints.
- **Phase 4 — Mailboxes, Forwarders, Aliases & Quotas:** Implement account CRUD, live quota usage, send/receive restrictions, aliases, multi-forwarders, catch-all, regex aliases, send-as, and relay hosts.
- **Phase 5 — Auto-Responder (Vacation), Sieve Filters & Shared Mailboxes:** Implement Sieve vacation builder/parser, custom filter management, global Sieve rules, shared mailboxes, and master accounts.
- **Phase 6 — Webmail (Roundcube), Queue, Fail2ban & Web Terminal Streaming:** Wire Roundcube plugins (`managesieve`, `markasjunk`, `password`), Postfix queue API, Fail2ban API, and WebSocket/SSE log streaming.
- **Phase 7 — Security Hardening, Testing & Production Readiness:** End-to-end integration tests, OpenAPI docs for Web Terminal integration, backup scripts, and production deployment guide.

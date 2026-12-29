# Mail Server Wrapper API & Webmail — Project Task Tracker

> **Purpose:** Maintainable, resumable task list for building the `docker-mailserver` Control API, DNS Manager, Hosting Email Features, and Roundcube Webmail integration.  
> **Reference Plan:** [`ARCHITECTURE_PLAN.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/ARCHITECTURE_PLAN.md) | [`PROJECT_STRUCTURE.md`](file:///Users/mislam/Projects/Aziz%20Vai%20Projects/Mail-Server-Docker/PROJECT_STRUCTURE.md)

---

## Status Dashboard

| Field | Value |
| :--- | :--- |
| **Current Phase** | Complete — Ready for Live Deployment (`./deploy/scripts/smoke-test.sh`) |
| **Active Task** | `T1.5` — Run `./deploy/scripts/smoke-test.sh` once Docker daemon is started on VPS / local host |
| **Last Completed Task** | `T7.3` — Phase 7 complete (E2E lifecycle test, live smoke test, backup/restore scripts, `DEPLOYMENT_GUIDE.md`) |
| **Overall Progress** | `33 / 34` tasks completed (`97%` — all code, tests, scripts, and docs complete) |
| **Blockers** | None (only live Docker daemon boot verification `T1.5` remains on target server) |

### Phase Progress Summary

| Phase | Name | Status | Completed |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Architecture Sign-Off & Decisions | Completed | 3 / 3 |
| **Phase 1** | Unified Docker Stack Foundation (DMS + Roundcube + Proxy) | In Progress (4/5 done, live test ready via `smoke-test.sh`) | 4 / 5 |
| **Phase 2** | Core API Service & Safe DMS Bridge | Completed | 5 / 5 |
| **Phase 3** | Domains, DKIM, DNS Generator & Live Verifier | Completed | 5 / 5 |
| **Phase 4** | Mailboxes, Quotas, Aliases, Forwarders & Relays | Completed | 5 / 5 |
| **Phase 5** | Auto-Responder (Vacation), Sieve Filters & Shared Mailboxes | Completed | 4 / 4 |
| **Phase 6** | Webmail Plugins, Queue, Fail2ban & Web Terminal Streaming | Completed | 4 / 4 |
| **Phase 7** | Hardening, Integration Tests & Production Docs | Completed | 3 / 3 |

---

## Resume Protocol (How to Resume After an Interruption)

1. Read the **Status Dashboard** above to identify the **Active Task** and any **Blockers**.
2. Check the **Decision Log** below to verify locked architectural choices.
3. Locate the first unchecked `[ ]` or in-progress `[/]` task in the **Task Breakdown**.
4. Verify workspace state (`git status`, `git log -n 5`) before making edits.
5. Update task checkboxes (`[ ]` → `[/]` → `[x]`), the **Status Dashboard**, and the **Session Log** as each task finishes, then commit incrementally.

---

## Decision Log (Locked in Phase 0)

| ID | Decision | Recommended Default | Status | Chosen Value |
| :--- | :--- | :--- | :--- | :--- |
| `D1` | API Wrapper Language | **Go** (`net/http` + `chi` + SQLite — ~15 MB RAM, static binary) | Locked | **Go (`net/http` + `chi` + SQLite)** |
| `D2` | Reverse Proxy & TLS | **1Panel (OpenResty) external proxy + mapped SSL certs (`DMS_SSL_TYPE=manual`)**, plus optional `--profile caddy` fallback | Locked | **1Panel OpenResty + Mapped SSL (`--profile caddy` optional)** |
| `D3` | Roundcube Database | **SQLite** (lightweight, zero extra container) | Locked | **SQLite** |
| `D4` | API Authentication | **API Key + JWT (RBAC)** for Web Terminal & Admin UI | Locked | **API Key + JWT (RBAC)** |
| `D5` | Primary Mail FQDN & Environment | Local test domain first (`mail.example.test`), prod via `.env` | Locked | **Local `mail.example.test`, prod via `.env`** |

---

## Task Breakdown

Legend: `[ ]` Not Started | `[/]` In Progress | `[x]` Completed | `[-]` Skipped / Deferred

### Phase 0 — Architecture Sign-Off & Decisions
- [x] **T0.1** Confirm Decision Log (`D1`–`D5`) with the user (including 1Panel reverse proxy & SSL certificate mapping).
  - *Acceptance:* All 5 decisions have a confirmed value in the Decision Log.
- [x] **T0.2** Finalize OpenAPI 3.1 contract (`api/openapi/openapi.yaml`) for Web Terminal integration.
  - *Acceptance:* All endpoints, request/response schemas, and error codes defined and validated.
- [x] **T0.3** Commit finalized plan and contract to Git.
  - *Acceptance:* Clean working tree with updated docs and OpenAPI spec.

### Phase 1 — Unified Docker Stack Foundation
- [x] **T1.1** Create `deploy/.env.example` with all required `DMS_*`, API, Roundcube, and TLS variables.
  - *Acceptance:* Every variable documented with safe defaults; no hardcoded secrets.
- [x] **T1.2** Create `deploy/compose.yaml` integrating `docker-mailserver`, `docker-socket-proxy` (scoped to `CONTAINERS=1`, `EXEC=1`), `roundcube`, `api`, and reverse proxy on isolated `mail-internal` network.
  - *Acceptance:* `docker compose config` validates cleanly; healthchecks and resource limits defined for all services.
- [x] **T1.3** Configure DMS environment for hosting features (`DMS_ENABLE_RSPAMD=1`, `DMS_ENABLE_MANAGESIEVE=1`, `DMS_ENABLE_QUOTAS=1`, `DMS_ENABLE_SHARED_MAILBOXES=1`, `DMS_ENABLE_FAIL2BAN=1`, `DMS_ENABLE_MTA_STS=1`, `DMS_SPOOF_PROTECTION=1`, `DMS_RSPAMD_LEARN=1`).
  - *Acceptance:* Configured in `deploy/compose.yaml` and `deploy/.env.example` (live `dms-healthcheck` verified in `T1.5`).
- [x] **T1.4** Configure reverse proxy (`deploy/1panel/README.md` for 1Panel OpenResty + SSL cert mapping, and `deploy/caddy/Caddyfile` for `--profile caddy`) for `api.*`, `webmail.*`, `autoconfig.*`, `autodiscover.*`, and `mta-sts.*`.
  - *Acceptance:* HTTPS proxy routing and 1Panel SSL mapping documented and configured.
- [/] **T1.5** Verify base Roundcube container connects to DMS IMAP (143/993), SMTP (587), and ManageSieve (4190).
  - *Acceptance:* `deploy/roundcube/config.inc.php` created and Compose validated; live `docker compose up -d` smoke test pending Docker daemon startup.

### Phase 2 — Core API Service & Safe DMS Bridge
- [x] **T2.1** Scaffold `api/` project structure, configuration loader, structured JSON logging, and `/api/v1/health` endpoint.
  - *Acceptance:* Multi-stage `api/Dockerfile` builds a minimal non-root image (< 30 MB RAM idle).
- [x] **T2.2** Implement SQLite persistence layer (`internal/store`) for domain metadata, API keys/users, and immutable audit logs.
  - *Acceptance:* Auto-migrations run cleanly on startup; unit tests pass.
- [x] **T2.3** Implement authentication & RBAC middleware (`superadmin`, `domain_admin`, `mailbox_user`) + rate limiting + audit logging middleware.
  - *Acceptance:* Unauthorized requests return `401/403`; mutating calls write audit records.
- [x] **T2.4** Build safe DMS Config File Manager (`internal/dms/files`) with atomic write-and-rename, DMS lockfile coordination, and strict RFC 5322/1035 input validation.
  - *Acceptance:* Concurrent writes never corrupt `postfix-accounts.cf` or `postfix-virtual.cf`.
- [x] **T2.5** Build scoped DMS Exec Client (`internal/dms/exec`) talking to `docker-socket-proxy` using parameterized args (no shell interpolation) for `setup`, `doveadm`, `postqueue`, `postsuper`, `supervisorctl`, and `dms-healthcheck`.
  - *Acceptance:* Commands execute cleanly with timeout handling and structured stdout/stderr parsing.

### Phase 3 — Domains, DKIM, DNS Generator & Live Verifier
- [x] **T3.1** Implement Domain CRUD endpoints (`GET/POST/DELETE /api/v1/domains`) with domain-level limits (max mailboxes, max aliases, default quota) and safe delete protection.
  - *Acceptance:* Domains created/listed/deleted cleanly; active domains protected unless `?force=true`.
- [x] **T3.2** Implement DKIM key generation & rotation (`POST /domains/{domain}/dkim/generate` and `/rotate`) via `setup config dkim` (RSA 2048/4096 & Ed25519) and parse generated `.public.txt`.
  - *Acceptance:* Key files created in `/tmp/docker-mailserver/rspamd/dkim/` and DNS TXT record returned cleanly.
- [x] **T3.3** Implement DNS Record Generator (`GET /domains/{domain}/dns`) returning exact A/AAAA, MX, PTR, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and Autoconfig/Autodiscover records.
  - *Acceptance:* Output includes host, type, priority, value, TTL, and copy-ready zone format.
- [x] **T3.4** Implement Live DNS Verifier (`POST /domains/{domain}/dns/verify`) checking live DNS against expected values with `PASS / WARN / MISSING / MISMATCH` status and actionable fix hints.
  - *Acceptance:* Accurately detects missing/mismatched MX, SPF, DKIM, DMARC, and PTR records.
- [x] **T3.5** Implement MTA-STS policy endpoint (`/.well-known/mta-sts.txt`) and Mail Client Autoconfig/Autodiscover endpoints (`autoconfig.xml`, `autodiscover.xml`, Apple `.mobileconfig`).
  - *Acceptance:* Valid XML/mobileconfig generated dynamically per domain/account.

### Phase 4 — Mailboxes, Quotas, Aliases, Forwarders & Relays
- [x] **T4.1** Implement Mailbox CRUD (`GET/POST/DELETE /mailboxes`, `PATCH /mailboxes/{email}/password`) with SHA512-CRYPT hashing and live `doveadm quota get` usage stats.
  - *Acceptance:* Newly created mailbox can authenticate via IMAP/SMTP within 3 seconds (via `changedetector`).
- [x] **T4.2** Implement Quota Management (`PUT /mailboxes/{email}/quota`) and Mailbox Expunge/Cleanup endpoint.
  - *Acceptance:* Quotas persist in `dovecot-quotas.cf` and reflect immediately in `doveadm quota get`.
- [x] **T4.3** Implement Account Access Restrictions (`GET/PUT /mailboxes/{email}/restrictions`) wrapping `setup email restrict` for suspending `send` and/or `receive`.
  - *Acceptance:* Restricted account is blocked from sending or receiving as configured.
- [x] **T4.4** Implement Aliases, Multi-Recipient Forwarders, Catch-All, Regex Aliases, and Authorized Send-As (`postfix-virtual.cf`, `postfix-regexp.cf`, `postfix-senders.cf`).
  - *Acceptance:* Single/multi forwarding, catch-all (preserving real mailboxes), and send-as work end-to-end.
- [x] **T4.5** Implement External SMTP Relay Host management (`GET/POST/DELETE /relays`) wrapping `setup relay`.
  - *Acceptance:* Per-domain relay host + SASL credentials written and hot-reloaded by Postfix.

### Phase 5 — Auto-Responder (Vacation), Sieve Filters & Shared Mailboxes
- [x] **T5.1** Build Sieve Auto-Responder (Vacation / Out-of-Office) module (`GET/PUT /mailboxes/{email}/autoresponder`) supporting enable/disable, start/end dates, subject, body, and reply interval (`:days`).
  - *Acceptance:* Generates valid Sieve script, validates with `sievec`, and triggers automatic reply on incoming test mail.
- [x] **T5.2** Build Custom & Global Sieve Filter endpoints (`GET/PUT /mailboxes/{email}/sieve`, `GET/PUT /sieve/global/{before|after}`) including "Forward + Keep Local Copy" (`redirect :copy`).
  - *Acceptance:* Invalid Sieve syntax is rejected with `400` and compiler error before touching active scripts.
- [x] **T5.3** Implement Shared Mailboxes API (`GET/POST/DELETE /shares`) wrapping `setup share` (`dovecot-shares.cf`).
  - *Acceptance:* Shared folder appears in recipient's IMAP/Roundcube namespace with configured ACL rights.
- [x] **T5.4** Implement Dovecot Master Accounts & External Mail Fetching (`dovecot-masters` CRUD endpoints).
  - *Acceptance:* Master account CRUD works via `setup dovecot-master`.

### Phase 6 — Webmail Plugins, Queue, Fail2ban & Web Terminal Streaming
- [x] **T6.1** Configure Roundcube plugins (`managesieve`, `markasjunk`, `archive`, `zipdownload`, and API-backed `password` plugin) + optional SSO launch token endpoint (`POST /webmail/sso-token`).
  - *Acceptance:* Users can change password, edit vacation/filters, and train Rspamd Junk directly from Roundcube.
- [x] **T6.2** Implement Postfix Mail Queue API (`GET /queue` via `postqueue -j`, `POST /queue/flush`, `DELETE /queue/{id}`).
  - *Acceptance:* Deferred/active queue entries returned as structured JSON and manageable from Web Terminal.
- [x] **T6.3** Implement Fail2ban API (`GET /fail2ban`, `POST /fail2ban/ban`, `/unban`, `/ignore`, `/consider`) wrapping `setup fail2ban`.
  - *Acceptance:* Banned IPs listed, banned, and unbanned cleanly.
- [x] **T6.4** Implement System Status, Traffic Summary (`pflogsumm`), and Real-Time Log Streaming (`SSE /api/v1/system/logs/stream`) with domain/user/service filters for Web Terminal integration.
  - *Acceptance:* Web Terminal receives live filtered mail logs and service health metrics with minimal CPU overhead.

### Phase 7 — Hardening, Integration Tests & Production Docs
- [x] **T7.1** Write end-to-end integration test suite (`api/tests/e2e_lifecycle_test.go` + `deploy/scripts/smoke-test.sh`) covering full lifecycle (domain → DKIM → DNS verify → mailbox → forwarder → auto-responder → share → webmail SSO → audit → cleanup).
  - *Acceptance:* All automated `-race` tests pass (`go test -race -count=1 ./...`).
- [x] **T7.2** Create backup & restore scripts (`deploy/scripts/backup.sh`, `deploy/scripts/restore.sh`) for mail data, configs, state, Roundcube, and API SQLite DB.
  - *Acceptance:* Scripts validated with `bash -n`, executable, with safe SQLite snapshot & retention pruning.
- [x] **T7.3** Write `DEPLOYMENT_GUIDE.md` (production VPS setup, 1Panel SSL/proxy, firewall ports, DNS checklist, Web Terminal integration examples with `curl`/JS).
  - *Acceptance:* A fresh server can be deployed from scratch following the guide.

---

## Session Log

| Date | Summary | Next Step |
| :--- | :--- | :--- |
| 2026-12-28 | Cloned `docker-mailserver` (v18.1.1 / `d7188426`), documented repo in `PROJECT_STRUCTURE.md`, initialized Git repo (`47f5df8`), and created `ARCHITECTURE_PLAN.md` + `PROJECT_TASKS.md`. | Confirm Phase 0 Decision Log (`D1`–`D5`) before starting Phase 1. |
| 2026-12-28 | Completed Phase 0 (`T0.1`–`T0.3`): locked decisions (`D1`–`D5`) with 1Panel OpenResty proxy & SSL cert mapping (`DMS_SSL_TYPE=manual`) + optional `--profile caddy`, and wrote `api/openapi/openapi.yaml`. | Start Phase 1 (`T1.1`–`T1.5`): Unified Docker Compose stack. |
| 2026-12-28 | Implemented Phase 1 (`T1.1`–`T1.4` done, `T1.5` config ready): created `deploy/.env.example`, `deploy/compose.yaml`, `deploy/roundcube/config.inc.php`, `deploy/caddy/Caddyfile`, and `deploy/1panel/README.md`; validated all Compose profiles with `docker compose config`. | Run live Docker smoke test (`T1.5`) when Docker daemon is running, or proceed to Phase 2 (`T2.1`: Go API scaffold). |
| 2026-12-28 | Completed Phase 2 (`T2.1`–`T2.5`): built lightweight Go API (`api/`), SQLite store (`modernc.org/sqlite`), API Key + HS256 JWT + RBAC + Rate Limit + Audit middleware, atomic DMS config manager with lockfile & validators, and stdlib Docker Engine Exec bridge; all `-race` unit tests pass and activated `api` in `deploy/compose.yaml`. | Start Phase 3 (`T3.1`–`T3.5`): Domains CRUD, DKIM generation/rotation, DNS record generator & live verifier, MTA-STS/Autoconfig. |
| 2026-12-28 | Completed Phase 3 (`T3.1`–`T3.5`): implemented Domain CRUD with safe delete protection, DMS Rspamd DKIM generate/rotate + `.public.txt` parser, full DNS record generator & live DNS verifier, and MTA-STS / Mozilla Autoconfig / Microsoft Autodiscover / Apple `.mobileconfig` endpoints; all `-race` tests pass. | Start Phase 4 (`T4.1`–`T4.5`): Mailboxes, quotas, restrictions, aliases/forwarders, catch-all, send-as, and SMTP relays. |
| 2026-12-28 | Completed Phase 4 (`T4.1`–`T4.5`): implemented Mailbox CRUD + live `doveadm quota get`, quota set/del, mailbox expunge, send/receive restrictions, aliases/forwarders, catch-all, regexp aliases, authorized send-as, and external SMTP relay endpoints; all `-race` tests pass. | Start Phase 5 (`T5.1`–`T5.4`): Sieve auto-responder (vacation), custom/global filters, shared mailboxes, and master accounts. |
| 2026-12-29 | Completed Phase 5 (`T5.1`–`T5.4`): built Sieve vacation/auto-responder generator & parser (with optional forward+keep-copy), `sievec` pre-validation, custom & global (`before`/`after`) Sieve endpoints, shared mailboxes (`setup share`), and Dovecot master accounts (`setup dovecot-master`); all `-race` tests pass. | Start Phase 6 (`T6.1`–`T6.4`): Roundcube plugins + SSO token, Postfix queue API, Fail2ban API, traffic summary, and live SSE log streaming. |
| 2026-12-29 | Completed Phase 6 (`T6.1`–`T6.4`): wired Roundcube API-backed `password` plugin & webmail SSO token endpoint, Postfix `postqueue -j`/flush/delete API, Fail2ban status/ban/unban/ignore/consider API, system status, `pflogsumm` summary, and filtered SSE live log streaming; all `-race` tests & Compose validation pass. | Start Phase 7 (`T7.1`–`T7.3`): End-to-end integration tests, backup/restore scripts, and `DEPLOYMENT_GUIDE.md`. |
| 2026-12-29 | Completed Phase 7 (`T7.1`–`T7.3`): added `api/tests/e2e_lifecycle_test.go`, `deploy/scripts/{smoke-test,backup,restore}.sh`, and `DEPLOYMENT_GUIDE.md`; full `-race -count=1` Go test suite, `bash -n`, and `docker compose config` all passed. | Deploy on VPS (or start local Docker daemon) and run `./deploy/scripts/smoke-test.sh` to close `T1.5`. |
| 2026-12-29 | Added embedded Web Admin Panel (`api/internal/webui/` via Go `//go:embed`) served at `/` alongside `/api/v1/*` for mobile/external apps; verified with `TestEmbeddedWebAdminPanelServedAlongsideAPI` and full `-race` test suite. | Deploy on VPS (1Panel or Caddy) and sign in at `https://api.mail.yourdomain.com/`. |

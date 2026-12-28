# Docker Mailserver (`docker-mailserver`) — Project Structure & Architecture Analysis

- **Repository:** `https://github.com/docker-mailserver/docker-mailserver`
- **Cloned Path:** `./docker-mailserver`
- **Analyzed Commit:** `d7188426` (latest tag: `v18.1.1`)
- **License:** MIT

---

## 1. Project Overview

**Docker Mailserver (DMS)** is a production-ready, full-stack containerized mail server that runs inside a single container and relies solely on configuration files and environment variables—no SQL database is required.

- **Base Image:** `docker.io/debian:13-slim` (built via OCI-compliant `Containerfile`, supporting `amd64` and `arm64`).
- **Process Supervision:** `dumb-init` (PID 1) launches `supervisord`, which manages the initialization script (`start-mailserver.sh`) and all mail/security daemons.
- **Core Logic:** Written almost entirely in **Bash** (strictly linted with ShellCheck `enable=all`), with a small Python helper (`acme_extract.py`) and Lua script (`dms_dkim_signing.lua`).
- **Configuration Model:** Controlled via `DMS_*` environment variables (with `__FILE` secret support) and a bind-mounted config directory at `/tmp/docker-mailserver`.

---

## 2. Top-Level Directory Structure

```text
docker-mailserver/
├── Containerfile                 # Multi-stage OCI image build (downloads + Debian 13-slim image)
├── compose.yaml                  # Reference Docker Compose deployment file
├── setup.sh                      # Host-side CLI wrapper (delegates to in-container `setup`)
├── Makefile                      # Build, lint, local run, and BATS test targets
├── README.md                     # Project overview and included services
├── AGENTS.md                     # Developer/agent guide, layout, and Bash conventions
├── CHANGELOG.md                  # Release history and breaking changes
├── CONTRIBUTING.md               # Contribution guidelines
├── SECURITY.md                   # Security policy
├── LICENSE                       # MIT License
├── .editorconfig                 # Code formatting rules (2-space indent, LF)
├── .dockerignore / .gitignore    # Ignore rules
├── .gitmodules                   # Submodules for BATS test framework
│
├── .github/                      # CI/CD workflows, linters, and issue/PR templates
│   ├── linter/                   # hadolint.yaml, zizmor.yaml
│   ├── ISSUE_TEMPLATE/           # Bug report, feature request, question templates
│   └── workflows/                # Build, test, lint, docs deploy, vulnerability scan, publish
│
├── rootfs/                       # Filesystem overlay copied directly into the container image
│   ├── etc/                      # Static service configuration files (copied to /etc/)
│   └── usr/local/                # In-container CLI tools & DMS startup/runtime libraries
│
├── docs/                         # Zensical documentation site sources
│   ├── zensical.toml             # Documentation generator configuration
│   ├── overrides/                # Custom HTML/favicon overrides
│   └── content/                  # Markdown docs (config, security, advanced, examples, FAQ)
│
└── test/                         # BATS integration testing framework
    ├── bats/                     # BATS core submodule
    ├── config/                   # Test-specific mailserver configs and templates
    ├── fixtures/                 # Read-only test data (emails, raw SMTP/IMAP/POP3 transactions, TLS certs)
    ├── helper/                   # Shared Bash test helpers + bats-assert/bats-support submodules
    └── tests/
        ├── parallel/             # Concurrent test suites grouped into set1, set2, set3, set4
        └── serial/               # Sequential test suites (no_container.bats, setup_cli.bats)
```

---

## 3. Detailed `rootfs/` Structure (Container Internals)

Everything under `rootfs/` mirrors its exact destination path inside the container image.

### 3.1 Static Configurations (`rootfs/etc/`)

```text
rootfs/etc/
├── amavis/conf.d/                # Amavis overrides (49-docker-mailserver, 60-dms_default_config, 62-improve_privacy_remove_headers)
├── cron.d/                       # dovecot-purge.disabled (optional scheduled mailbox purge)
├── default/                      # Service defaults (opendkim, opendmarc, postgrey, postsrsd)
├── dovecot/                      # Complete DMS-owned Dovecot 2.4 configuration
│   ├── dovecot.conf              # Main Dovecot config (protocols, TLS, Maildir/dbox, Sieve, sockets)
│   └── features/                 # Modular features copied to features.d/ when enabled:
│       ├── auth-ldap.conf        # LDAP passdb/userdb
│       ├── auth-oauth2.conf      # OAuth2 authentication
│       ├── auth-passwdfile.conf  # File-based authentication (default)
│       ├── proxy-protocol.conf   # HAProxy PROXY protocol support
│       ├── quota.conf            # Mailbox quotas
│       ├── rspamd-learn.conf     # IMAPSieve spam/ham learning for Rspamd
│       └── shared-mailboxes.conf # Shared mailbox ACLs & namespaces
├── fail2ban/                     # jail.local and fail2ban.d/fixes.local
├── fetchmailrc_general           # Base Fetchmail settings
├── getmailrc_general             # Base Getmail6 settings
├── logwatch/                     # Custom Logwatch Postfix filters and configs
├── mta-sts-daemon.yml            # Postfix MTA-STS resolver daemon config
├── opendkim.conf                 # OpenDKIM daemon configuration
├── opendmarc.conf                # OpenDMARC daemon configuration
├── opendmarc/ignore.hosts        # Ignored hosts for DMARC checks
├── postfix/
│   ├── main.cf                   # Core Postfix MTA configuration
│   ├── master.cf                 # Postfix service listeners (25, 465, 587, submission, etc.)
│   ├── openssl.cf                # OpenSSL configuration for Postfix
│   ├── dms/amavis.cf             # Amavis content filter config
│   └── maps/                     # PCRE header/sender/login maps
├── rspamd/
│   ├── local.d/                  # Rspamd module configs (actions, antivirus, dkim_signing, greylist, neural, workers, etc.)
│   └── lua.local.d/              # dms_dkim_signing.lua
└── supervisor/
    ├── supervisord.conf          # Supervisord daemon & unix socket config
    └── conf.d/
        ├── dms-services.conf     # Program definitions for all DMS services
        └── saslauth.conf         # SASLauthd mechanism program definitions
```

### 3.2 In-Container CLI & Utilities (`rootfs/usr/local/bin/`)

These commands are on `PATH` inside the container. Most are invoked via `setup` (or host-side `./setup.sh`):

| Category | Scripts |
| :--- | :--- |
| **CLI Entrypoint** | `setup` |
| **Accounts & Masters** | `addmailuser`, `updatemailuser`, `delmailuser`, `listmailuser`, `adddovecotmasteruser`, `updatedovecotmasteruser`, `deldovecotmasteruser`, `listdovecotmasteruser`, `restrict-access` |
| **Aliases & Shares** | `addalias`, `delalias`, `listalias`, `addshare`, `delshare`, `listshare` |
| **Quotas** | `setquota`, `delquota`, `quota-warning` |
| **Relays & Auth** | `addrelayhost`, `delrelayhost`, `listrelayhost`, `excluderelaydomain`, `addsaslpassword` |
| **Security & DKIM** | `open-dkim`, `rspamd-dkim`, `fail2ban`, `virus-wiper` |
| **Diagnostics & Ops** | `dms-healthcheck`, `print-environment`, `postfix-summary`, `report-pflogsumm-yesterday`, `debug-fetchmail`, `debug-getmail` |
| **Internal Utilities** | `sedfile` (strict `sed` wrapper), `acme_extract.py` (Traefik `acme.json` cert extractor) |

### 3.3 Core Runtime & Startup Libraries (`rootfs/usr/local/lib/dms/`)

```text
rootfs/usr/local/lib/dms/
├── start-mailserver.sh           # Main entrypoint orchestrated by supervisord
├── check-for-changes.sh          # Config volume watcher (`changedetector` daemon)
├── clamav-service.sh             # ClamAV wrapper (downloads signature DB on first start)
├── getmail-service.sh            # Getmail6 service runner
├── update-check.sh               # Optional release update notifier
│
├── startup/                      # Four-stage startup pipeline
│   ├── variables-stack.sh        # ENV defaults, old-name rejection, `__FILE` loading, exports to /etc/dms-settings
│   ├── check-stack.sh            # Pre-flight validation (FQDN, SSL_TYPE, spam/POP3 sanity checks)
│   ├── setup-stack.sh            # Orchestrates setup.d scripts, timezone, permissions, and user-patches.sh
│   ├── daemons-stack.sh          # Supervisord daemon launcher with concurrent startup barriers
│   └── setup.d/                  # Modular per-feature setup scripts:
│       ├── dmarc_dkim_spf.sh     # OpenDKIM, OpenDMARC, policyd-spf
│       ├── dovecot.sh            # Dovecot protocols, Sieve, quotas, shared mailboxes, local users
│       ├── fetchmail.sh          # Fetchmail & parallel instance generation
│       ├── getmail.sh            # Getmail6 configuration & parallel instances
│       ├── ldap.sh               # Postfix & Dovecot LDAP provisioning
│       ├── log.sh                # Logrotate, pflogsumm, logwatch
│       ├── mail_state.sh         # Persistent state directories (/var/mail-state)
│       ├── mta-sts.sh            # MTA-STS resolver setup
│       ├── networking.sh         # Trusted networks, inet protocols, mailname
│       ├── oauth2.sh             # OAuth2 integration
│       ├── postfix.sh            # Postfix early/late config, aliases, SRS, overrides
│       ├── proxy-protocol.sh     # PROXY protocol & nftables firewall rules
│       ├── saslauthd.sh          # SASLauthd setup
│       ├── vmail-id.sh           # Custom vmail UID/GID adjustments
│       └── security/
│           ├── misc.sh           # ClamAV, Amavis, SpamAssassin, Fail2ban, Postgrey, Postscreen
│           ├── rspamd.sh         # Rspamd & Valkey configuration and overrides
│           └── spoofing.sh       # Sender spoof protection
│
└── helpers/                      # Shared Bash helper libraries (imported via index.sh)
    ├── index.sh                  # Master loader for all helpers
    ├── accounts.sh, aliases.sh, shared-mailboxes.sh, sieve.sh
    ├── postfix.sh, relay.sh, rspamd.sh, ssl.sh, dns.sh
    ├── change-detection.sh, lock.sh, log.sh, error.sh, utils.sh
    └── database/
        ├── db.sh                 # Flat-file database CRUD helpers
        └── manage/               # Handlers for dovecot-quotas, dovecot-shares, postfix-accounts, postfix-virtual
```

---

## 4. Startup & Runtime Lifecycle

1. **Container Boot:** `ENTRYPOINT ["/usr/bin/dumb-init", "--"]` runs `CMD ["supervisord", "-c", "/etc/supervisor/supervisord.conf"]`.
2. **Entrypoint Execution:** `supervisord` auto-starts `[program:mailserver]`, which runs `/usr/local/lib/dms/start-mailserver.sh`.
3. **Variable Initialization (`variables-stack.sh`):**
   - Validates `DMS_LOG_LEVEL` and rejects deprecated/renamed non-`DMS_` environment variables.
   - Loads secret values from `*_FILE` / `*__FILE` variables, resolves `DMS_FQDN` / `DOMAINNAME`, assigns defaults, and persists them to `/etc/dms-settings`.
4. **Configuration Checks (`check-stack.sh`):**
   - Verifies required variables (`DMS_FQDN`, `DMS_SSL_TYPE`) and warns about misconfigurations (e.g., POP3-only with `DMS_MOVE_SPAM_TO_JUNK=1`).
5. **One-Time Setup (`setup-stack.sh` & `setup.d/`):**
   - On a **fresh container** (when `/CONTAINER_START` does not exist), runs all registered `_setup_*` functions in dependency order, executes optional `/tmp/docker-mailserver/user-patches.sh`, compiles Sieve scripts, and initializes checksums for change detection.
   - On a **container restart** (`/CONTAINER_START` exists), skips most setup routines and only restores permissions, state ownership, `/etc/hosts`, and PROXY protocol firewall rules.
6. **Concurrent Daemon Startup (`daemons-stack.sh`):**
   - Starts enabled services via `supervisorctl start` in staged dependency groups separated by `_wait_for_daemons` barriers (e.g., `rspamd-valkey` before `rspamd`; `opendkim`/`opendmarc`/`postgrey` before `postfix`; `saslauthd`/`fail2ban`/`clamav`/`amavis`/`changedetector` after `postfix`).
7. **Runtime Operations:**
   - `start-mailserver.sh` replaces itself with `exec tail -Fn +<line> /var/log/mail/mail.log` to stream logs to container `stdout`.
   - `changedetector` (`check-for-changes.sh`) polls `/tmp/docker-mailserver` (default every 2s via `DMS_CONFIG_POLL`) using SHA-512 checksums to hot-reload Postfix, Dovecot, Amavis, Rspamd, and TLS certificates without restarting the container.
   - `dms-healthcheck` verifies via `supervisorctl status` that all expected services are `RUNNING`.

---

## 5. Included Services & Ports

| Port | Protocol / Service | Purpose |
| :--- | :--- | :--- |
| **25** | SMTP (Postfix) | Server-to-server mail transfer (STARTTLS, no auth) |
| **465** | SMTPS (Postfix) | Client mail submission with implicit TLS |
| **587** | Submission (Postfix) | Client mail submission with explicit TLS (STARTTLS) |
| **143** | IMAP (Dovecot) | Mailbox access with explicit TLS (STARTTLS) |
| **993** | IMAPS (Dovecot) | Mailbox access with implicit TLS |
| **110** | POP3 (Dovecot, opt-in) | POP3 mailbox retrieval with STARTTLS |
| **995** | POP3S (Dovecot, opt-in) | POP3 mailbox retrieval with implicit TLS |
| **4190** | ManageSieve (Dovecot, opt-in) | Remote Sieve mail filter management |

**Default Active Stack:** Postfix, Dovecot (IMAP + LMTP + Sieve + Quotas), Rspamd + Valkey, Cron, Rsyslog, Changedetector.  
**Opt-In Services:** ClamAV, Amavis, SpamAssassin, OpenDKIM, OpenDMARC, Policyd-SPF, Postgrey, PostSRSd (SRS), Fail2ban (requires `NET_ADMIN`), Fetchmail, Getmail6, MTA-STS daemon, SASLauthd, POP3, ManageSieve, Shared Mailboxes, LDAP/OAuth2.

---

## 6. Persistent Volumes (`compose.yaml`)

| Host Path (Default) | Container Path | Purpose |
| :--- | :--- | :--- |
| `./docker-data/dms/mail-data/` | `/var/mail/` | User mailboxes (Maildir / dbox) |
| `./docker-data/dms/mail-state/` | `/var/mail-state/` | Persistent runtime state (Postfix spool, Rspamd/Valkey, ClamAV DB, Fail2ban, etc.) |
| `./docker-data/dms/mail-logs/` | `/var/log/mail/` | Mail, ClamAV, Rspamd, and Fail2ban logs |
| `./docker-data/dms/config/` | `/tmp/docker-mailserver/` | User configs (`postfix-accounts.cf`, aliases, quotas, DKIM keys, overrides, `user-patches.sh`) |

---

## 7. Build, Testing & CI Workflow

- **Build:** `make build` runs `docker build --file Containerfile --tag mailserver-testing:ci .` (downloads pinned `jaq`, `rspamd`, and `fail2ban` packages with SHA-256 verification).
- **Lint:** `make lint` runs ShellCheck, Hadolint, and Zizmor inside a containerized linter image.
- **Test:** `make clean generate-accounts tests` runs BATS integration tests across `test/tests/serial/` and `test/tests/parallel/set{1..4}/` against the built Docker image.
- **Docs:** Built with Zensical (`docs/zensical.toml`) and deployed to GitHub Pages via `.github/workflows/docs-production-deploy.yml`.

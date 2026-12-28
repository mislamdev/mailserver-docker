# 1Panel (OpenResty) Reverse Proxy & SSL Mapping Guide

This stack is designed to integrate cleanly with **1Panel** without port conflicts on `80`/`443`.
By default, `deploy/compose.yaml` binds Roundcube (`127.0.0.1:8081`) and the Mail Control API (`127.0.0.1:8080`) strictly to localhost, while `docker-mailserver` binds mail ports (`25`, `143`, `465`, `587`, `993`) directly.

---

## 1. Map 1Panel SSL Certificate to `docker-mailserver`

1. In **1Panel**, go to **Websites → Certificates** and issue/manage the Let's Encrypt certificate for your mail FQDN (e.g., `mail.example.com` — or a wildcard `*.example.com`).
2. Enable **"Push certificate to local directory"** (or note the site's SSL folder) and set a stable host path, for example:
   ```text
   /opt/1panel/ssl/mailserver/
   ```
   containing:
   - `fullchain.pem`
   - `privkey.pem`
3. In `deploy/.env`, set:
   ```env
   DMS_SSL_TYPE=manual
   SSL_CERT_DIR=/opt/1panel/ssl/mailserver
   DMS_SSL_CERT_PATH=/etc/dms/custom-certs/fullchain.pem
   DMS_SSL_KEY_PATH=/etc/dms/custom-certs/privkey.pem
   ```
4. **Automatic Renewal:** Whenever 1Panel renews and pushes updated certificate files, `docker-mailserver`'s `changedetector` detects the file checksum change within seconds and hot-reloads Postfix and Dovecot with zero downtime.

---

## 2. Configure 1Panel Reverse Proxy Websites

### A. Webmail (`webmail.example.com` → `127.0.0.1:8081`)
1. In **1Panel → Websites → Create Website → Reverse Proxy**:
   - **Primary Domain:** `webmail.example.com`
   - **Proxy Address:** `http://127.0.0.1:8081`
   - Enable **HTTPS** using your 1Panel certificate.
2. In the website's **Configuration → Reverse Proxy** (or Nginx config), ensure upload size matches `ROUNDCUBE_MAX_UPLOAD`:
   ```nginx
   client_max_body_size 30m;
   ```

### B. Mail Control API (`api.mail.example.com` → `127.0.0.1:8080`)
1. Create a Reverse Proxy website:
   - **Primary Domain:** `api.mail.example.com`
   - **Proxy Address:** `http://127.0.0.1:8080`
   - Enable **HTTPS** using your 1Panel certificate.
2. Add SSE / WebSocket support for live mail log streaming (`/api/v1/system/logs/stream`):
   ```nginx
   location /api/v1/system/logs/stream {
       proxy_pass http://127.0.0.1:8080;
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

### C. Autoconfig, Autodiscover & MTA-STS (`autoconfig.*`, `autodiscover.*`, `mta-sts.*` → `127.0.0.1:8080`)
Create a Reverse Proxy website (or add these domains as aliases on the API proxy site) pointing to `http://127.0.0.1:8080` with HTTPS enabled so mail clients and external MTAs can fetch:
- `https://autoconfig.<domain>/.well-known/autoconfig/mail/config-v1.1.xml`
- `https://autodiscover.<domain>/autodiscover/autodiscover.xml`
- `https://mta-sts.<domain>/.well-known/mta-sts.txt`

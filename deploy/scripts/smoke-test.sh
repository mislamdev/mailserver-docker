#!/usr/bin/env bash
set -euo pipefail

# Live Docker Compose smoke test for Mail Server Stack (DMS + API + Roundcube)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -f "${DEPLOY_DIR}/.env" ]]; then
  echo "ERROR: ${DEPLOY_DIR}/.env not found. Copy .env.example to .env first." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${DEPLOY_DIR}/.env"

API_URL="http://${API_BIND_IP:-127.0.0.1}:${API_PORT:-8080}"
WEBMAIL_URL="http://${WEBMAIL_BIND_IP:-127.0.0.1}:${WEBMAIL_PORT:-8081}"

echo "==> 1. Checking docker-mailserver healthcheck..."
docker exec mailserver dms-healthcheck

echo "==> 2. Checking Mail Control API /api/v1/health..."
curl -fsS "${API_URL}/api/v1/health" | grep -q '"dms_healthy":true'

echo "==> 3. Checking authenticated /api/v1/system/status..."
curl -fsS -H "X-API-Key: ${API_ADMIN_KEY}" "${API_URL}/api/v1/system/status" | grep -q '"dms_healthy":true'

echo "==> 4. Checking Roundcube HTTP response..."
curl -fsSI "${WEBMAIL_URL}/" | head -n 1

echo "==> 5. Checking MTA-STS & Mozilla Autoconfig endpoints..."
curl -fsS "${API_URL}/.well-known/mta-sts.txt" | grep -q "version: STSv1"
curl -fsS "${API_URL}/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=test@${PRIMARY_DOMAIN:-example.test}" | grep -q "<clientConfig"

echo "ALL LIVE SMOKE CHECKS PASSED."

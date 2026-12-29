#!/usr/bin/env bash
set -euo pipefail

# Syncs a 1Panel-managed SSL certificate into SSL_CERT_DIR for docker-mailserver
# and verifies Postfix & Dovecot are serving TLS (eliminates Gmail "No encryption" warning).
#
# Usage:
#   ./scripts/sync-1panel-ssl.sh [/optional/path/to/1panel/ssl/dir]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -f "${DEPLOY_DIR}/.env" ]]; then
  echo "ERROR: ${DEPLOY_DIR}/.env not found." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${DEPLOY_DIR}/.env"

TARGET_DIR="${SSL_CERT_DIR:-${DEPLOY_DIR}/docker-data/certs}"
mkdir -p "${TARGET_DIR}"

# Candidate 1Panel SSL directories
CANDIDATES=()
if [[ -n "${1:-}" ]]; then
  CANDIDATES+=("$1")
fi
CANDIDATES+=(
  "/opt/1panel/ssl/mailserver"
  "/opt/1panel/apps/openresty/openresty/www/sites/${DMS_FQDN:-mail.example.test}/ssl"
  "/opt/1panel/apps/openresty/openresty/www/sites/api.${DMS_FQDN:-mail.example.test}/ssl"
  "/opt/1panel/apps/openresty/openresty/www/sites/${WEBMAIL_DOMAIN:-webmail.example.test}/ssl"
)

FOUND_DIR=""
for DIR in "${CANDIDATES[@]}"; do
  if [[ -s "${DIR}/fullchain.pem" && -s "${DIR}/privkey.pem" ]]; then
    FOUND_DIR="${DIR}"
    break
  fi
done

if [[ -z "${FOUND_DIR}" ]]; then
  echo "ERROR: Could not locate fullchain.pem + privkey.pem in any 1Panel directory." >&2
  echo "Pass the directory explicitly: $0 /path/to/ssl/dir" >&2
  exit 1
fi

echo "==> Found 1Panel certificate in: ${FOUND_DIR}"
if [[ "$(realpath "${FOUND_DIR}")" != "$(realpath "${TARGET_DIR}")" ]]; then
  cp -f "${FOUND_DIR}/fullchain.pem" "${TARGET_DIR}/fullchain.pem"
  cp -f "${FOUND_DIR}/privkey.pem" "${TARGET_DIR}/privkey.pem"
  chmod 644 "${TARGET_DIR}/fullchain.pem"
  chmod 600 "${TARGET_DIR}/privkey.pem"
  echo "==> Copied fullchain.pem & privkey.pem into ${TARGET_DIR}"
fi

if [[ "${DMS_SSL_TYPE:-}" != "manual" ]]; then
  echo "WARNING: DMS_SSL_TYPE in deploy/.env is '${DMS_SSL_TYPE:-empty}', not 'manual'."
  echo "Set DMS_SSL_TYPE=manual in deploy/.env, then run:"
  echo "  docker compose up -d --force-recreate mailserver roundcube"
  exit 1
fi

# Check if mailserver currently has TLS disabled (e.g. previously booted with DMS_SSL_TYPE=none)
CURRENT_LEVEL=$(docker exec mailserver postconf -h smtpd_tls_security_level 2>/dev/null || echo "none")
if [[ "${CURRENT_LEVEL}" == "none" ]]; then
  echo "==> mailserver still has smtpd_tls_security_level=none; recreating mailserver & roundcube..."
  COMPOSE_ARGS=(-f "${DEPLOY_DIR}/compose.yaml")
  [[ "${COMPOSE_FILE:-}" == *"compose.1panel.yaml"* ]] && COMPOSE_ARGS+=(-f "${DEPLOY_DIR}/compose.1panel.yaml")
  docker compose "${COMPOSE_ARGS[@]}" up -d --force-recreate mailserver roundcube
else
  echo "==> mailserver TLS is active (smtpd_tls_security_level=${CURRENT_LEVEL}); changedetector will hot-reload automatically."
fi

"${SCRIPT_DIR}/check-ssl.sh"

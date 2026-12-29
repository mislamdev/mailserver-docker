#!/usr/bin/env bash
set -euo pipefail

# First-time bootstrap helper for Mail Server Stack
# Creates the initial postmaster mailbox required by docker-mailserver if none exists yet,
# then starts all services cleanly.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -f "${DEPLOY_DIR}/.env" ]]; then
  echo "ERROR: ${DEPLOY_DIR}/.env not found. Copy .env.example to .env first." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${DEPLOY_DIR}/.env"

# Support 1Panel overlay automatically when COMPOSE_FILE is set in .env
COMPOSE_ARGS=(-f "${DEPLOY_DIR}/compose.yaml")
if [[ "${COMPOSE_FILE:-}" == *"compose.1panel.yaml"* ]]; then
  COMPOSE_ARGS+=(-f "${DEPLOY_DIR}/compose.1panel.yaml")
fi

ACCOUNTS_FILE="${DEPLOY_DIR}/docker-data/dms/config/postfix-accounts.cf"
mkdir -p "${DEPLOY_DIR}/docker-data/dms/config"

if [[ ! -s "${ACCOUNTS_FILE}" ]]; then
  POSTMASTER="${DMS_POSTMASTER_ADDRESS:-postmaster@${PRIMARY_DOMAIN:-example.test}}"
  INIT_PASS="${1:-$(openssl rand -base64 16 | tr -dc 'A-Za-z0-9' | head -c 16)}"

  echo "==> No mail accounts found. Creating initial account: ${POSTMASTER}"
  docker compose "${COMPOSE_ARGS[@]}" run --rm --no-deps --entrypoint setup \
    mailserver email add "${POSTMASTER}" "${INIT_PASS}"

  echo "================================================================"
  echo "Initial mailbox created (required by docker-mailserver on boot):"
  echo "  Email:    ${POSTMASTER}"
  echo "  Password: ${INIT_PASS}"
  echo "Save this password or change it later in the Mail Control Panel."
  echo "================================================================"
else
  echo "==> Existing mail accounts found in ${ACCOUNTS_FILE}; skipping initial account creation."
fi

echo "==> Starting full mail server stack..."
docker compose "${COMPOSE_ARGS[@]}" up -d --build

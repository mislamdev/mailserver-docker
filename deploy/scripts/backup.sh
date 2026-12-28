#!/usr/bin/env bash
set -euo pipefail

# Production backup script for Mail Server Stack
# Backs up DMS config, mailboxes, state, Roundcube SQLite DB, API SQLite DB, and .env

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-${DEPLOY_DIR}/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="${BACKUP_DIR}/mailserver-backup-${TIMESTAMP}.tar.gz"

mkdir -p "${BACKUP_DIR}"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

echo "==> Staging backup from ${DEPLOY_DIR}..."

# Safe SQLite online snapshots when sqlite3 is available
if command -v sqlite3 >/dev/null 2>&1; then
  if [[ -f "${DEPLOY_DIR}/docker-data/api/mail-api.db" ]]; then
    mkdir -p "${STAGE}/api"
    sqlite3 "${DEPLOY_DIR}/docker-data/api/mail-api.db" ".backup '${STAGE}/api/mail-api.db'"
  fi
  if [[ -f "${DEPLOY_DIR}/docker-data/roundcube/db/sqlite.db" ]]; then
    mkdir -p "${STAGE}/roundcube"
    sqlite3 "${DEPLOY_DIR}/docker-data/roundcube/db/sqlite.db" ".backup '${STAGE}/roundcube/sqlite.db'"
  fi
fi

ITEMS=()
[[ -f "${DEPLOY_DIR}/.env" ]] && ITEMS+=(".env")
[[ -d "${DEPLOY_DIR}/docker-data/dms/config" ]] && ITEMS+=("docker-data/dms/config")
[[ -d "${DEPLOY_DIR}/docker-data/dms/mail-data" ]] && ITEMS+=("docker-data/dms/mail-data")
[[ -d "${DEPLOY_DIR}/docker-data/dms/mail-state" ]] && ITEMS+=("docker-data/dms/mail-state")
[[ -d "${DEPLOY_DIR}/docker-data/roundcube/db" ]] && ITEMS+=("docker-data/roundcube/db")
[[ -d "${DEPLOY_DIR}/docker-data/api" ]] && ITEMS+=("docker-data/api")

if [[ ${#ITEMS[@]} -eq 0 ]]; then
  echo "ERROR: No data directories found under ${DEPLOY_DIR}." >&2
  exit 1
fi

tar -czf "${ARCHIVE}" -C "${DEPLOY_DIR}" "${ITEMS[@]}"
chmod 600 "${ARCHIVE}"

echo "==> Backup created: ${ARCHIVE} ($(du -h "${ARCHIVE}" | awk '{print $1}'))"

if [[ "${RETENTION_DAYS}" -gt 0 ]]; then
  find "${BACKUP_DIR}" -maxdepth 1 -name 'mailserver-backup-*.tar.gz' -type f -mtime "+${RETENTION_DAYS}" -delete
  echo "==> Pruned backups older than ${RETENTION_DAYS} days."
fi

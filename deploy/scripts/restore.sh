#!/usr/bin/env bash
set -euo pipefail

# Production restore script for Mail Server Stack
# Usage: ./restore.sh /path/to/mailserver-backup-YYYYMMDDTHHMMSSZ.tar.gz

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <backup-archive.tar.gz>" >&2
  exit 1
fi

ARCHIVE="$1"
if [[ ! -f "${ARCHIVE}" ]]; then
  echo "ERROR: Archive not found: ${ARCHIVE}" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "WARNING: This will stop the mail stack and overwrite data in ${DEPLOY_DIR}/docker-data/."
read -r -p "Continue with restore from '${ARCHIVE}'? [y/N] " CONFIRM
if [[ ! "${CONFIRM}" =~ ^[yY]$ ]]; then
  echo "Restore cancelled."
  exit 0
fi

echo "==> Stopping services..."
docker compose -f "${DEPLOY_DIR}/compose.yaml" down || true

echo "==> Extracting archive..."
tar -xzf "${ARCHIVE}" -C "${DEPLOY_DIR}"

echo "==> Starting services..."
docker compose -f "${DEPLOY_DIR}/compose.yaml" up -d

echo "==> Restore complete. Run ./deploy/scripts/smoke-test.sh to verify."

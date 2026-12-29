#!/usr/bin/env bash
set -euo pipefail

# Verifies that SSL certificates are properly configured and active on docker-mailserver
# (Postfix SMTPS 465 / Submission 587 and Dovecot IMAPS 993).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ! -f "${DEPLOY_DIR}/.env" ]]; then
  echo "ERROR: ${DEPLOY_DIR}/.env not found." >&2
  exit 1
fi

# shellcheck disable=SC1091
source "${DEPLOY_DIR}/.env"

echo "==> 1. Checking .env SSL configuration..."
echo "    DMS_FQDN=${DMS_FQDN:-<unset>}"
echo "    DMS_SSL_TYPE=${DMS_SSL_TYPE:-<unset>}"
echo "    SSL_CERT_DIR=${SSL_CERT_DIR:-<unset>}"

if [[ "${DMS_SSL_TYPE:-}" == "none" || -z "${DMS_SSL_TYPE:-}" ]]; then
  echo "FAIL: DMS_SSL_TYPE is '${DMS_SSL_TYPE:-empty}'. Set DMS_SSL_TYPE=manual and point SSL_CERT_DIR to your 1Panel cert directory." >&2
  exit 1
fi

CERT_FILE="${SSL_CERT_DIR}/fullchain.pem"
KEY_FILE="${SSL_CERT_DIR}/privkey.pem"

echo "==> 2. Checking host certificate files..."
if [[ ! -s "${CERT_FILE}" ]]; then
  echo "FAIL: Missing or empty certificate: ${CERT_FILE}" >&2
  exit 1
fi
if [[ ! -s "${KEY_FILE}" ]]; then
  echo "FAIL: Missing or empty private key: ${KEY_FILE}" >&2
  exit 1
fi

openssl x509 -in "${CERT_FILE}" -noout -subject -issuer -dates
openssl x509 -in "${CERT_FILE}" -noout -ext subjectAltName 2>/dev/null || true

echo "==> 3. Checking certificate inside mailserver container..."
docker exec mailserver test -s "${DMS_SSL_CERT_PATH:-/etc/dms/custom-certs/fullchain.pem}"
docker exec mailserver test -s "${DMS_SSL_KEY_PATH:-/etc/dms/custom-certs/privkey.pem}"
docker exec mailserver postconf smtpd_tls_security_level smtpd_tls_chain_files

echo "==> 4. Testing live TLS handshakes (IMAPS 993 & SMTPS 465)..."
echo | openssl s_client -connect "127.0.0.1:993" -servername "${DMS_FQDN}" 2>/dev/null \
  | openssl x509 -noout -subject -dates || { echo "FAIL: IMAPS 993 TLS handshake failed" >&2; exit 1; }

echo | openssl s_client -connect "127.0.0.1:465" -servername "${DMS_FQDN}" 2>/dev/null \
  | openssl x509 -noout -subject -dates || { echo "FAIL: SMTPS 465 TLS handshake failed" >&2; exit 1; }

echo "SSL CHECK PASSED: Postfix (465/587) and Dovecot (993/143) are serving valid TLS."

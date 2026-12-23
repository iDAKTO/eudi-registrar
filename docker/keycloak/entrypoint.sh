#!/bin/bash
# Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
# SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

set -euo pipefail

SECRETS_DIR="/secrets"
SECRETS_FILE="${SECRETS_DIR}/keycloak-test.env"
TEMPLATE_FILE="/opt/keycloak/realm-template/realm-eudi.json"
IMPORT_DIR="/opt/keycloak/data/import"
IMPORT_FILE="${IMPORT_DIR}/realm-eudi.json"

mkdir -p "${SECRETS_DIR}" "${IMPORT_DIR}"

if [ ! -f "${SECRETS_FILE}" ]; then
    echo "[keycloak-init] Secrets file missing. Generating random local credentials..."
    CLIENT_SECRET=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)
    ADMIN_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)
    OPERATOR_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)
    DECLARANT_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)
    UNVERIFIED_PASS=$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 24)

    cat << EOF > "${SECRETS_FILE}"
# Secrets generated automatically for the local environment and e2e tests
# This file is git-ignored and must NEVER be committed.
KEYCLOAK_CLIENT_SECRET=${CLIENT_SECRET}
KEYCLOAK_ADMIN_PASSWORD=${ADMIN_PASS}
KEYCLOAK_OPERATOR_PASSWORD=${OPERATOR_PASS}
KEYCLOAK_DECLARANT_PASSWORD=${DECLARANT_PASS}
KEYCLOAK_UNVERIFIED_PASSWORD=${UNVERIFIED_PASS}
EOF
    chmod 600 "${SECRETS_FILE}"
    echo "[keycloak-init] Secrets generated in ${SECRETS_FILE}"
fi

# Load the secrets
source "${SECRETS_FILE}"

echo "[keycloak-init] Injecting local secrets into the eudi test realm..."
while IFS= read -r line; do
    echo "$line"
    case "$line" in
        *\"clientId\":\ \"eudi-registrar\",*)
            echo "      \"secret\": \"${KEYCLOAK_CLIENT_SECRET}\","
            ;;
        *\"username\":\ \"admin@example.org\",*)
            echo "      \"credentials\": [{\"type\": \"password\", \"value\": \"${KEYCLOAK_ADMIN_PASSWORD}\", \"temporary\": false}],"
            ;;
        *\"username\":\ \"operator@example.org\",*)
            echo "      \"credentials\": [{\"type\": \"password\", \"value\": \"${KEYCLOAK_OPERATOR_PASSWORD}\", \"temporary\": false}],"
            ;;
        *\"username\":\ \"declarant@acme-bank.example\",*)
            echo "      \"credentials\": [{\"type\": \"password\", \"value\": \"${KEYCLOAK_DECLARANT_PASSWORD}\", \"temporary\": false}],"
            ;;
        *\"username\":\ \"unverified@example.org\",*)
            echo "      \"credentials\": [{\"type\": \"password\", \"value\": \"${KEYCLOAK_UNVERIFIED_PASSWORD}\", \"temporary\": false}],"
            ;;
    esac
done < "${TEMPLATE_FILE}" > "${IMPORT_FILE}"

echo "[keycloak-init] Starting Keycloak with realm import..."
exec /opt/keycloak/bin/kc.sh start-dev --import-realm

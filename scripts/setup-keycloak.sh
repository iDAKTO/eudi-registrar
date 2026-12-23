#!/bin/bash
# Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
# SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

SECRETS_DIR="${ROOT_DIR}/.secrets"
SECRETS_FILE="${SECRETS_DIR}/keycloak-test.env"

COMPOSE_FILE="${ROOT_DIR}/docker/keycloak/compose.yaml"

mkdir -p "${SECRETS_DIR}"

if [ ! -f "${SECRETS_FILE}" ]; then
    echo "[setup-keycloak] Generating local Keycloak secrets..."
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
    echo "[setup-keycloak] Secrets generated in ${SECRETS_FILE}"
fi

echo "[setup-keycloak] Starting the Keycloak container..."
docker compose -f "${COMPOSE_FILE}" up -d keycloak

echo "[setup-keycloak] Waiting for Keycloak to be available on http://localhost:8081..."
MAX_ATTEMPTS=40
ATTEMPT=0
UNTIL_READY=false

while [ $ATTEMPT -lt $MAX_ATTEMPTS ]; do
    if curl -s -f "http://localhost:8081/realms/eudi/.well-known/openid-configuration" > /dev/null 2>&1; then
        UNTIL_READY=true
        break
    fi
    ATTEMPT=$((ATTEMPT + 1))
    sleep 1
done

if [ "$UNTIL_READY" = true ]; then
    echo "[setup-keycloak] Keycloak is up and running."
else
    echo "[setup-keycloak] ERROR: Keycloak did not answer within the time limit." >&2
    docker compose -f "${COMPOSE_FILE}" logs keycloak
    exit 1
fi

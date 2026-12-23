# Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
# SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

.PHONY: all test test-postgres test-catalog-e2e test-keycloak-e2e build devpki run clean

all: test build

test:
	go test -count=1 ./...

# All tests, including those that need PostgreSQL, against a throwaway
# container. The packages share one database: they run one after the other (-p 1).
PG_TEST_CONTAINER ?= eudi-registrar-testpg
test-postgres:
	docker run -d --rm --name $(PG_TEST_CONTAINER) -e POSTGRES_USER=registrar_owner -e POSTGRES_PASSWORD=testpass \
		-e POSTGRES_DB=test_registrar -p 127.0.0.1:54329:5432 postgres:16-alpine
	@until docker exec $(PG_TEST_CONTAINER) pg_isready -q -U registrar_owner -d test_registrar; do sleep 1; done; sleep 2
	go test -count=1 -p 1 ./...; status=$$?; docker stop $(PG_TEST_CONTAINER) >/dev/null; exit $$status

# Integration tests against a running attestation catalogue (CATALOG_E2E_URL)
# or its sources (CATALOG_E2E_DIR).
# Scenario 4 (an SD-JWT attestation other than the PID) only runs when
# CATALOG_E2E_SDJWT_VCT and CATALOG_E2E_SDJWT_CLAIMS describe one offered by
# that catalogue.
test-catalog-e2e:
	go test -tags catalog_e2e -v -count=1 ./pkg/catalogclient -run "TestCatalogE2E_"

test-keycloak-e2e:
	./scripts/setup-keycloak.sh
	go test -tags keycloak_e2e -v -count=1 ./pkg/oidc -run TestKeycloakE2E

build:
	go build -o bin/registrar ./cmd/server

# Throwaway PKI for local development (dev/pki, never for production).
devpki:
	@test -d dev/pki || go run ./cmd/devpki -out dev/pki

# Local run: throwaway PKI, file storage and mock sign-in. The mock sign-in is
# for a workstation only; set REGISTRAR_AUTH_MODE=oidc and configure a provider
# to sign in through an identity provider.
run: devpki
	REGISTRAR_ENV=$${REGISTRAR_ENV:-local} REGISTRAR_AUTH_MODE=$${REGISTRAR_AUTH_MODE:-mock} go run ./cmd/server

clean:
	rm -rf bin/

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"html"
	"net/http"
	"strings"
)

// testAPIOpenAPI is the OpenAPI 3.1 description of the test API. It is kept
// apart from spec/ts5/openapi.yml, which is the ETSI TS5 normative contract.
const testAPIOpenAPI = `{
  "openapi": "3.1.0",
  "info": {
    "title": "EUDI Registrar test API",
    "version": "1.0.0",
    "description": "Register an entity with automatic acceptance and fetch its WRPAC and WRPRC. Only available when REGISTRAR_DEBUG_TOOLS=true outside production. Authenticate with an API key bound to an operator or admin account: Authorization: Bearer rk_... (created with 'registrar admin apikey create')."
  },
  "components": {
    "securitySchemes": {
      "apiKey": {"type": "http", "scheme": "bearer", "description": "Registrar API key (rk_...)"}
    },
    "parameters": {
      "id": {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}, "description": "Entity identifier, e.g. FR-SIREN-000000018"},
      "serial": {"name": "serial", "in": "query", "schema": {"type": "string"}, "description": "WRPAC serial (hex); defaults to the valid WRPAC"}
    },
    "schemas": {
      "CreateEntity": {
        "type": "object",
        "required": ["wrp"],
        "properties": {
          "wrp": {"type": "object", "description": "WalletRelyingParty, same JSON as POST /wrp (ETSI TS5 data model)"},
          "csr": {"type": "string", "description": "Optional PEM PKCS#10 CSR with an EC P-256 key. The WRPAC then certifies this key and the registrar keeps no private key. Subject and extensions always come from the registered entity."}
        }
      },
      "EntitySummary": {
        "type": "object",
        "properties": {
          "identifier": {"type": "string"},
          "status": {"type": "string"},
          "requestId": {"type": "string"},
          "wrpacSerial": {"type": "string"},
          "keyAvailable": {"type": "boolean", "description": "false when the WRPAC was issued from a CSR"},
          "certificates": {"type": "array", "items": {"type": "object"}},
          "links": {"type": "object", "additionalProperties": {"type": "string"}},
          "publicationPending": {"type": "boolean", "description": "only after a revocation: the certificates are revoked and recorded, the published lists were not updated at once"},
          "retryWithinSeconds": {"type": "integer", "description": "with publicationPending: the time within which the periodic job updates the lists"}
        }
      },
      "Error": {"type": "object", "properties": {"error": {"type": "string"}}}
    }
  },
  "security": [{"apiKey": []}],
  "paths": {
    "/api/v1/test/entities": {
      "post": {
        "summary": "Register an entity and accept it automatically (issues WRPAC and WRPRC)",
        "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/CreateEntity"}}}},
        "responses": {
          "201": {"description": "Entity registered", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EntitySummary"}}}},
          "400": {"description": "Invalid body or CSR"},
          "401": {"description": "Missing, invalid, expired or revoked API key"},
          "403": {"description": "Account is neither operator nor admin"},
          "409": {"description": "Entity already exists"},
          "422": {"description": "Submission rejected by the registration workflow"}
        }
      }
    },
    "/api/v1/test/entities/{id}": {
      "parameters": [{"$ref": "#/components/parameters/id"}],
      "get": {"summary": "Entity status and certificate history", "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EntitySummary"}}}}, "404": {"description": "Not found"}}},
      "delete": {"summary": "Revoke then purge the entity and everything attached to it", "responses": {"204": {"description": "Purged"}, "404": {"description": "Not found"}, "503": {"description": "The certificates are revoked but the published lists are not up to date yet: nothing was deleted; Retry-After says when to try again"}}}
    },
    "/api/v1/test/entities/{id}/wrpac": {
      "parameters": [{"$ref": "#/components/parameters/id"}, {"$ref": "#/components/parameters/serial"},
        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "pem"]}, "description": "pem returns the PEM chain as text"}],
      "get": {"summary": "WRPAC certificate and chain", "responses": {"200": {"description": "OK"}, "404": {"description": "No valid WRPAC"}}}
    },
    "/api/v1/test/entities/{id}/wrpac/key": {
      "parameters": [{"$ref": "#/components/parameters/id"}, {"$ref": "#/components/parameters/serial"},
        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["pem", "p12", "jwk"], "default": "pem"}},
        {"name": "password", "in": "query", "schema": {"type": "string"}, "description": "PKCS#12 password; when omitted a random one is generated and returned in the X-Pkcs12-Password response header"}],
      "post": {"summary": "WRPAC private key (server-generated keys only; can be fetched again in test mode)", "responses": {"200": {"description": "Key"}, "404": {"description": "No stored key (CSR issuance or purged by a portal download)"}}}
    },
    "/api/v1/test/entities/{id}/wrprc": {
      "parameters": [{"$ref": "#/components/parameters/id"},
        {"name": "all", "in": "query", "schema": {"type": "boolean"}, "description": "include revoked WRPRC"}],
      "get": {"summary": "WRPRC tokens (JWS) of the entity", "responses": {"200": {"description": "OK"}}}
    },
    "/api/v1/test/entities/{id}/revoke": {
      "parameters": [{"$ref": "#/components/parameters/id"}],
      "post": {"summary": "Revoke every valid WRPAC (CRL) and WRPRC (status list)",
        "requestBody": {"required": false, "content": {"application/json": {"schema": {"type": "object", "properties": {"reason": {"type": "string"}}}}}},
        "responses": {"200": {"description": "Revoked; when the published lists could not be updated at once the answer carries publicationPending and retryWithinSeconds, and the periodic job updates them", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EntitySummary"}}}}}}
    }
  }
}`

// HandleTestAPIOpenAPI serves GET /api/v1/test/openapi.json.
func (h *APIHandler) HandleTestAPIOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(testAPIOpenAPI))
}

// testAPIDocsSection is inserted in the /api page when the test API is enabled.
func (h *APIHandler) testAPIDocsSection() string {
	if !h.TestAPIEnabled() {
		return ""
	}
	base := html.EscapeString(h.publicURL)
	s := `
    <div class="endpoint-card">
      <div class="endpoint-header">
        <span class="method-get">TEST</span>
        <span class="endpoint-path">/api/v1/test/*</span>
        <span class="endpoint-summary">Test API (debug tools only)</span>
      </div>
      <div class="endpoint-body">
        <p>Register an entity with automatic acceptance, then fetch its WRPAC, private key and WRPRC. Requires an API key of an operator or admin account (<code>registrar admin apikey create</code>). Specification: <a href="/api/v1/test/openapi.json">/api/v1/test/openapi.json</a>.</p>
        <strong>cURL example:</strong>
        <pre>export RK=rk_...
curl -s -H "Authorization: Bearer $RK" -H 'Content-Type: application/json' \
  -d @entity.json "{{BASE}}/api/v1/test/entities"
curl -s -H "Authorization: Bearer $RK" "{{BASE}}/api/v1/test/entities/FR-SIREN-000000018/wrpac?format=pem"
curl -s -X POST -H "Authorization: Bearer $RK" "{{BASE}}/api/v1/test/entities/FR-SIREN-000000018/wrpac/key?format=pem"
curl -s -H "Authorization: Bearer $RK" "{{BASE}}/api/v1/test/entities/FR-SIREN-000000018/wrprc"</pre>
      </div>
    </div>
`
	return strings.ReplaceAll(s, "{{BASE}}", base)
}

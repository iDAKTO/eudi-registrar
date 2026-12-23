// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/api"
)

// TestAPI_Endpoints covers articles 3(1)-(2), 3(5), Annex I points 1-2, 5, 7,
// 8, 10, 11 and Annex II §1, §2.1(a), §2.2. It checks GET /wrp/{identifier}:
// signed JSON response (compact JWS with x5c), presence of the Annex I
// information cited, and absence of the address.
func TestAPI_Endpoints(t *testing.T) {
	router, _, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000018", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /wrp/FR-SIREN-000000018: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/jwt" {
		t.Errorf("Content-Type %q, want application/jwt", ct)
	}

	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatalf("invalid JWS signature: %v", err)
	}
	if x5c, ok := parsed.HeaderRaw["x5c"].([]any); !ok || len(x5c) == 0 {
		t.Errorf("x5c header missing")
	}

	raw, err := json.Marshal(parsed.PayloadRaw["data"])
	if err != nil {
		t.Fatalf("data: %v", err)
	}
	checkNoForbiddenKeys(t, raw, "GET /wrp/{identifier}")

	var wrp struct {
		Identifier string `json:"identifier"`
		LegalName  string `json:"legalName"`
		TradeName  string `json:"tradeName"`
		URL        string `json:"url"`
		Country    string `json:"country"`
		IsPSB      *bool  `json:"isPSB"`
		Contact    *struct {
			Email string `json:"email"`
		} `json:"contact"`
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
		Services []struct {
			ServiceIdentifier string `json:"serviceIdentifier"`
			// Public format: list of lists of multilingual strings.
			ServiceDescription [][]struct {
				Value string `json:"value"`
			} `json:"srvDescription"`
			IntendedUses []struct {
				Purpose []struct {
					Value string `json:"value"`
				} `json:"purpose"`
			} `json:"intendedUses"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &wrp); err != nil {
		t.Fatalf("decoding data: %v", err)
	}

	if wrp.Identifier != "FR-SIREN-000000018" {
		t.Errorf("identifier %q", wrp.Identifier)
	}
	if wrp.LegalName == "" || wrp.TradeName == "" {
		t.Errorf("Annex I points 1-2: legal name %q, trade name %q", wrp.LegalName, wrp.TradeName)
	}
	if len(wrp.Identifiers) == 0 || wrp.Country != "FR" {
		t.Errorf("Annex I points 3 and 6: identifiers %v, country %q", wrp.Identifiers, wrp.Country)
	}
	if wrp.URL == "" {
		t.Errorf("Annex I point 5: URL missing")
	}
	if wrp.Contact == nil || wrp.Contact.Email == "" {
		t.Errorf("Annex I point 7: contact missing")
	}
	if wrp.IsPSB == nil {
		t.Errorf("Annex I point 11: isPSB missing")
	}
	if len(wrp.Services) == 0 {
		t.Fatalf("no service")
	}
	srv := wrp.Services[0]
	if len(srv.ServiceDescription) == 0 || len(srv.ServiceDescription[0]) == 0 || srv.ServiceDescription[0][0].Value == "" {
		t.Errorf("Annex I point 8: service description missing")
	}
	if len(srv.IntendedUses) == 0 || len(srv.IntendedUses[0].Purpose) == 0 || srv.IntendedUses[0].Purpose[0].Value == "" {
		t.Errorf("Annex I point 10: intended use description missing")
	}
}

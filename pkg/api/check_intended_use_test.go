// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
)

// The parameters of the intended-use check are bounded, and the details of the signed answer
// never repeat text the caller sent.
func TestAPI_IntendedUseCheckBoundsItsParametersAndDoesNotEchoThemInDetails(t *testing.T) {
	router, _, _ := setupTestServer(t)
	get := func(q url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+q.Encode(), nil))
		return rec
	}

	for _, name := range []string{"serviceidentifier", "intendeduseidentifier", "credentialformat", "claimpath", "credentialmeta", "policyurl"} {
		q := url.Values{"identifier": {"FR-SIREN-000000018"}, name: {strings.Repeat("A", 4000)}}
		if rec := get(q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s of 4000 characters: got %d, want 400", name, rec.Code)
		}
	}
	if rec := get(url.Values{"identifier": {strings.Repeat("F", 600)}}); rec.Code != http.StatusBadRequest {
		t.Errorf("identifier of 600 characters: got %d, want 400", rec.Code)
	}

	// A policy URL that does not match: the details do not repeat it.
	const marker = "https://caller-chosen.example/<script>marker</script>"
	rec := get(url.Values{"identifier": {"FR-SIREN-000000018"}, "policyurl": {marker}})
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	data := parsed.PayloadRaw["data"].(map[string]any)
	details, _ := data["details"].(string)
	if details == "" || strings.Contains(details, "caller-chosen") || strings.Contains(details, "marker") {
		t.Fatalf("details = %q: it must say what failed without repeating the caller's text", details)
	}
	if data["valid"] != false {
		t.Fatalf("a policy that does not match must not be valid: %v", data["valid"])
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The status list is served under the media type that the Token Status List specification names for
// the JWT form, on both of its addresses.
func TestStatusList_IsServedAsStatuslistJWT(t *testing.T) {
	router, _, _ := setupTestServer(t)
	for _, path := range []string{"/status/wrprc.jwt", "/status/wrprc"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: HTTP %d: %s", path, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/statuslist+jwt" {
			t.Errorf("GET %s: Content-Type %q, want application/statuslist+jwt", path, ct)
		}
	}
}

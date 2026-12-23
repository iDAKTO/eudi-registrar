// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// A request that fails the CSRF check is refused by the handler and is not counted: a page of
// another site cannot use up the filing quota of a signed-in declarant.
func TestFilingLimiter_DoesNotCountARequestThatFailsTheCSRFCheck(t *testing.T) {
	lim := newFilingLimiter(filingsPerMinute)
	handled := 0
	next := func(w http.ResponseWriter, r *http.Request) { handled++; w.WriteHeader(http.StatusSeeOther) }
	csrfOK := func(r *http.Request) bool { return r.Header.Get("X-Test-CSRF") == "valid" }
	h := lim.wrapIfValid(csrfOK, next)
	user := &model.User{Username: "declarant@example.org", Role: model.RoleDeclarant}
	do := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", nil)
		req = req.WithContext(auth.WithSession(req.Context(), user, "session"))
		if token != "" {
			req.Header.Set("X-Test-CSRF", token)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code
	}
	for i := 0; i < 5*filingsPerMinute; i++ {
		do("forged")
	}
	if handled != 5*filingsPerMinute {
		t.Fatalf("a request that fails the check must reach the handler, which refuses it: %d calls", handled)
	}
	for i := 1; i <= filingsPerMinute; i++ {
		if code := do("valid"); code == http.StatusTooManyRequests {
			t.Fatalf("valid filing %d refused: the forged requests used up the quota", i)
		}
	}
	if code := do("valid"); code != http.StatusTooManyRequests {
		t.Fatalf("the filing beyond the quota: %d, want 429", code)
	}
}

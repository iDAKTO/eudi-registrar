// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// deniedStatus reports whether the answer is a refusal of an unauthorised caller: 401, 403 or 404,
// or a redirect to the sign-in page.
func deniedStatus(code int, location string) bool {
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return true
	case http.StatusSeeOther, http.StatusFound:
		return strings.HasPrefix(location, "/login")
	}
	return false
}

func containsCode(codes []int, code int) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

// The authorisation matrix: every route of the router (see routeTable) called by every caller, in
// both sign-in modes. A caller the row lets through must get one of the codes of the row (the
// handler ran); every other caller must be stopped (401, 403, 404, or a redirect to the sign-in
// page). The business result is not asserted.
func groupAuthorisationMatrix_EveryRouteEveryCaller(t *testing.T, reg *signInRegister) {
	cells, rows := 0, 0
	for _, row := range routeTable {
		if row.special {
			continue
		}
		rows++
		for _, role := range everyone {
			rec := reg.Serve(reg.RowRequest(row, role))
			cells++
			code, location := rec.Code, rec.Header().Get("Location")
			if row.allowed(reg.Mode, role) {
				if !containsCode(row.pass, code) {
					t.Errorf("%s as %s: HTTP %d (-> %q), want one of %v: this caller must get past the authorisation of the route", row.pattern, role, code, location, row.pass)
				}
			} else if !deniedStatus(code, location) {
				t.Errorf("%s as %s: HTTP %d (-> %q), want a refusal (401, 403, 404 or a redirect to /login): this caller must not get past the authorisation", row.pattern, role, code, location)
			}
		}
	}
	t.Logf("%s mode: %d cells (%d rows x %d callers)", reg.Mode, cells, rows, len(everyone))
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"testing"
)

// The error pages carry the sign-out form with the CSRF token of the session, so that
// signing out from there works.
func TestErrorPages_SignOutCarriesTheSessionToken(t *testing.T) {
	reForm := regexp.MustCompile(`(?s)<form[^>]*action="/logout[^"]*"[^>]*>(.*?)</form>`)
	reToken := regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)
			// A staff member on the declarant's domain page: an error page (HTTP 403).
			rec := e.do(http.MethodGet, "/declarant/domains?wrp="+guardWRPA, "oscar", nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("HTTP %d, want the 403 error page", rec.Code)
			}
			forms := reForm.FindAllStringSubmatch(rec.Body.String(), -1)
			if len(forms) == 0 {
				t.Fatal("the error page has no sign-out form")
			}
			want := e.authSvc.GenerateCSRFToken(e.token("oscar"))
			for _, f := range forms {
				if m := reToken.FindStringSubmatch(f[1]); m == nil || m[1] != want {
					t.Errorf("the sign-out form of the error page does not carry the token of the session: %q", f[1])
				}
			}
			// The token works.
			out := e.do(http.MethodPost, "/logout", "oscar", url.Values{"csrf_token": {want}})
			if out.Code != http.StatusSeeOther {
				t.Errorf("sign-out from the error page: HTTP %d, want 303", out.Code)
			}
		})
	}
}

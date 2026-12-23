// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// Signing out is a POST with the CSRF token of the session. A GET, which another
// site can trigger with a link, an image or a redirect, changes nothing.
func TestLogout_IsAPostWithTheCSRFToken(t *testing.T) {
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)

			// GET: harmless, whatever the headers say.
			rec := e.do(http.MethodGet, "/logout", "alice", nil)
			if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/?") {
				t.Errorf("GET /logout: HTTP %d to %q, want 303 to the home page", rec.Code, rec.Header().Get("Location"))
			}
			for _, c := range rec.Result().Cookies() {
				if c.MaxAge < 0 {
					t.Errorf("GET /logout cleared the cookie %s", c.Name)
				}
			}
			if rec := e.do(http.MethodGet, "/declarant", "alice", nil); rec.Code != http.StatusOK {
				t.Errorf("the session did not survive GET /logout: HTTP %d", rec.Code)
			}

			// POST without the token, or with another one: refused, the session is kept.
			for name, form := range map[string]url.Values{
				"no token":                 {"csrf_token": {""}},
				"wrong token":              {"csrf_token": {strings.Repeat("0", 64)}},
				"token of another session": {"csrf_token": {e.authSvc.GenerateCSRFToken(e.token("bob"))}},
			} {
				rec := e.do(http.MethodPost, "/logout", "alice", form)
				if rec.Code != http.StatusForbidden {
					t.Errorf("POST /logout with %s: HTTP %d, want 403", name, rec.Code)
				}
				for _, c := range rec.Result().Cookies() {
					if c.MaxAge < 0 {
						t.Errorf("POST /logout with %s cleared the cookie %s", name, c.Name)
					}
				}
			}

			// POST with the token: signed out.
			rec = e.do(http.MethodPost, "/logout", "alice", nil)
			if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
				t.Errorf("POST /logout: HTTP %d to %q, want 303 to /login", rec.Code, rec.Header().Get("Location"))
			}
			cleared := false
			for _, c := range rec.Result().Cookies() {
				cleared = cleared || (c.Name == "session_token" && c.MaxAge < 0)
			}
			if !cleared {
				t.Errorf("POST /logout did not clear the session cookie")
			}
		})
	}
}

// Every page of the layout of a signed-in user offers sign-out as a form with the
// token of the session, in every shipped theme, and no link that signs out.
func TestLayouts_SignOutIsAFormWithTheSessionToken(t *testing.T) {
	reForm := regexp.MustCompile(`(?s)<form[^>]*action="/logout[^"]*"[^>]*>(.*?)</form>`)
	reToken := regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)
			req := e.seedRequest("req-layout", guardWRPA, "UPDATE_IDENTITY", "UNDER_REVIEW", "alice")

			pages := []struct{ path, user string }{
				{"/", "alice"}, {"/services", "alice"},
				{"/services/" + guardWRPA + "/srv-acme", "alice"}, {"/wrp/" + guardWRPA, "alice"},
				{"/trust", "alice"}, {"/registration-policy", "alice"}, {"/accessibility", "alice"},
				{"/legal-notice", "alice"}, {"/personal-data", "alice"}, {"/cookies", "alice"},
				{"/declarant", "alice"}, {"/declarant/new-request", "alice"},
				{"/declarant/domains?wrp=" + guardWRPA, "alice"}, {"/declarant/certificates?wrp=" + guardWRPA, "alice"},
				{"/declarant/requests/" + req.RequestID, "alice"},
				{"/operator", "oscar"}, {"/operator/surveillance", "oscar"},
				{"/operator/requests/" + req.RequestID, "oscar"}, {"/operator/wrp/" + guardWRPA, "oscar"},
				{"/admin/accounts", "ada"}, {"/admin/oidc", "ada"}, {"/admin/audit", "ada"},
			}
			for _, p := range pages {
				rec := e.do(http.MethodGet, p.path, p.user, nil)
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s as %s: HTTP %d", p.path, p.user, rec.Code)
					continue
				}
				body := rec.Body.String()
				forms := reForm.FindAllStringSubmatch(body, -1)
				if len(forms) == 0 {
					// The public pages that do not know the signed-in user offer no sign-out at all.
					if strings.Contains(body, `href="/logout`) || strings.Contains(strings.ToLower(body), "sign out") {
						t.Errorf("GET %s: sign-out offered without a form", p.path)
					}
					if !strings.HasPrefix(p.path, "/declarant") && !strings.HasPrefix(p.path, "/operator") && !strings.HasPrefix(p.path, "/admin") {
						continue
					}
					t.Errorf("GET %s: no sign-out form", p.path)
					continue
				}
				want := e.authSvc.GenerateCSRFToken(e.token(p.user))
				for _, f := range forms {
					if m := reToken.FindStringSubmatch(f[1]); m == nil || m[1] != want {
						t.Errorf("GET %s: the sign-out form does not carry the token of the session: %q", p.path, f[1])
					}
				}
				if strings.Contains(body, `href="/logout`) {
					t.Errorf("GET %s: a link signs out with a GET", p.path)
				}
			}
		})
	}
}

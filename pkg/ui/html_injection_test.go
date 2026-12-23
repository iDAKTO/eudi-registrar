// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// Whatever a registered record contains, the pages never emit it as markup. The record is
// written straight to storage, as data registered before the format checks would be.
func TestPublicPages_StoredValuesAreNeverMarkup(t *testing.T) {
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)

			const payload = `<img src=x onerror=alert(1)>`
			wrp := e.wrp(guardWRPA)
			wrp.TradeName = "Acme " + payload
			srv := &wrp.Services[0]
			srv.ServiceTradeName = "Onboarding " + payload
			srv.Entitlements = append(srv.Entitlements, payload)
			srv.SubEntitlements = []string{payload}
			srv.ProvidesAttestations = []model.ProvidedAttestation{{Format: payload, Type: payload}}
			use := &srv.IntendedUses[0]
			use.Purpose = []model.LanguageString{{Lang: "en", Value: payload}, {Lang: "fr", Value: payload}}
			use.Credentials = []model.Credential{{
				Format: payload,
				Type:   payload,
				Claims: []model.Claim{{Path: []any{payload}}},
			}}
			if err := e.fileRepo.SaveWRP(wrp); err != nil {
				t.Fatalf("SaveWRP: %v", err)
			}

			pages := []struct{ path, user string }{
				{"/", ""},
				{"/wrp/" + guardWRPA, ""},
				{"/services/" + guardWRPA + "/" + srv.ServiceIdentifier, ""},
				{"/declarant", "alice"},
				{"/declarant/certificates?wrp=" + guardWRPA, "alice"},
				{"/operator", "oscar"},
				{"/declarant/new-request?from_wrp=" + guardWRPA + "&service_id=" + srv.ServiceIdentifier, "alice"},
			}
			for _, p := range pages {
				req := httptest.NewRequest(http.MethodGet, p.path, nil)
				req.Header.Set("Accept", "text/html")
				if p.user != "" {
					req.AddCookie(&http.Cookie{Name: "session_token", Value: e.token(p.user)})
				}
				rec := httptest.NewRecorder()
				e.router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s: HTTP %d", p.path, rec.Code)
					continue
				}
				body := rec.Body.String()
				// A stored value may be embedded as data (JSON in a script
				// element: "\u003cimg"), never as markup.
				if strings.Contains(body, "<img src=x") {
					i := strings.Index(body, "<img src=x")
					from := max(i-120, 0)
					t.Errorf("GET %s: a stored value is emitted as markup: …%s…", p.path, body[from:min(i+60, len(body))])
				}
			}

			// The detail pages do show the value, escaped.
			req := httptest.NewRequest(http.MethodGet, "/services/"+guardWRPA+"/"+srv.ServiceIdentifier, nil)
			req.Header.Set("Accept", "text/html")
			rec := httptest.NewRecorder()
			e.router.ServeHTTP(rec, req)
			if !strings.Contains(rec.Body.String(), "&lt;img src=x") {
				t.Errorf("the service page does not show the stored value at all: the test would prove nothing")
			}
		})
	}
}

var (
	reScriptBlock = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	reScriptOpen  = regexp.MustCompile(`(?i)<script[\s>]`)
	reScriptClose = regexp.MustCompile(`(?i)</script`)
)

// embeddedJSON returns the content of the <script type="application/json"> element with the id.
func embeddedJSON(t *testing.T, body, id string) string {
	t.Helper()
	for _, m := range reScriptBlock.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], `id="`+id+`"`) {
			return m[2]
		}
	}
	t.Fatalf("the page has no script element %q", id)
	return ""
}

// The new-request wizard embeds the registered intended uses of the organisation
// as data and rebuilds them in the browser. A registered record can hold anything
// (it is written to storage directly here, as data registered before the format
// checks would be): the embedded data must stay data, whatever it contains.
func TestNewRequestWizard_StoredValuesCannotBreakOutOfTheirScript(t *testing.T) {
	payloads := []string{
		`<img src=x onerror=alert(1)>`,
		`</script><script>alert(1)</script>`,
		`<!--<script>alert(1)`,
		"line\u2028separator\u2029",
		`"></code><img src=x onerror=alert(1)>`,
	}
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)

			wrp := e.wrp(guardWRPA)
			srv := &wrp.Services[0]
			srv.Entitlements = append(srv.Entitlements, payloads[0])
			srv.SubEntitlements = []string{payloads[1], payloads[2]}
			srv.ProvidesAttestations = []model.ProvidedAttestation{{Format: payloads[0], Type: payloads[1]}}
			srv.IntendedUses[0].Credentials = []model.Credential{{
				Format: payloads[0],
				Type:   payloads[1],
				Claims: []model.Claim{{Path: []any{payloads[0], payloads[3], payloads[4]}}, {Path: []any{payloads[2]}}},
			}}
			if err := e.fileRepo.SaveWRP(wrp); err != nil {
				t.Fatalf("SaveWRP: %v", err)
			}

			rec := e.do(http.MethodGet, "/declarant/new-request?from_wrp="+guardWRPA+"&service_id="+srv.ServiceIdentifier, "alice", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET wizard: HTTP %d", rec.Code)
			}
			body := rec.Body.String()

			// The page does not contain the payloads in any decoded form.
			for _, bad := range []string{"<img src=x", "alert(1)</script>", "<script>alert", "<!--"} {
				if strings.Contains(body, bad) {
					i := strings.Index(body, bad)
					t.Errorf("the page contains %q: …%s…", bad, body[max(i-100, 0):min(i+100, len(body))])
				}
			}
			if strings.ContainsAny(body, "\u2028\u2029") {
				t.Errorf("the page contains a raw line separator")
			}
			// Every script element that opens is closed by the page itself, and only once.
			if o, c := len(reScriptOpen.FindAllString(body, -1)), len(reScriptClose.FindAllString(body, -1)); o != c {
				t.Errorf("script elements opened: %d, closed: %d", o, c)
			}

			// The two data elements carry the values, escaped, and decode to them.
			creds := embeddedJSON(t, body, "initial-credentials-data")
			if strings.ContainsAny(creds, "<>&") {
				t.Errorf("credentials data is not escaped: %s", creds)
			}
			var gotCreds []model.Credential
			if err := json.Unmarshal([]byte(creds), &gotCreds); err != nil {
				t.Fatalf("credentials data is not JSON (%v): %s", err, creds)
			}
			if len(gotCreds) != 1 || gotCreds[0].Type != payloads[1] || gotCreds[0].Format != payloads[0] ||
				len(gotCreds[0].Claims) != 2 || gotCreds[0].Claims[0].Path[0] != payloads[0] {
				t.Errorf("the data does not round-trip (the test would prove nothing): %+v", gotCreds)
			}

			provided := embeddedJSON(t, body, "initial-provided-data")
			if strings.ContainsAny(provided, "<>&") {
				t.Errorf("provided data is not escaped: %s", provided)
			}
			var gotProvided struct {
				Entitlements        []string `json:"entitlements"`
				SubEntitlements     []string `json:"sub_entitlements"`
				ProvidedAttestation []struct {
					Format string `json:"format"`
					Type   string `json:"type"`
				} `json:"provided_attestations"`
			}
			if err := json.Unmarshal([]byte(provided), &gotProvided); err != nil {
				t.Fatalf("provided data is not JSON (%v): %s", err, provided)
			}
			if len(gotProvided.SubEntitlements) != 2 || gotProvided.SubEntitlements[0] != payloads[1] ||
				len(gotProvided.ProvidedAttestation) != 1 || gotProvided.ProvidedAttestation[0].Format != payloads[0] {
				t.Errorf("the provided data does not round-trip: %+v", gotProvided)
			}

			// The executable scripts carry no stored value at all.
			for _, m := range reScriptBlock.FindAllStringSubmatch(body, -1) {
				if strings.Contains(m[1], "application/json") {
					continue
				}
				if strings.Contains(m[2], "alert(1)") || strings.Contains(m[2], "onerror") {
					t.Errorf("an executable script contains a stored value")
				}
			}
		})
	}
}

// Operators and administrators review requests; the wizard is the declarant's.
func TestNewRequestWizard_StaffAreRefused(t *testing.T) {
	e := setupGuardEnv(t, false)
	for _, user := range []string{"oscar", "ada"} {
		for _, path := range []string{
			"/declarant/new-request",
			"/declarant/new-request?from_wrp=" + guardWRPA + "&service_id=srv-acme",
		} {
			if rec := e.do(http.MethodGet, path, user, nil); rec.Code != http.StatusForbidden {
				t.Errorf("%s GET %s: HTTP %d, want 403", user, path, rec.Code)
			}
		}
		if rec := e.do(http.MethodPost, "/declarant/new-request", user, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s POST: HTTP %d, want 403", user, rec.Code)
		}
	}
	if rec := e.do(http.MethodGet, "/declarant/new-request?from_wrp="+guardWRPA, "alice", nil); rec.Code != http.StatusOK {
		t.Errorf("declarant GET: HTTP %d, want 200", rec.Code)
	}

	// The wizard's existence check of an identifier is for the wizard's users only.
	const check = "/api/v1/ui/identifier-check?country=FR&type=SIREN&value=000000018"
	for _, user := range []string{"oscar", "ada", ""} {
		if rec := e.do(http.MethodGet, check, user, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("%q identifier check: HTTP %d, want 401 or 403", user, rec.Code)
		}
	}
	if rec := e.do(http.MethodGet, check, "carol", nil); rec.Code != http.StatusOK {
		t.Errorf("declarant identifier check: HTTP %d, want 200", rec.Code)
	}
}

// regexpFirst returns the first match of the expression in s, or fails.
func regexpFirst(t *testing.T, expr, s string) string {
	t.Helper()
	m := regexp.MustCompile(expr).FindString(s)
	if m == "" {
		t.Fatalf("no match for %s", expr)
	}
	return m
}

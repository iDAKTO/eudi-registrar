// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
)

// The general access policy has one text, the one of the translation catalogue, whatever the
// client asks for: a browser, a crawler, a script or a wallet that sends no Accept header, or
// */*, or JSON. No client is given a second copy of the wording that says more than the page.
func TestGeneralAccessPolicy_OneTextForEveryClient(t *testing.T) {
	want := html.EscapeString(i18n.T("en", "legal.access_policy.commitment_heading"))
	forbidden := []string{"guarantee", "Compliant with ETSI", "formally and bindingly"}
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, role := range []string{"anonymous", "declarant", "operator"} {
			var first string
			for _, accept := range []string{"", "*/*", "text/html", "application/json", "application/jwt", "text/plain"} {
				req := reg.NewRequest(role, http.MethodGet, "/policies/general-access", nil)
				if accept != "" {
					req.Header.Set("Accept", accept)
				}
				rec := reg.Serve(req)
				who := role + ", Accept " + accept
				if rec.Code != http.StatusOK {
					t.Errorf("%s: HTTP %d", who, rec.Code)
					continue
				}
				body := rec.Body.String()
				if !strings.Contains(body, want) {
					t.Errorf("%s: the page does not carry the text of the catalogue (%q)", who, want)
				}
				for _, bad := range forbidden {
					if strings.Contains(strings.ToLower(body), strings.ToLower(bad)) {
						t.Errorf("%s: the page says %q", who, bad)
					}
				}
				if vary := rec.Header().Get("Vary"); strings.Contains(vary, "Accept") && !strings.Contains(vary, "Accept-Language") {
					t.Errorf("%s: Vary: %s, but the answer does not depend on Accept", who, vary)
				}
				if role == "anonymous" {
					if first == "" {
						first = body
					} else if body != first {
						t.Errorf("%s: the answer differs from the answer to the first client", who)
					}
				}
			}
		}
	})
}

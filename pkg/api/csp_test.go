// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The content security policy of the portal allows script from the origin only:
// no inline script, no inline event handler, no eval.
func TestSecurityHeaders_ScriptPolicyIsStrict(t *testing.T) {
	h := withSecurityHeaders(false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, target := range []string{"/", "/login", "/declarant"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		csp := rec.Header().Get("Content-Security-Policy")
		var scriptSrc string
		for _, d := range strings.Split(csp, ";") {
			d = strings.TrimSpace(d)
			if strings.HasPrefix(d, "script-src") {
				scriptSrc = d
			}
		}
		if scriptSrc != "script-src 'self'" {
			t.Errorf("%s: script-src directive %q in %q, want exactly \"script-src 'self'\"", target, scriptSrc, csp)
		}
		for _, bad := range []string{"unsafe-inline", "unsafe-eval", "script-src-attr", "*"} {
			if strings.Contains(scriptSrc, bad) {
				t.Errorf("%s: script-src contains %q", target, bad)
			}
		}
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "object-src 'none'") {
			t.Errorf("%s: policy %q lost its other directives", target, csp)
		}
	}
}

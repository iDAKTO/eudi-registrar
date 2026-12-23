// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// Where the themed error page leads back to: the portal of the signed-in role (not always the
// declarant's), the home page for a caller who is not signed in, and the request itself when the
// refused call was an action on a request.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestErrorPage_BackLinkFollowsTheRole(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for role, want := range map[string]string{
			"anonymous": "/",
			"declarant": "/declarant",
			"operator":  "/operator",
			"admin":     "/admin/accounts",
		} {
			rec, doc := pageOf(t, reg, role, "/no-such-page?lang=en")
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s: HTTP %d, want 404", role, rec.Code)
			}
			boxes := findAll(doc, byClass("error-alert"))
			if len(boxes) != 1 {
				t.Errorf("%s: %d error boxes, want 1", role, len(boxes))
				continue
			}
			found := false
			for _, got := range hrefsIn(boxes[0]) {
				path, _, _ := strings.Cut(got, "?")
				if path == want {
					found = true
				}
				if path == "/declarant" && want != "/declarant" {
					t.Errorf("%s: the error page leads back to the declarant portal (%s)", role, got)
				}
			}
			if !found {
				t.Errorf("%s: no link to %s on the error page: %v", role, want, hrefsIn(boxes[0]))
			}
		}
	})
}

// A second decision on a request already decided is answered with a page that leads back to the
// request, which shows how it ended.
func TestErrorPage_RefusedActionOnARequestLeadsBackToIt(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		target := "/operator/requests/" + reg.IDs.OwnRequest + "/decision"
		form := url.Values{"action": {"REFUSE"}, "refusal_reason": {"Not eligible."}}
		first := reg.NewRequest("operator", http.MethodPost, target, form)
		first.Header.Set("Accept", "text/html")
		if rec := reg.Serve(first); rec.Code != http.StatusSeeOther {
			t.Fatalf("first decision: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		second := reg.NewRequest("operator", http.MethodPost, target, form)
		second.Header.Set("Accept", "text/html")
		rec := reg.Serve(second)
		if rec.Code != http.StatusConflict {
			t.Fatalf("second decision: HTTP %d, want 409", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `id="error-back-request"`) || !strings.Contains(rec.Body.String(), `href="/operator/requests/`+reg.IDs.OwnRequest+`"`) {
			t.Errorf("the 409 page has no link back to the request: %s", rec.Body.String())
		}
	})
}

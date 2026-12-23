// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// A comment that the operator publishes is shown, escaped and without the name of the operator, to
// the declarants of the organisation of the request and to nobody else; an internal comment is
// shown to none of them.
func TestPublishedOperatorComment_IsShownToTheOwnersOnly(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-comments", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	post := func(msg string, internal ...string) {
		t.Helper()
		f := url.Values{"comment_message": {msg}}
		if len(internal) > 0 {
			f["is_internal"] = internal
		}
		if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/comment", "oscar", f); rec.Code != http.StatusSeeOther {
			t.Fatalf("comment %q: HTTP %d: %s", msg, rec.Code, rec.Body.String())
		}
	}
	post("Please send the deed before <b>Friday</b>.", "false")
	post("Internal remark about the company", "true")
	post("Remark with no choice")

	page := func(user string) (int, string) {
		rec := e.do(http.MethodGet, "/declarant/requests/"+req.RequestID, user, nil)
		return rec.Code, rec.Body.String()
	}
	for _, owner := range []string{"alice"} {
		code, body := page(owner)
		if code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", owner, code)
		}
		if !strings.Contains(body, "Please send the deed before &lt;b&gt;Friday&lt;/b&gt;.") {
			t.Errorf("%s does not see the published comment, escaped", owner)
		}
		for _, hidden := range []string{"Internal remark about the company", "Remark with no choice", "oscar"} {
			if strings.Contains(body, hidden) {
				t.Errorf("%s sees %q", owner, hidden)
			}
		}
	}
	// A declarant of another organisation cannot read the request, so nothing of the comment.
	for _, other := range []string{"bob", "carol"} {
		code, body := page(other)
		if code != http.StatusNotFound || strings.Contains(body, "deed") {
			t.Errorf("%s: HTTP %d, want 404 without the comment", other, code)
		}
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A NUL character cannot be stored by PostgreSQL (the write fails with an internal error) while the
// file storage keeps it. No form of the portal has a use for it: a signed-in caller who sends one,
// in any field of any form or in the query string, gets the same 400 before a handler stores
// anything, in both sign-in modes.
func TestPortalFormWithANULCharacterIsRefused(t *testing.T) {
	const nul = "text with a NUL \x00 inside"
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		own := reg.IDs.OwnWRP
		cases := []struct {
			name, role, path string
			form             url.Values
		}{
			{"reason of a certificate withdrawal", "operator", "/operator/wrp/" + own + "/revoke-cert",
				url.Values{"cert_id": {reg.IDs.WRPRCID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {nul}}},
			{"reason of a lift", "operator", "/operator/wrp/" + own + "/lift-hold",
				url.Values{"cert_id": {reg.IDs.WRPRCID}, "reason": {nul}, "content_digest": {"x"}}},
			{"reason of a life-cycle action", "operator", "/operator/wrp/" + own + "/lifecycle",
				url.Values{"action": {"SUSPEND"}, "origin": {"operator"}, "lifecycle_reason": {nul}}},
			{"reason of a suspension asked by the declarant", "declarant", "/declarant/wrp/" + own + "/suspend",
				url.Values{"reason": {nul}}},
			{"a field the handler does not read", "operator", "/operator/requests/" + reg.IDs.OwnRequest + "/assign",
				url.Values{"unknown_field": {nul}}},
			{"the name of a field", "admin", "/admin/accounts/invite",
				url.Values{"field\x00name": {"value"}}},
		}
		for _, tc := range cases {
			rec := reg.Do(tc.role, http.MethodPost, tc.path, tc.form)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "control character") {
				t.Errorf("%s: HTTP %d %q, want 400 naming the control character", tc.name, rec.Code, firstLine(rec.Body.String()))
			}
		}
		// Nothing was stored: the certificate named in the first cases is still valid, without a measure.
		wrp, err := reg.Repo.GetWRP(own)
		if err != nil || wrp == nil {
			t.Fatalf("reading the organisation: %v", err)
		}
		for _, c := range wrp.Certificates {
			if c.ID == reg.IDs.WRPRCID && (c.OperatorHold || c.Status != "VALID") {
				t.Errorf("the certificate changed: status %s, measure %t", c.Status, c.OperatorHold)
			}
		}
		if wrp.Status != "REGISTERED" {
			t.Errorf("the organisation changed: status %s", wrp.Status)
		}

		// The registration form is a multipart form: same refusal.
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		role := reg.Role("declarant")
		_ = mw.WriteField("csrf_token", role.csrf)
		_ = mw.WriteField("from_wrp", own)
		_ = mw.WriteField("mandate_ref", nul)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.RemoteAddr = freshRemote()
		req.AddCookie(role.cookie)
		if rec := reg.Serve(req); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "control character") {
			t.Errorf("multipart registration form: HTTP %d %q, want 400 naming the control character", rec.Code, firstLine(rec.Body.String()))
		}

		// In the query string of a page too.
		if rec := reg.Do("operator", http.MethodGet, "/operator?q=a%00b", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("query string with a NUL: HTTP %d, want 400", rec.Code)
		}

		// A form without one is not concerned, line breaks included.
		rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/comment", url.Values{"comment_message": {"first line\r\nsecond line"}, "is_internal": {"on"}})
		if rec.Code >= 400 {
			t.Errorf("a comment on two lines: HTTP %d %q", rec.Code, firstLine(rec.Body.String()))
		}
	})
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

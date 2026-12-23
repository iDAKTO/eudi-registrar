// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// A text typed into a form or sent in a JSON body may carry a NUL character: PostgreSQL refuses it
// (an internal error) while the file storage keeps it. Every free text that is stored is refused
// with the same 400 before it reaches a storage, and nothing changes. A line break in a long text
// stays accepted.
func TestFreeTextWithAControlCharacterIsRefused(t *testing.T) {
	const nul = "text with a NUL \x00 inside"
	type textCase struct {
		name, role, path string
		form             url.Values
	}
	for _, mode := range signInModes {
		t.Run(mode, func(t *testing.T) {
			cases := func(id string) []textCase {
				decision := "/operator/requests/" + id + "/decision"
				comment := "/operator/requests/" + id + "/comment"
				return []textCase{
					{"refusal reason", "operator", decision, url.Values{"action": {"REFUSE"}, "refusal_reason": {nul}}},
					{"request for documents", "operator", decision, url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {nul}}},
					{"operator comment", "operator", comment, url.Values{"comment_message": {nul}}},
					{"operator comment with another control character", "operator", comment, url.Values{"comment_message": {"bell \a inside"}}},
				}
			}
			for i := range cases("x") {
				// One register per case: a refusal that is wrongly accepted changes the request, and
				// the next case must not depend on it.
				reg := newSignInRegister(t, mode)
				tc := cases(reg.IDs.OwnRequest)[i]
				rec := reg.Do(tc.role, http.MethodPost, tc.path, tc.form)
				if rec.Code != http.StatusBadRequest {
					t.Errorf("%s: HTTP %d, want 400", tc.name, rec.Code)
				}
				got, err := reg.Repo.GetRequest(reg.IDs.OwnRequest)
				if err != nil || got == nil {
					t.Fatalf("%s: reading the request: %v", tc.name, err)
				}
				if got.Decision != nil || got.Status != model.ReqStatusUnderReview || len(got.Comments) != 0 {
					t.Errorf("%s: the request changed (status %s, decision %v, %d comments)", tc.name, got.Status, got.Decision, len(got.Comments))
				}
			}
			// Line breaks are not control characters here: a text on several lines is accepted.
			reg := newSignInRegister(t, mode)
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision", url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {"first line\r\nsecond line"}})
			if rec.Code == http.StatusBadRequest {
				t.Errorf("a text with a line break was refused: %s", rec.Body.String())
			}
		})
	}
}

// The JSON route of a decision refuses the same texts.
func TestAPIDecisionReasonWithAControlCharacterIsRefused(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		req := reg.NewRequest("api-key", http.MethodPost, "/api/requests/"+reg.IDs.OwnRequest+"/decision", nil)
		req.Body = http.NoBody
		req = reg.withJSONText(req, "api-key", `{"decision":"REFUSED","reason":"mandate \u0000 unreadable"}`)
		rec := reg.Serve(req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("HTTP %d, want 400: %s", rec.Code, rec.Body.String())
		}
		if got, _ := reg.Repo.GetRequest(reg.IDs.OwnRequest); got == nil || got.Decision != nil {
			t.Errorf("the request changed: %+v", got)
		}
		if strings.Contains(rec.Body.String(), "internal") {
			t.Errorf("the answer is an internal error: %s", rec.Body.String())
		}
	})
}

// The JSON route refuses, as the form of the portal does, a reason that holds a bidirectional or
// invisible formatting character: the reason goes to the page of the request and to the notice
// sent to the declarant. A reason over several lines is accepted.
func TestAPIDecisionReasonWithAnInvisibleCharacterIsRefused(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for name, escaped := range map[string]string{"right-to-left override": `\u202e`, "zero-width space": `\u200b`, "byte order mark": `\ufeff`} {
			req := reg.NewRequest("api-key", http.MethodPost, "/api/requests/"+reg.IDs.OwnRequest+"/decision", nil)
			req = reg.withJSONText(req, "api-key", `{"decision":"REFUSED","reason":"mandate `+escaped+` unreadable"}`)
			rec := reg.Serve(req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s: HTTP %d, want 400: %s", name, rec.Code, rec.Body.String())
			}
			if got, _ := reg.Repo.GetRequest(reg.IDs.OwnRequest); got == nil || got.Decision != nil {
				t.Fatalf("%s: the request changed: %+v", name, got)
			}
		}
		req := reg.NewRequest("api-key", http.MethodPost, "/api/requests/"+reg.IDs.OwnRequest+"/decision", nil)
		req = reg.withJSONText(req, "api-key", `{"decision":"REFUSED","reason":"The mandate is unreadable.\nSend it again, signed."}`)
		if rec := reg.Serve(req); rec.Code == http.StatusBadRequest {
			t.Errorf("a reason over two lines is refused: %s", rec.Body.String())
		}
	})
}

// withJSONText is withJSONBody for a body that is not an empty object.
func (g *signInRegister) withJSONText(req *http.Request, role, body string) *http.Request {
	req = g.withJSONBody(req, role)
	req.Body = http.NoBody
	req.Body = nopCloser{strings.NewReader(body)}
	req.ContentLength = int64(len(body))
	return req
}

type nopCloser struct{ *strings.Reader }

func (nopCloser) Close() error { return nil }

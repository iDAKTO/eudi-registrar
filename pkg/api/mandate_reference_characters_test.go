// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/repository"
)

// The reference of the power of attorney and the sources of the entitlements are shown as they were
// typed on the page of the statement and on the review page: a text-direction or invisible
// formatting character is refused when the request is filed, on the portal and on the JSON route,
// as it is in the other free texts.
func TestFiling_RefusesInvisibleCharactersInTheMandateReferenceAndTheSources(t *testing.T) {
	cases := []struct{ field, name, value string }{
		{"mandate_ref", "zero-width space", "KBIS\u200b-1"},
		{"mandate_ref", "right-to-left override", "KBIS\u202e-1"},
		{"entitlement_source_pid", "zero-width space", "Provider\u200b A"},
		{"entitlement_source_pub_eaa", "right-to-left override", "Provider\u202e A"},
		{"entitlement_source_prb_eaa", "byte order mark", "\ufeffProvider A"},
		{"entitlement_source_qeaa", "zero-width space", "Provider\u200b A"},
	}
	for _, c := range cases {
		field, name, value := c.field, c.name, c.value
		t.Run(field+" with a "+name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, reg *signInRegister) {
				code, page := postRegistration(t, reg, replaced(validRegistration(), field, value), "", "")
				if code != http.StatusBadRequest {
					t.Fatalf("HTTP %d, want 400: %.200s", code, page)
				}
				if !strings.Contains(page, "invisible or text-direction character") {
					t.Errorf("the answer does not say why: %.300s", page)
				}
				reqs, _, err := reg.Repo.ListRequests(repository.RequestFilter{SubmittedBy: "alice", Type: "CREATE"})
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range reqs {
					for _, ev := range r.Evidence {
						if strings.ContainsAny(ev.Ref, "\u200b\u202e\ufeff") {
							t.Errorf("request %s was filed with the reference %q", r.RequestID, ev.Ref)
						}
					}
				}
			})
		})
	}
}

func TestAPI_POST_WRP_RefusesInvisibleCharactersInTheMandateReference(t *testing.T) {
	env := newHardeningEnv(t, false)
	token := env.bearer(t, "alice")
	for name, ref := range map[string]string{"zero-width space": "KBIS\u200b-1", "right-to-left override": "KBIS\u202e-1"} {
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef="+url.QueryEscape(ref), freshOrganisationBody("FR-SIREN-000000140"))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := env.do(req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400: %s", name, rec.Code, rec.Body.String())
			continue
		}
		if !strings.Contains(rec.Body.String(), "invisible or text-direction character") {
			t.Errorf("%s: the answer does not say why: %s", name, rec.Body.String())
		}
	}
}

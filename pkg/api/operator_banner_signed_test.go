// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The success banner of an operator page is shown only when the server wrote the link that
// carries it, for the account that follows it, in both sign-in modes: a link made by someone
// else shows nothing on a page where nothing happened.
func TestOperatorBanners_AreSignedAndBoundToTheAccount(t *testing.T) {
	const banner = "Certificate revoked."
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		page := reg.IDs.OwnWRP
		// 1. A link that nobody signed shows nothing, on the organisation page and on a request.
		for _, target := range []string{
			"/operator/wrp/" + page + "?success=server.operator.cert_revoked",
			"/operator/requests/" + reg.IDs.OwnRequest + "?success=server.operator.cert_revoked",
			"/operator/wrp/" + page + "?success=server.operator.cert_revoked&sig=AAAA&exp=99999999999",
		} {
			rec := reg.Do("operator", http.MethodGet, target, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: HTTP %d", target, rec.Code)
			}
			if strings.Contains(rec.Body.String(), banner) {
				t.Errorf("GET %s shows %q though nothing happened", target, banner)
			}
		}

		// 2. The real action redirects with a signed link, which shows the banner to the operator
		// who acted, and to nobody else.
		rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+page+"/revoke-cert", url.Values{
			"cert_id": {reg.IDs.WRPRCID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"test"},
		})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("revoking: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		loc := rec.Header().Get("Location")
		if !strings.Contains(loc, "sig=") || !strings.Contains(loc, "exp=") {
			t.Fatalf("the redirect %q carries no signature", loc)
		}
		if got := reg.Do("operator", http.MethodGet, loc, nil); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), banner) {
			t.Errorf("the operator who revoked does not see the banner (HTTP %d)", got.Code)
		}
		if got := reg.Do("admin", http.MethodGet, loc, nil); got.Code != http.StatusOK || strings.Contains(got.Body.String(), banner) {
			t.Errorf("another account sees the banner of a link it copied (HTTP %d)", got.Code)
		}
		// The message of the link cannot be changed to another one.
		forged := strings.Replace(loc, "cert_revoked", "lifecycle_done", 1)
		if got := reg.Do("operator", http.MethodGet, forged, nil); strings.Contains(got.Body.String(), "Certificate revoked.") || strings.Contains(got.Body.String(), "lifecycle") && strings.Contains(got.Body.String(), "alert-success") {
			t.Errorf("a forged link shows a banner")
		}
	})
}

// A signed banner belongs to the page it was issued for: the same account cannot show it on the
// page of another request or organisation by copying the link, in both sign-in modes.
func TestOperatorBanners_AreBoundToThePageTheyWereIssuedFor(t *testing.T) {
	const banner = "Certificate revoked."
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		page := "/operator/wrp/" + reg.IDs.OwnWRP
		rec := reg.Do("operator", http.MethodPost, page+"/revoke-cert", url.Values{
			"cert_id": {reg.IDs.WRPRCID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"test"},
		})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("revoking: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		loc := rec.Header().Get("Location")
		query := loc[strings.Index(loc, "?"):]
		if got := reg.Do("operator", http.MethodGet, loc, nil); !strings.Contains(got.Body.String(), banner) {
			t.Fatalf("the page it was issued for does not show the banner (HTTP %d)", got.Code)
		}
		for _, other := range []string{
			"/operator/requests/" + reg.IDs.OwnRequest,
			"/operator/wrp/" + reg.IDs.OtherWRP,
		} {
			got := reg.Do("operator", http.MethodGet, other+query, nil)
			if got.Code != http.StatusOK {
				t.Fatalf("GET %s: HTTP %d", other, got.Code)
			}
			if strings.Contains(got.Body.String(), banner) {
				t.Errorf("the banner issued for %s is shown on %s", page, other)
			}
		}
	})
}

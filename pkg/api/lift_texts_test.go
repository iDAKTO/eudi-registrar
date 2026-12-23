// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// revokeOnItsOwn withdraws a certificate as the operator, which sets the measure that only a lift
// removes.
func revokeOnItsOwn(t *testing.T, reg *signInRegister, wrpID, certID string) {
	t.Helper()
	rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+wrpID+"/revoke-cert", url.Values{
		"cert_id": {certID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("withdrawal of %s: HTTP %d: %s", certID, rec.Code, rec.Body.String())
	}
}

var (
	liftDialog   = regexp.MustCompile(`(?s)<form action="/operator/wrp/[^"]*/lift-hold"[^>]*data-confirm="([^"]*)"`)
	liftDigestIn = regexp.MustCompile(`name="content_digest" value="([^"]*)"`)
)

// liftDialogs returns the confirmation dialogs of the lift forms of the record page.
func liftDialogs(t *testing.T, reg *signInRegister, wrpID, lang string) []string {
	t.Helper()
	page := reg.Do("operator", http.MethodGet, "/operator/wrp/"+wrpID+"?lang="+lang, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("record page: HTTP %d", page.Code)
	}
	var out []string
	for _, m := range liftDialog.FindAllStringSubmatch(page.Body.String(), -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

// The banner that follows the lift of the measure on an access certificate says that a new access
// certificate was issued, and that its private key can be downloaded once, as the page of the
// declarant says: it does not say that nothing was issued.
func TestLift_BannerOfAnAccessCertificateSaysItWasIssued(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		revokeOnItsOwn(t, reg, reg.IDs.OwnWRP, reg.IDs.WRPACSerial)
		rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.OwnWRP+"/lift-hold", url.Values{"cert_id": {reg.IDs.WRPACSerial}, "reason": {"reviewed"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("lift: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		valid := 0
		for _, c := range w.Certificates {
			if c.Type == "WRPAC" && c.Status == "VALID" {
				valid++
			}
		}
		if valid != 1 {
			t.Fatalf("test set-up: the lift was expected to issue a new access certificate, %d valid", valid)
		}
		for lang, want := range map[string][]string{
			"en": {"access certificate was issued", "only once"},
			"fr": {"certificat d'accès a été émis", "une seule fois"},
		} {
			banner := reg.Do("operator", http.MethodGet, rec.Header().Get("Location")+"&lang="+lang, nil).Body.String()
			if strings.Contains(banner, "No certificate was issued") || strings.Contains(banner, "Aucun certificat n") {
				t.Errorf("?lang=%s: the banner says that nothing was issued, though an access certificate was", lang)
			}
			for _, w := range want {
				if !strings.Contains(html.UnescapeString(banner), w) {
					t.Errorf("?lang=%s: the banner after the lift of an access certificate does not say %q", lang, w)
				}
			}
		}
	})
}

// withdrawnRegistrationCertificate withdraws the registration certificate of the register and
// returns it with its record.
func withdrawnRegistrationCertificate(t *testing.T, reg *signInRegister) model.CertificateHistoryEntry {
	t.Helper()
	revokeOnItsOwn(t, reg, reg.IDs.OwnWRP, reg.IDs.WRPRCID)
	w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range w.Certificates {
		if c.ID == reg.IDs.WRPRCID {
			return c
		}
	}
	t.Fatal("the withdrawn certificate is not in the record")
	return model.CertificateHistoryEntry{}
}

// pageDigest is the content digest that the page of the lift carries.
func pageDigest(t *testing.T, reg *signInRegister) string {
	t.Helper()
	page := reg.Do("operator", http.MethodGet, "/operator/wrp/"+reg.IDs.OwnWRP, nil).Body.String()
	m := liftDigestIn.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the page of the lift carries no content digest")
	}
	return m[1]
}

// The dialog before a lift says what the lift does. A lift that issues nothing (the use is no longer
// in the record, or the organisation is suspended) does not say that a new certificate is issued.
func TestLift_DialogOfALiftThatIssuesNothingSaysSo(t *testing.T) {
	notIssued := map[string]string{"en": "A new certificate is issued", "fr": "Un nouveau certificat est émis", "el": "Εκδίδεται νέο πιστοποιητικό"}
	issuesNone := map[string]string{"en": "issues no certificate", "fr": "n'émet aucun certificat", "el": "δεν εκδίδει κανένα πιστοποιητικό"}

	t.Run("registration certificate of a use that left the record", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			held := withdrawnRegistrationCertificate(t, reg)
			w, _ := reg.Repo.GetWRP(reg.IDs.OwnWRP)
			for i := range w.Services {
				var kept []model.IntendedUse
				for _, u := range w.Services[i].IntendedUses {
					if u.IntendedUseID != held.IUseID {
						kept = append(kept, u)
					}
				}
				w.Services[i].IntendedUses = kept
			}
			if err := reg.Repo.SaveWRP(w); err != nil {
				t.Fatal(err)
			}
			for lang := range notIssued {
				dialogs := liftDialogs(t, reg, reg.IDs.OwnWRP, lang)
				if len(dialogs) == 0 {
					t.Fatalf("?lang=%s: no lift form", lang)
				}
				for _, d := range dialogs {
					if strings.Contains(d, notIssued[lang]) || !strings.Contains(d, issuesNone[lang]) {
						t.Errorf("?lang=%s: the dialog of a lift that issues nothing: %q", lang, d)
					}
				}
			}
		})
	})

	t.Run("access certificate of a suspended organisation", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			revokeOnItsOwn(t, reg, reg.IDs.OwnWRP, reg.IDs.WRPACSerial)
			rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.OwnWRP+"/lifecycle", url.Values{
				"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"test"},
			})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("suspension: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			for lang := range notIssued {
				var found bool
				for _, d := range liftDialogs(t, reg, reg.IDs.OwnWRP, lang) {
					if !strings.Contains(d, reg.IDs.WRPACSerial) && !strings.Contains(d, "WRPAC") {
						continue
					}
					found = true
					if strings.Contains(d, notIssued[lang]) || !strings.Contains(d, issuesNone[lang]) {
						t.Errorf("?lang=%s: the dialog of the lift of an access certificate while suspended: %q", lang, d)
					}
				}
				if !found {
					t.Errorf("?lang=%s: no dialog for the access certificate", lang)
				}
			}
		})
	})

	t.Run("a lift that issues one certificate keeps its wording", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			withdrawnRegistrationCertificate(t, reg)
			for _, d := range liftDialogs(t, reg, reg.IDs.OwnWRP, "en") {
				if !strings.Contains(d, "A new certificate is issued in place of the revoked one.") {
					t.Errorf("the dialog of a lift of one certificate: %q", d)
				}
			}
		})
	})
}

// The refusal of a lift says which part of what the operator was shown changed: the measures on the
// use, or the content to be signed.
func TestLift_RefusalSaysWhatChanged(t *testing.T) {
	lift := func(reg *signInRegister, certID, digest string) *httptest.ResponseRecorder {
		return reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.OwnWRP+"/lift-hold", url.Values{"cert_id": {certID}, "reason": {"reviewed"}, "content_digest": {digest}})
	}
	t.Run("another measure was taken on the use", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			held := withdrawnRegistrationCertificate(t, reg)
			stale := pageDigest(t, reg)
			w, _ := reg.Repo.GetWRP(reg.IDs.OwnWRP)
			second := held
			second.ID = "second-withdrawn-certificate"
			second.SerialHex = ""
			second.IntermediaryID = "FR-SIREN-000000999"
			second.RevokedBy = "another-operator"
			w.Certificates = append(w.Certificates, second)
			if err := reg.Repo.SaveWRP(w); err != nil {
				t.Fatal(err)
			}
			rec := lift(reg, held.ID, stale)
			if rec.Code != http.StatusConflict {
				t.Fatalf("HTTP %d, want 409: %s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, "measures") || strings.Contains(body, "content to be signed changed") {
				t.Errorf("the refusal must say that the measures changed, not the content: %q", body)
			}
		})
	})
	t.Run("the content to sign changed", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			held := withdrawnRegistrationCertificate(t, reg)
			stale := pageDigest(t, reg)
			w, _ := reg.Repo.GetWRP(reg.IDs.OwnWRP)
			for i := range w.Services {
				for j := range w.Services[i].IntendedUses {
					if w.Services[i].IntendedUses[j].IntendedUseID == held.IUseID {
						w.Services[i].IntendedUses[j].Purpose = []model.LanguageString{{Lang: "en", Value: "A purpose that was edited after the page was shown"}}
					}
				}
			}
			if err := reg.Repo.SaveWRP(w); err != nil {
				t.Fatal(err)
			}
			rec := lift(reg, held.ID, stale)
			if rec.Code != http.StatusConflict {
				t.Fatalf("HTTP %d, want 409: %s", rec.Code, rec.Body.String())
			}
			if body := rec.Body.String(); !strings.Contains(body, "content to be signed changed") {
				t.Errorf("the refusal must say that the content changed: %q", body)
			}
		})
	})
}

// Closing a request shows a banner on the request page that says that it was closed and whether a
// notice was queued for the account that filed it.
func TestCloseRequest_BannerSaysWhatHappenedToTheNotice(t *testing.T) {
	close := func(t *testing.T, reg *signInRegister) string {
		t.Helper()
		rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/delete", url.Values{"reason": {"The organisation withdrew its application"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("closing: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		page := reg.Do("operator", http.MethodGet, rec.Header().Get("Location"), nil)
		if page.Code != http.StatusOK {
			t.Fatalf("GET %s: HTTP %d", rec.Header().Get("Location"), page.Code)
		}
		return html.UnescapeString(page.Body.String())
	}
	t.Run("notice queued", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			page := close(t, reg)
			if !strings.Contains(page, "Request closed as abandoned.") || !strings.Contains(page, "queued for delivery") {
				t.Errorf("the banner does not say that the request was closed and the notice queued")
			}
			if n := len(reg.Notifier.GetMessages()); n != 1 {
				t.Errorf("%d notices queued, want 1", n)
			}
		})
	})
	t.Run("account without an address", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			alice, _ := reg.Repo.GetUser("alice")
			alice.Email = ""
			if err := reg.Repo.SaveUser(alice); err != nil {
				t.Fatal(err)
			}
			page := close(t, reg)
			if !strings.Contains(page, "Request closed as abandoned.") || !strings.Contains(page, "has no e-mail address") || strings.Contains(page, "queued for delivery") {
				t.Errorf("the banner does not say that no notice was queued because the account has no address")
			}
			if n := len(reg.Notifier.GetMessages()); n != 0 {
				t.Errorf("%d notices queued, want none", n)
			}
		})
	})
}

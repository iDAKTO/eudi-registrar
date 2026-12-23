// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The banner that follows a refusal or a status change says what the portal did with the notices:
// they are queued, or nothing was queued and why. A banner is signed for the account that was
// redirected, which is the identifier of the session in OIDC mode and the user name in mock mode:
// both modes are run.
func TestBanners_SayWhatHappenedToTheNotices(t *testing.T) {
	banner := func(t *testing.T, reg *signInRegister, rec interface {
		Header() http.Header
	}) string {
		t.Helper()
		loc := rec.Header().Get("Location")
		if loc == "" {
			t.Fatal("no redirect")
		}
		page := reg.Do("operator", http.MethodGet, loc, nil)
		if page.Code != http.StatusOK {
			t.Fatalf("GET %s: HTTP %d", loc, page.Code)
		}
		return page.Body.String()
	}

	t.Run("refusal with a notice queued", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision", url.Values{"action": {"REFUSE"}, "refusal_reason": {"The mandate is unreadable"}})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			page := banner(t, reg, rec)
			if !strings.Contains(page, "Refusal decision recorded.") || !strings.Contains(page, "queued for delivery") {
				t.Errorf("the banner does not say that the notice is queued")
			}
			if strings.Contains(page, "and notified") {
				t.Errorf("the banner says notified")
			}
			if n := len(reg.Notifier.GetMessages()); n != 1 {
				t.Errorf("%d notices were queued, want 1", n)
			}
		})
	})

	t.Run("refusal for an account without an address", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			alice, err := reg.Repo.GetUser("alice")
			if err != nil {
				t.Fatal(err)
			}
			alice.Email = ""
			if err := reg.Repo.SaveUser(alice); err != nil {
				t.Fatal(err)
			}
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision", url.Values{"action": {"REFUSE"}, "refusal_reason": {"The mandate is unreadable"}})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			page := banner(t, reg, rec)
			if !strings.Contains(page, "has no e-mail address") {
				t.Errorf("the banner does not say that no notice was queued because the account has no address")
			}
			if strings.Contains(page, "queued for delivery") || strings.Contains(page, "and notified") {
				t.Errorf("the banner says that a notice was queued, and nothing was")
			}
			if n := len(reg.Notifier.GetMessages()); n != 0 {
				t.Errorf("%d notices were queued, want none", n)
			}
		})
	})

	t.Run("status change with the notices queued", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.OwnWRP+"/lifecycle", url.Values{
				"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Inspection in progress"},
			})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status change: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			page := banner(t, reg, rec)
			if !strings.Contains(page, "queued for delivery") {
				t.Errorf("the banner does not say that the notices are queued")
			}
			if strings.Contains(page, "and notified") {
				t.Errorf("the banner says notified")
			}
		})
	})
}

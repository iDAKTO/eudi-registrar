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

// The banner of the administration pages shows a message the server produced and no text
// taken from the query string. A link written by someone else (no valid signature) shows nothing,
// and so does a genuine link whose parameters were changed.
func TestAdminBanner_ShowsOnlyWhatTheServerSigned(t *testing.T) {
	e := setupGuardEnv(t, false)
	const evil = "Your account is locked, call 0800 000 000"

	for _, q := range []string{
		"success=admin.accounts.flash.invited&arg=" + url.QueryEscape(evil),
		"success=admin.accounts.flash.invited&arg=" + url.QueryEscape(evil) + "&sig=00",
		"error=admin.accounts.flash.error_exists&arg=" + url.QueryEscape(evil),
		"success=admin.accounts.flash.deactivated",
	} {
		page := e.do(http.MethodGet, "/admin/accounts?"+q, "ada", nil).Body.String()
		if strings.Contains(page, "0800 000 000") || strings.Contains(page, "Invitation sent") || strings.Contains(page, "sessions revoked") {
			t.Errorf("?%s: a banner was shown", q)
		}
	}

	// The genuine redirect shows its message.
	rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", url.Values{"email": {"new.person@registre.example"}, "role": {"declarant"}, "providers": {"keycloak"}})
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "sig=") {
		t.Fatalf("invitation: HTTP %d to %q", rec.Code, loc)
	}
	if page := e.do(http.MethodGet, loc, "ada", nil).Body.String(); !strings.Contains(page, "Invitation sent") {
		t.Errorf("the genuine banner is missing")
	}
	// The address of the invited person is not in the link: it would stay in the history and the
	// address bar of the browser.
	if strings.Contains(loc, "new.person") || strings.Contains(loc, "new%2Eperson") || strings.Contains(loc, "registre.example") {
		t.Errorf("the redirect carries the address of the invited person: %q", loc)
	}
	// The same link with another parameter added shows nothing.
	forged := loc + "&arg=" + url.QueryEscape(evil)
	if page := e.do(http.MethodGet, forged, "ada", nil).Body.String(); strings.Contains(page, "0800 000 000") || strings.Contains(page, "Invitation sent") {
		t.Errorf("a genuine link with a changed parameter shows a banner")
	}
}

// The demonstration accounts of the development mode have no identifier: they see the banner
// of their actions like the other accounts, and a deactivated demonstration account that is
// reactivated can sign in again.
func TestAdminBanner_DemonstrationAccountWithoutIdentifier(t *testing.T) {
	e := setupGuardEnv(t, false)
	if err := e.fileRepo.SaveUser(&model.User{Username: "demo-admin", Email: "demo-admin@registre.example", Role: model.RoleAdmin, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	rec := e.do(http.MethodPost, "/admin/accounts/invite", "demo-admin", url.Values{"email": {"another.person@registre.example"}, "role": {"declarant"}, "providers": {"keycloak"}})
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "sig=") {
		t.Fatalf("invitation: HTTP %d to %q", rec.Code, loc)
	}
	if page := e.do(http.MethodGet, loc, "demo-admin", nil).Body.String(); !strings.Contains(page, "Invitation sent") {
		t.Errorf("the banner is missing for an account without an identifier")
	}

	if rec := e.do(http.MethodPost, "/admin/accounts/usr-alice/deactivate", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("deactivation: HTTP %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/admin/accounts/usr-alice/reactivate", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("reactivation: HTTP %d", rec.Code)
	}
	if _, _, err := e.authSvc.Authenticate("alice"); err != nil {
		t.Fatalf("a reactivated demonstration account cannot sign in: %v", err)
	}
}

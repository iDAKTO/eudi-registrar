// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// Posting "reactivate" for an account that is not disabled, or "deactivate" for one that already
// is, is a conflict (409) with a translated message, and changes nothing.
func TestAdminAccounts_StatusChangesOfTheWrongStateAreConflicts(t *testing.T) {
	e := setupGuardEnv(t, false)

	rec := e.do(http.MethodPost, "/admin/accounts/usr-oscar/reactivate", "ada", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "not disabled") {
		t.Fatalf("reactivating an active account: HTTP %d %q", rec.Code, rec.Body.String())
	}
	if u, _ := e.fileRepo.GetUser("usr-oscar"); u.Status != model.UserStatusActive {
		t.Fatalf("the account was changed to %q", u.Status)
	}

	if rec := e.do(http.MethodPost, "/admin/accounts/usr-oscar/deactivate", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("first deactivation: HTTP %d", rec.Code)
	}
	rec = e.do(http.MethodPost, "/admin/accounts/usr-oscar/deactivate", "ada", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already disabled") {
		t.Fatalf("second deactivation: HTTP %d %q", rec.Code, rec.Body.String())
	}
}

// The signed banner is bound to the account that was redirected and to a short lifetime: a copy of
// the link shows nothing to another administrator, nor once it has expired.
func TestAdminBanner_IsBoundToTheAccountAndExpires(t *testing.T) {
	e := setupGuardEnv(t, false)
	if err := e.fileRepo.SaveUser(&model.User{ID: "usr-ada2", Username: "ada2", Email: "ada2@registre.example", Role: model.RoleAdmin, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}

	rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", url.Values{"email": {"banner.person@registre.example"}, "role": {"declarant"}, "providers": {"keycloak"}})
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "sig=") || !strings.Contains(loc, "exp=") {
		t.Fatalf("the redirect carries no signature and expiry: %q", loc)
	}
	const shown = "Invitation sent"
	if page := e.do(http.MethodGet, loc, "ada", nil).Body.String(); !strings.Contains(page, shown) {
		t.Fatalf("the banner is not shown to the account it was made for")
	}
	if page := e.do(http.MethodGet, loc, "ada2", nil).Body.String(); strings.Contains(page, shown) {
		t.Errorf("the banner is shown to another administrator")
	}

	// A link signed for the same account that is already expired shows nothing.
	q := url.Values{}
	q.Set("success", "admin.accounts.flash.deactivated")
	sig, exp := e.authSvc.MACFor("admin-flash/v2", "usr-ada", -time.Minute, "success", "admin.accounts.flash.deactivated", "/admin/accounts")
	q.Set("sig", sig)
	q.Set("exp", itoa(exp))
	if page := e.do(http.MethodGet, "/admin/accounts?"+q.Encode(), "ada", nil).Body.String(); strings.Contains(page, "sessions revoked") {
		t.Errorf("an expired banner link shows a message")
	}
	// The same link, still valid, does show it (the test builds the link the way the server does).
	sig, exp = e.authSvc.MACFor("admin-flash/v2", "usr-ada", time.Minute, "success", "admin.accounts.flash.deactivated", "/admin/accounts")
	q.Set("sig", sig)
	q.Set("exp", itoa(exp))
	if page := e.do(http.MethodGet, "/admin/accounts?"+q.Encode(), "ada", nil).Body.String(); !strings.Contains(page, "sessions revoked") {
		t.Errorf("a valid link built by the test shows no message: the expired case proves nothing")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// An address with a non-ASCII character is refused at invitation, and the banner tells the
// administrator why (the person cannot be invited; they can ask for an ASCII address).
func TestAdminAccounts_NonASCIIAddressRefusalExplainsTheRule(t *testing.T) {
	e := setupGuardEnv(t, false)
	rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", url.Values{"email": {"stéphane@registre.example"}, "role": {"declarant"}, "providers": {"keycloak"}})
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=admin.accounts.flash.error_invalid_email") {
		t.Fatalf("HTTP %d to %q", rec.Code, loc)
	}
	if page := e.do(http.MethodGet, loc, "ada", nil).Body.String(); !strings.Contains(page, "ASCII") {
		t.Errorf("the banner does not explain that only ASCII addresses are accepted")
	}
}

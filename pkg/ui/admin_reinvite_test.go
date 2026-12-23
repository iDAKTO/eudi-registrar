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

// Inviting an account again is an explicit operation of the administrator: the invitation form
// refuses an address that an account already holds, and the dedicated button resets the account.
func TestAdminAccounts_ReinvitationIsExplicit(t *testing.T) {
	e := setupGuardEnv(t, false)
	const target = "usr-oscar"
	path := "/admin/accounts/" + target + "/reinvite"
	status := func() string {
		u, err := e.fileRepo.GetUser(target)
		if err != nil || u == nil {
			t.Fatalf("GetUser: %v", err)
		}
		return u.Status
	}

	// The invitation form does not reset an existing account.
	rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", url.Values{"email": {"OSCAR@registre.example"}, "role": {"declarant"}, "providers": {"keycloak"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=admin.accounts.flash.error_exists") {
		t.Fatalf("inviting an existing address: HTTP %d to %q", rec.Code, loc)
	}
	if u, _ := e.fileRepo.GetUser(target); u.Status != model.UserStatusActive || u.Role != model.RoleOperator {
		t.Fatalf("a refused invitation changed the account: %+v", u)
	}

	// Only an administrator, with the CSRF token of their session, invites an account again.
	for _, who := range []string{"", "alice", "oscar"} {
		if rec := e.do(http.MethodPost, path, who, nil); rec.Code == http.StatusSeeOther && strings.Contains(rec.Header().Get("Location"), "success=") {
			t.Errorf("%q invited an account again: HTTP %d", who, rec.Code)
		}
		if status() != model.UserStatusActive {
			t.Fatalf("%q changed the account", who)
		}
	}
	if rec := e.do(http.MethodPost, path, "ada", url.Values{"csrf_token": {""}}); rec.Code != http.StatusForbidden {
		t.Errorf("without the CSRF token: HTTP %d, want 403", rec.Code)
	}
	if rec := e.do(http.MethodGet, path, "ada", nil); rec.Code == http.StatusSeeOther || status() != model.UserStatusActive {
		t.Errorf("a GET invited the account again: HTTP %d", rec.Code)
	}

	// An administrator cannot lock themselves out; the refusal is shown as a translated message.
	rec = e.do(http.MethodPost, "/admin/accounts/usr-ada/reinvite", "ada", nil)
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=account.error.self_reinvite") {
		t.Fatalf("self re-invitation: HTTP %d to %q", rec.Code, loc)
	}
	if page := e.do(http.MethodGet, loc, "ada", nil).Body.String(); !strings.Contains(page, "cannot re-invite their own account") {
		t.Errorf("the banner does not show the reason of the refusal")
	}

	// The button of the accounts page does it, and keeps the role.
	if page := e.do(http.MethodGet, "/admin/accounts", "ada", nil).Body.String(); !strings.Contains(page, `action="`+path+`"`) {
		t.Errorf("the accounts page has no button to invite %s again", target)
	}
	rec = e.do(http.MethodPost, path, "ada", nil)
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "success=admin.accounts.flash.reinvited") {
		t.Fatalf("re-invitation: HTTP %d to %q", rec.Code, loc)
	}
	if u, _ := e.fileRepo.GetUser(target); u.Status != model.UserStatusInvited || u.Role != model.RoleOperator {
		t.Errorf("the account must be invited again with the same role: %+v", u)
	}
}

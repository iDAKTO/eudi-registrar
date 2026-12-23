// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/ui"
)

// invite posts an invitation as the administrator and returns the text of the page it leads to
// and the number of accounts afterwards.
func invite(t *testing.T, reg *signInRegister, providers ...string) (page string, accounts int) {
	t.Helper()
	form := url.Values{"email": {"new.person@example.org"}, "role": {"operator"}, "providers": providers}
	rec := reg.Do("admin", http.MethodPost, "/admin/accounts/invite", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d, want 303 back to the page", rec.Code)
	}
	rec2, doc := pageOf(t, reg, "admin", rec.Header().Get("Location"))
	if rec2.Code != http.StatusOK {
		t.Fatalf("the page: HTTP %d", rec2.Code)
	}
	users, _ := reg.Repo.ListUsers()
	return textOf(doc), len(users)
}

// An invitation names identity providers that exist: a name that is not a provider of the
// registrar, or a text that holds a control character, is refused with a message and creates no
// account; a provider of the registrar is accepted.
func TestInvitation_ProviderNamesAreChecked(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		before, _ := reg.Repo.ListUsers()
		for name, providers := range map[string][]string{
			"unknown provider":  {"facebook"},
			"known and unknown": {"google", "facebook"},
		} {
			page, n := invite(t, reg, providers...)
			if !strings.Contains(page, "is not available on this registrar") {
				t.Errorf("%s: the page does not say that the provider is unknown", name)
			}
			if n != len(before) {
				t.Errorf("%s: an account was created", name)
			}
		}
		for name, bad := range map[string]string{"line break": "google\nx", "zero-width space": "goo\u200bgle"} {
			page, n := invite(t, reg, bad)
			if !strings.Contains(page, "control character") {
				t.Errorf("%s in a provider: the page does not refuse the characters", name)
			}
			if n != len(before) {
				t.Errorf("%s in a provider: an account was created", name)
			}
		}
		if _, n := invite(t, reg, "google"); n != len(before)+1 {
			t.Errorf("an invitation naming a provider of the registrar created %d accounts, want 1", n-len(before))
		}
	})
}

// With OpenID Connect sign-in, an invitation can name only a provider that is configured and
// enabled: a person invited for another could never sign in.
func TestInvitation_ProviderMustBeEnabledInOIDCSignIn(t *testing.T) {
	configured := func(h *ui.UIHandler) {
		h.SetOIDCConfig(&config.OIDCConfig{Providers: map[string]*config.OIDCProviderConfig{
			"keycloak": {Enabled: true},
			"google":   {Enabled: false},
		}}, "oidc")
	}
	reg := newSignInRegisterWithUI(t, "oidc", configured)
	before, _ := reg.Repo.ListUsers()
	for _, p := range []string{"google", "entraid"} {
		page, n := invite(t, reg, p)
		if !strings.Contains(page, "is not available on this registrar") {
			t.Errorf("provider %q (disabled or not configured): the page does not say so", p)
		}
		if n != len(before) {
			t.Errorf("provider %q: an account was created", p)
		}
	}
	if _, n := invite(t, reg, "keycloak"); n != len(before)+1 {
		t.Errorf("an invitation naming the enabled provider created %d accounts, want 1", n-len(before))
	}
}

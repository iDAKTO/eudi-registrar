// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// An address typed by an administrator (invitation, bootstrap) follows the rule of every declared
// address: the local part characters and the reserved names are the same as at registration.
func TestParseAccountEmail_FollowsTheDeclaredAddressRule(t *testing.T) {
	for _, bad := range []string{"a%b@x.example.org", "a!b@x.example.org", "a|b@x.example.org", "a@x.home", "a@x.intranet", "a@x.private", "a@x.alt", "a@x.local", "a@x.internal", "a@x.corp", "a@x.lan"} {
		if got, err := ParseAccountEmail(bad); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("ParseAccountEmail(%q) = %q, %v; want ErrInvalidEmail", bad, got, err)
		}
	}
	for _, ok := range []string{"o'brien@example.org", "a.b_c+d-e@example.org"} {
		if _, err := ParseAccountEmail(ok); err != nil {
			t.Errorf("ParseAccountEmail(%q): %v", ok, err)
		}
	}
}

// An account stored with an address that the rule now refuses (typed before the rule) keeps
// working: it can be edited, switched off and on, and invited again, because only an address that
// is typed goes through the declared rule.
func TestAccounts_StoredAddressRefusedByTheRuleStaysUsable(t *testing.T) {
	ctx := context.Background()
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, err := bootstrapActive(svc, ctx, "admin@example.org", "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	old := &model.User{ID: "u-old", Username: "old", Email: "a%b@old.intranet", Role: model.RoleOperator, Status: model.UserStatusActive, CreatedAt: time.Now().UTC()}
	if err := repo.SaveUser(old); err != nil {
		t.Fatal(err)
	}
	if got, _ := repo.GetUserByEmail("A%B@old.intranet"); got == nil || got.ID != old.ID {
		t.Fatal("the stored account is not found by its address")
	}
	if _, err := svc.UpdateAccount(ctx, admin, old.ID, model.RoleDeclarant, nil, nil); err != nil {
		t.Errorf("editing the account: %v", err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin, old.ID); err != nil {
		t.Errorf("deactivating the account: %v", err)
	}
	if _, err := svc.ReactivateAccount(ctx, admin, old.ID); err != nil {
		t.Errorf("reactivating the account: %v", err)
	}
	if _, err := svc.ReinviteAccount(ctx, admin, old.ID); err != nil {
		t.Errorf("inviting the account again: %v", err)
	}
}

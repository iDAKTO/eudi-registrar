// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
)

// An account disabled while it was still invited goes back to "invited", not "active".
func TestReactivateAccount_NeverActivatedGoesBackToInvited(t *testing.T) {
	ctx := context.Background()
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, err := bootstrapActive(svc, ctx, "admin@example.org", "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	invited, err := svc.InviteAccount(ctx, admin, "new.admin@example.org", "admin", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin, invited.ID); err != nil {
		t.Fatal(err)
	}
	got, err := svc.ReactivateAccount(ctx, admin, invited.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.UserStatusInvited {
		t.Fatalf("status after reactivation = %q, want invited", got.Status)
	}
	if n, _ := repo.CountActiveAdmins(); n != 1 {
		t.Errorf("active administrators = %d, want 1 (an invited account is not one)", n)
	}
}

// Only an active account holds working sessions of the mock service and API keys.
func TestInvitedAccountCredentialsAreRefused(t *testing.T) {
	ctx := context.Background()
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, err := bootstrapActive(svc, ctx, "admin@example.org", "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{ID: "usr-x", Username: "x", Email: "x@example.org", Role: model.RoleOperator, Status: model.UserStatusActive}
	if err := repo.SaveUser(user); err != nil {
		t.Fatal(err)
	}
	secret, _, err := CreateAPIKey(repo, "usr-x", "k", admin.Username, 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveAPIKey(repo, secret, time.Now()); err != nil {
		t.Fatalf("active account: %v", err)
	}
	authSvc := NewService(repo, "a-test-secret-of-at-least-32-bytes!")
	token, _, err := authSvc.Authenticate("x")
	if err != nil {
		t.Fatal(err)
	}

	user.Status = model.UserStatusInvited
	if err := repo.SaveUser(user); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveAPIKey(repo, secret, time.Now()); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("API key of an invited account: got %v, want ErrUnauthorized", err)
	}
	if _, err := authSvc.VerifyToken(token); err == nil {
		t.Errorf("token of an invited account is accepted")
	}
	if _, _, err := authSvc.Authenticate("x"); err == nil {
		t.Errorf("an invited account can sign in with the mock service")
	}
}

// Non-ASCII addresses are refused, and the Kelvin sign is not folded onto a "k".
func TestNonASCIIAddressesAreRefused(t *testing.T) {
	for _, bad := range []string{"\u212Aelvin@example.org", "jos\u00e9@example.org", "a@exampl\u00e9.org", "a@\u0130.example.org"} {
		if _, err := ParseAccountEmail(bad); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("%q: got %v, want ErrInvalidEmail", bad, err)
		}
	}
	if got := repository.NormalizeEmail(" Kelvin@Example.ORG "); got != "kelvin@example.org" {
		t.Errorf("ASCII folding: %q", got)
	}
	if repository.NormalizeEmail("\u212Aelvin@example.org") == repository.NormalizeEmail("kelvin@example.org") {
		t.Errorf("two different addresses fold to one")
	}
}

// The invitation names its recipient in Recipients.
func TestInvitationMessageHasRecipients(t *testing.T) {
	m := notify.InvitationMessage(notify.DefaultWording(), "inv-1", "someone@example.org", model.RoleOperator, time.Now())
	if len(m.Recipients) != 1 || m.Recipients[0] != "someone@example.org" {
		t.Errorf("Recipients = %v", m.Recipients)
	}
}

// bootstrapActive creates an administrator the way the command does and then simulates the first
// sign-in that links an identity and activates the account.
func bootstrapActive(svc *AccountService, ctx context.Context, email, username, displayName string, providers ...string) (*model.User, error) {
	u, err := svc.BootstrapAdmin(ctx, email, username, displayName, providers...)
	if err != nil {
		return nil, err
	}
	if _, err := svc.repo.ActivateInvitedUser(u.ID, time.Now().UTC()); err != nil {
		return nil, err
	}
	return svc.repo.GetUser(u.ID)
}

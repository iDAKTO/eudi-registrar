// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// interleaveRepo runs hook once, just before the first transaction starts: another administrator's
// action that commits between the read of an account and the transaction that changes it.
type interleaveRepo struct {
	repository.Repository
	hook func()
}

func (r *interleaveRepo) WithTx(ctx context.Context, fn func(tx repository.Repository) error) error {
	if r.hook != nil {
		h := r.hook
		r.hook = nil
		h()
	}
	return r.Repository.WithTx(ctx, fn)
}

func TestAccountActions_CheckTheStoredRow(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base)
	admin, _ := bootstrapActive(svc, ctx, "boss@example.org", "boss", "")
	other, _ := bootstrapActive(svc, ctx, "other@example.org", "other", "")
	op := &model.User{ID: "usr-op", Username: "op", Email: "op@example.org", Role: model.RoleOperator, Status: model.UserStatusActive}
	if err := base.SaveUser(op); err != nil {
		t.Fatal(err)
	}
	deactivateFirst := func(repo *interleaveRepo) {
		repo.hook = func() {
			if _, err := svc.DeactivateAccount(ctx, other, op.ID); err != nil {
				t.Errorf("concurrent deactivation: %v", err)
			}
		}
	}

	t.Run("an update does not enable an account deactivated meanwhile", func(t *testing.T) {
		repo := &interleaveRepo{Repository: base}
		deactivateFirst(repo)
		if _, err := NewAccountService(repo).UpdateAccount(ctx, admin, op.ID, model.RoleDeclarant, nil, nil); err != nil {
			t.Fatal(err)
		}
		got, _ := base.GetUser(op.ID)
		if got.Status != model.UserStatusDisabled {
			t.Fatalf("status = %q, want disabled", got.Status)
		}
		if got.Role != model.RoleDeclarant {
			t.Fatalf("role = %q, want the updated role", got.Role)
		}
		if _, err := svc.ReactivateAccount(ctx, admin, op.ID); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a deactivation of an account disabled meanwhile is refused with 409 semantics", func(t *testing.T) {
		repo := &interleaveRepo{Repository: base}
		repo.hook = func() { _, _ = svc.DeactivateAccount(ctx, other, op.ID) }
		if _, err := NewAccountService(repo).DeactivateAccount(ctx, admin, op.ID); !errors.Is(err, ErrAccountAlreadyDisabled) {
			t.Fatalf("err = %v, want ErrAccountAlreadyDisabled", err)
		}
		if _, err := svc.ReactivateAccount(ctx, admin, op.ID); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a new invitation does not enable a disabled account", func(t *testing.T) {
		repo := &interleaveRepo{Repository: base}
		deactivateFirst(repo)
		if _, err := NewAccountService(repo).ReinviteAccount(ctx, admin, op.ID); !errors.Is(err, ErrReinviteDisabled) {
			t.Fatalf("err = %v, want ErrReinviteDisabled", err)
		}
		if got, _ := base.GetUser(op.ID); got.Status != model.UserStatusDisabled {
			t.Fatalf("status = %q, want disabled", got.Status)
		}
		// Plain case, no race.
		if _, err := svc.ReinviteAccount(ctx, admin, op.ID); !errors.Is(err, ErrReinviteDisabled) {
			t.Fatalf("err = %v, want ErrReinviteDisabled", err)
		}
	})
}

// The audit rows of the account actions carry the address of the client.
func TestAccountActions_AuditRowsCarryTheClientAddress(t *testing.T) {
	base := newAccountsRepo(t)
	svc := NewAccountService(base)
	ctx := WithClientAddress(context.Background(), "198.51.100.7")
	admin, _ := bootstrapActive(svc, ctx, "boss@example.org", "boss", "")
	invited, err := svc.InviteAccount(ctx, admin, "new@example.org", "operator", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin, invited.ID); err != nil {
		t.Fatal(err)
	}
	entries, err := base.ListAudit(repository.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		if e.Action == "ACCOUNT_INVITE" || e.Action == "ACCOUNT_DEACTIVATE" {
			seen++
			if e.IP != "198.51.100.7" {
				t.Errorf("%s: ip = %q, want the client address", e.Action, e.IP)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("found %d audit rows, want 2", seen)
	}
}

// The command always leaves the account invited, and an account it resets loses its sessions,
// its keys and its linked identities.
func TestBootstrapAdmin_AlwaysInvitedAndResetsCredentials(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base)

	for _, providers := range [][]string{nil, {"keycloak"}} {
		u, err := svc.BootstrapAdmin(ctx, "first@example.org", "first", "", providers...)
		if err != nil {
			t.Fatal(err)
		}
		if u.Status != model.UserStatusInvited {
			t.Fatalf("providers %v: status = %q, want invited", providers, u.Status)
		}
		if n, _ := base.CountActiveAdmins(); n != 0 {
			t.Fatalf("an account that cannot sign in yet counts as an active administrator (%d)", n)
		}
		// Simulate its first sign-in, with a session, a key and a linked identity.
		if _, err := base.ActivateInvitedUser(u.ID, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := base.LinkIdentity(&model.UserIdentity{ID: "i1", UserID: u.ID, Provider: "keycloak", Iss: "https://idp.example", Sub: "s1", LinkedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := base.SaveSession(&model.Session{ID: "sess-" + u.ID, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour), LastActivityAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		secret, _, err := CreateAPIKey(base, u.ID, "k", "test", 30)
		if err != nil {
			t.Fatal(err)
		}

		// Running the command again resets the account.
		again, err := svc.BootstrapAdmin(ctx, "first@example.org", "first", "", providers...)
		if err != nil {
			t.Fatal(err)
		}
		if again.Status != model.UserStatusInvited {
			t.Fatalf("reset: status = %q, want invited", again.Status)
		}
		if s, _ := base.GetSession("sess-" + u.ID); s != nil {
			t.Fatal("the session survived the reset")
		}
		if _, _, err := ResolveAPIKey(base, secret, time.Now()); err == nil {
			t.Fatal("the API key survived the reset")
		}
		if got, _ := base.GetUser(u.ID); len(got.Identities) != 0 {
			t.Fatalf("the linked identities survived the reset: %d", len(got.Identities))
		}
	}
}

// In development mode (sign-in by user name) a demonstration account that is deactivated and then
// reactivated can sign in again, even though it never linked an identity.
func TestReactivateAccount_DirectSignInGoesBackToActive(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base).WithDirectSignIn(true)
	admin, _ := bootstrapActive(svc, ctx, "boss@example.org", "boss", "")
	demo := &model.User{Username: "alice", Email: "alice@example.org", Role: model.RoleDeclarant, Status: model.UserStatusActive}
	if err := base.SaveUser(demo); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin, "alice"); err != nil {
		t.Fatal(err)
	}
	got, err := svc.ReactivateAccount(ctx, admin, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.UserStatusActive {
		t.Fatalf("status = %q, want active", got.Status)
	}
	if _, _, err := NewService(base, "secret").Authenticate("alice"); err != nil {
		t.Fatalf("the reactivated demonstration account cannot sign in: %v", err)
	}
}

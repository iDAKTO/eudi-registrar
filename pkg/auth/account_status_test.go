// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// statusTestRepo is a storage under test: the file storage always, PostgreSQL when the test
// container (make test-postgres) is reachable.
type statusTestRepo struct {
	name string
	repo repository.Repository
	// uniq makes accounts of one run distinct in a shared database.
	uniq string
}

func statusTestRepos(t *testing.T) []statusTestRepo {
	t.Helper()
	out := []statusTestRepo{{name: "file", repo: newAccountsRepo(t)}}
	if pg := postgresForStatusTests(t); pg != nil {
		uniq := fmt.Sprintf("-%d", time.Now().UnixNano())
		// The accounts of the run are removed afterwards (the database is shared with other tests).
		t.Cleanup(func() {
			_, _ = pg.Pool().Exec(context.Background(), "DELETE FROM users WHERE email LIKE $1", "%"+uniq+"@example.org")
		})
		out = append(out, statusTestRepo{name: "postgres", repo: pg, uniq: uniq})
	}
	return out
}

func postgresForStatusTests(t *testing.T) *repository.PostgresRepository {
	t.Helper()
	cfg := db.Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 4, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sqlDB, err := db.OpenSQLDB(cfg)
	if err != nil {
		return nil
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		return nil
	}
	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	pool, err := db.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(pool.Close)
	repo := repository.NewPostgresRepository(pool)
	return repo
}

func (r statusTestRepo) addr(local string) string { return local + r.uniq + "@example.org" }

// An active administrator who was invited, deactivated and reactivated earlier must not be turned
// back to "invited" by a "reactivate" posted for the account that is already active.
func TestReactivateAccount_RefusesAnAccountThatIsNotDisabled(t *testing.T) {
	for _, tr := range statusTestRepos(t) {
		t.Run(tr.name, func(t *testing.T) {
			ctx := context.Background()
			svc := NewAccountService(tr.repo)
			admin, err := bootstrapActive(svc, ctx, tr.addr("boss"), "boss"+tr.uniq, "")
			if err != nil {
				t.Fatal(err)
			}
			former, err := svc.InviteAccount(ctx, admin, tr.addr("former"), "admin", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Disabled while invited, reactivated (back to invited), then it signs in: active,
			// with a linked identity.
			if _, err := svc.DeactivateAccount(ctx, admin, former.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.ReactivateAccount(ctx, admin, former.ID); err != nil {
				t.Fatal(err)
			}
			at := time.Now().UTC()
			if ok, err := tr.repo.ActivateInvitedUser(former.ID, at); err != nil || !ok {
				t.Fatalf("activating: %v %v", ok, err)
			}
			if err := tr.repo.LinkIdentity(&model.UserIdentity{ID: "ident-" + former.ID, UserID: former.ID, Provider: "keycloak", Iss: "https://idp.example", Sub: "sub-" + former.ID, LinkedAt: at}); err != nil {
				t.Fatal(err)
			}

			if _, err := svc.ReactivateAccount(ctx, admin, former.ID); !errors.Is(err, ErrAccountNotDisabled) {
				t.Fatalf("reactivating an active account: got %v, want ErrAccountNotDisabled", err)
			}
			got, _ := tr.repo.GetUser(former.ID)
			if got.EffectiveStatus() != model.UserStatusActive || got.LastLoginAt == nil {
				t.Fatalf("the account was changed: status %q, last sign-in %v", got.Status, got.LastLoginAt)
			}
			// The same for an invited account.
			invited, _ := svc.InviteAccount(ctx, admin, tr.addr("fresh"), "declarant", nil, nil)
			if _, err := svc.ReactivateAccount(ctx, admin, invited.ID); !errors.Is(err, ErrAccountNotDisabled) {
				t.Fatalf("reactivating an invited account: got %v, want ErrAccountNotDisabled", err)
			}
		})
	}
}

// Deactivating a disabled account must not record "disabled" as its previous status, which made
// the next reactivation produce an active account with no identity.
func TestDeactivateAccount_RefusesAnAccountThatIsAlreadyDisabled(t *testing.T) {
	for _, tr := range statusTestRepos(t) {
		t.Run(tr.name, func(t *testing.T) {
			ctx := context.Background()
			svc := NewAccountService(tr.repo)
			admin, err := bootstrapActive(svc, ctx, tr.addr("boss"), "boss"+tr.uniq, "")
			if err != nil {
				t.Fatal(err)
			}
			invited, err := svc.InviteAccount(ctx, admin, tr.addr("never"), "operator", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.DeactivateAccount(ctx, admin, invited.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.DeactivateAccount(ctx, admin, invited.ID); !errors.Is(err, ErrAccountAlreadyDisabled) {
				t.Fatalf("second deactivation: got %v, want ErrAccountAlreadyDisabled", err)
			}
			got, err := svc.ReactivateAccount(ctx, admin, invited.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != model.UserStatusInvited {
				t.Fatalf("a never-activated account came back as %q, want invited", got.Status)
			}
		})
	}
}

// An account that has signed in is decided from the account itself, not from the audit log.
func TestReactivateAccount_DecidesFromTheAccountNotTheAuditLog(t *testing.T) {
	for _, tr := range statusTestRepos(t) {
		t.Run(tr.name, func(t *testing.T) {
			ctx := context.Background()
			svc := NewAccountService(tr.repo)
			admin, _ := bootstrapActive(svc, ctx, tr.addr("boss"), "boss"+tr.uniq, "")
			user, _ := svc.InviteAccount(ctx, admin, tr.addr("regular"), "operator", nil, nil)
			if ok, err := tr.repo.ActivateInvitedUser(user.ID, time.Now().UTC()); err != nil || !ok {
				t.Fatalf("activating: %v %v", ok, err)
			}
			if _, err := svc.DeactivateAccount(ctx, admin, user.ID); err != nil {
				t.Fatal(err)
			}
			got, err := svc.ReactivateAccount(ctx, admin, user.ID)
			if err != nil || got.Status != model.UserStatusActive {
				t.Fatalf("got %+v, %v; want an active account", got, err)
			}
		})
	}
}

// The reactivation goes through the storage's last-administrator protection like the other
// changes of status: when the storage refuses, the refusal is the one of the rule.
type refusingLastAdminRepo struct{ repository.Repository }

func (refusingLastAdminRepo) SaveUserProtectingLastAdmin(*model.User) error {
	return repository.ErrLastActiveAdmin
}
func (r refusingLastAdminRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return r.Repository.WithTx(ctx, func(tx repository.Repository) error { return fn(refusingLastAdminRepo{tx}) })
}

func TestReactivateAccount_GoesThroughTheLastAdministratorProtection(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	admin, _ := bootstrapActive(NewAccountService(base), ctx, "boss@example.org", "boss", "")
	other, _ := bootstrapActive(NewAccountService(base), ctx, "other@example.org", "other", "")
	if _, err := NewAccountService(base).DeactivateAccount(ctx, admin, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAccountService(refusingLastAdminRepo{base}).ReactivateAccount(ctx, admin, other.ID); !errors.Is(err, ErrLastAdminProtection) {
		t.Fatalf("got %v, want ErrLastAdminProtection (the reactivation must be saved through SaveUserProtectingLastAdmin)", err)
	}
	if got, _ := base.GetUser(other.ID); got.EffectiveStatus() != model.UserStatusDisabled {
		t.Fatalf("the account was changed to %q despite the refusal", got.Status)
	}
}

// A reinvited account has no identity left: disabled and reactivated, it goes back to the invited
// state instead of becoming an active account that cannot sign in (and would count as an active
// administrator), in both sign-in modes.
func TestReactivateAccount_AReinvitedAccountStaysInvitedWithoutIdentity(t *testing.T) {
	for _, tr := range statusTestRepos(t) {
		for _, direct := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/direct=%v", tr.name, direct), func(t *testing.T) {
				ctx := context.Background()
				tag := fmt.Sprint(direct)
				svc := NewAccountService(tr.repo).WithDirectSignIn(direct)
				admin, err := bootstrapActive(svc, ctx, tr.addr("boss"+tag), "boss"+tag+tr.uniq, "")
				if err != nil {
					t.Fatal(err)
				}
				second, err := svc.InviteAccount(ctx, admin, tr.addr("second"+tag), "admin", nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				at := time.Now().UTC()
				if ok, err := tr.repo.ActivateInvitedUser(second.ID, at); err != nil || !ok {
					t.Fatalf("activating: %v %v", ok, err)
				}
				if err := tr.repo.LinkIdentity(&model.UserIdentity{ID: "ident-" + second.ID, UserID: second.ID, Provider: "keycloak", Iss: "https://idp.example", Sub: "sub-" + second.ID, LinkedAt: at}); err != nil {
					t.Fatal(err)
				}
				if _, err := svc.ReinviteAccount(ctx, admin, second.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := svc.DeactivateAccount(ctx, admin, second.ID); err != nil {
					t.Fatal(err)
				}
				got, err := svc.ReactivateAccount(ctx, admin, second.ID)
				if err != nil {
					t.Fatal(err)
				}
				stored, _ := tr.repo.GetUser(second.ID)
				if len(stored.Identities) != 0 {
					t.Fatalf("setup: the reinvited account still has %d identities", len(stored.Identities))
				}
				if got.EffectiveStatus() != model.UserStatusInvited {
					t.Errorf("reactivated reinvited account (direct sign-in %v): status %q, want invited", direct, got.EffectiveStatus())
				}
				if stored.LastLoginAt != nil {
					t.Errorf("the reinvited account keeps a last sign-in time (%v): it has not proved its identity again", stored.LastLoginAt)
				}
			})
		}
	}
}

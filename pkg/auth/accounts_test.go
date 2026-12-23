// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestAccountService_BootstrapAndSafetyGuards(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	svc := NewAccountService(repo)
	ctx := context.Background()

	// 1. Bootstrap initial admin
	admin1, err := bootstrapActive(svc, ctx, "admin1@example.org", "admin1", "Premier Admin")
	if err != nil {
		t.Fatalf("BootstrapAdmin 1 failed: %v", err)
	}
	if admin1.Role != model.RoleAdmin || admin1.Status != model.UserStatusActive {
		t.Fatalf("unexpected admin1: %+v", admin1)
	}

	// Verify active admin count
	count, err := repo.CountActiveAdmins()
	if err != nil || count != 1 {
		t.Fatalf("expected 1 active admin, got %d (err: %v)", count, err)
	}

	// 2. Invite a second user as applicant / declarant
	declarant, err := svc.InviteAccount(ctx, admin1, "declarant@example.com", "declarant", []string{"FR-SIREN-111222333"}, []string{"keycloak"})
	if err != nil {
		t.Fatalf("InviteAccount failed: %v", err)
	}
	if declarant.Status != model.UserStatusInvited || declarant.Role != model.RoleDeclarant {
		t.Fatalf("unexpected declarant: %+v", declarant)
	}

	// 3. Last admin protection: Attempt to demote admin1 -> MUST FAIL
	_, err = svc.UpdateAccount(ctx, &model.User{ID: "other-id", Role: model.RoleAdmin}, admin1.ID, "declarant", nil, nil)
	if err != ErrLastAdminProtection {
		t.Fatalf("expected ErrLastAdminProtection, got: %v", err)
	}

	// 4. Last admin protection: Attempt to deactivate admin1 -> MUST FAIL
	_, err = svc.DeactivateAccount(ctx, &model.User{ID: "other-id", Role: model.RoleAdmin}, admin1.ID)
	if err != ErrLastAdminProtection {
		t.Fatalf("expected ErrLastAdminProtection on deactivate, got: %v", err)
	}

	// 5. Self role change forbidden: admin1 cannot modify own role
	_, err = svc.UpdateAccount(ctx, admin1, admin1.ID, "operator", nil, nil)
	if err != ErrSelfRoleChangeForbidden {
		t.Fatalf("expected ErrSelfRoleChangeForbidden, got: %v", err)
	}

	// 6. Bootstrap second admin -> allows modifying first admin
	admin2, err := bootstrapActive(svc, ctx, "admin2@example.org", "admin2", "Second Admin")
	if err != nil {
		t.Fatalf("BootstrapAdmin 2 failed: %v", err)
	}

	// Verify count is now 2
	count, err = repo.CountActiveAdmins()
	if err != nil || count != 2 {
		t.Fatalf("expected 2 active admins, got %d", count)
	}

	// Now admin2 can deactivate admin1
	// admin1 has signed in before: reactivated, it is active again (an account that never signed
	// in goes back to invited, see TestReactivateAccount_NeverActivatedGoesBackToInvited).
	signedIn := time.Now().UTC().Add(-time.Hour)
	admin1.LastLoginAt = &signedIn
	if err := repo.SaveUser(admin1); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}

	// First seed a session for admin1
	_ = repo.SaveSession(&model.Session{
		ID:        "sess-admin1",
		UserID:    admin1.ID,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
		CreatedAt: time.Now().UTC(),
	})

	deactivated, err := svc.DeactivateAccount(ctx, admin2, admin1.ID)
	if err != nil {
		t.Fatalf("admin2 deactivating admin1 failed: %v", err)
	}
	if deactivated.Status != model.UserStatusDisabled {
		t.Fatalf("expected status %s, got %s", model.UserStatusDisabled, deactivated.Status)
	}

	// Verify session was invalidated
	sess, err := repo.GetSession("sess-admin1")
	if err == nil && sess != nil {
		t.Fatalf("expected session to be deleted upon account deactivation, but found: %+v", sess)
	}

	// 7. Reactivate admin1
	reactivated, err := svc.ReactivateAccount(ctx, admin2, admin1.ID)
	if err != nil {
		t.Fatalf("ReactivateAccount failed: %v", err)
	}
	if reactivated.Status != model.UserStatusActive {
		t.Fatalf("expected status ACTIVE, got %s", reactivated.Status)
	}
}

// auditFailingRepo is a repository whose audit log cannot be written, also inside a transaction.
type auditFailingRepo struct{ repository.Repository }

func (auditFailingRepo) LogAudit(*model.AuditEntry) error { return errors.New("audit storage down") }

func (f auditFailingRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return f.Repository.WithTx(ctx, func(tx repository.Repository) error { return fn(auditFailingRepo{tx}) })
}

func newAccountsRepo(t *testing.T) *repository.FileRepository {
	t.Helper()
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	return repo
}

func TestInviteAccount_RefusesMalformedAddressesAndRoles(t *testing.T) {
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, err := bootstrapActive(svc, context.Background(), "admin@example.org", "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "   ", "Evil <victim@example.org>", "a@example.org, b@example.org", "a b@example.org",
		"nobody@localhost", "no-at-sign.example.org", "a@@example.org", "(c)a@example.org",
		"\"quoted\"@example.org", "a@example.org\nBcc: b@example.org", strings.Repeat("a", 250) + "@example.org",
	} {
		if _, err := svc.InviteAccount(context.Background(), admin, bad, "declarant", nil, nil); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("address %q: got %v, want ErrInvalidEmail", bad, err)
		}
	}
	if users, _ := repo.ListUsers(); len(users) != 1 {
		t.Errorf("a refused invitation must not create an account: %d accounts", len(users))
	}
	for _, role := range []string{"", "root", "adm1n", "declarant,admin"} {
		if _, err := svc.InviteAccount(context.Background(), admin, "someone@example.org", role, nil, nil); !errors.Is(err, ErrInvalidRole) {
			t.Errorf("role %q: got %v, want ErrInvalidRole", role, err)
		}
	}
	// The role is compared without case; the address is stored normalised.
	u, err := svc.InviteAccount(context.Background(), admin, "  Someone@Example.ORG ", " Operator ", nil, []string{" Keycloak ", "keycloak", ""})
	if err != nil {
		t.Fatalf("a valid invitation: %v", err)
	}
	if u.Email != "someone@example.org" || u.Role != model.RoleOperator || len(u.AllowedProviders) != 1 || u.AllowedProviders[0] != "keycloak" {
		t.Errorf("unexpected account: %+v", u)
	}
}

func TestReinviteAccount_IsExplicitAndRemovesWhatTheAccountSignsInWith(t *testing.T) {
	ctx := context.Background()
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, _ := bootstrapActive(svc, ctx, "admin@example.org", "admin", "")
	u, err := svc.InviteAccount(ctx, admin, "jean@example.org", "declarant", []string{"FR-SIREN-1"}, []string{"keycloak"})
	if err != nil {
		t.Fatal(err)
	}

	// The account signed in with a first identity, holds a session and an API key.
	u.Status = model.UserStatusActive
	if err := repo.SaveUser(u); err != nil {
		t.Fatal(err)
	}
	if err := repo.LinkIdentity(&model.UserIdentity{ID: "i1", UserID: u.ID, Provider: "keycloak", Iss: "https://kc.example", Sub: "old-sub"}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveSession(&model.Session{ID: "sess-jean", UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	secret, key, err := CreateAPIKey(repo, u.ID, "ci", admin.Username, 30)
	if err != nil {
		t.Fatal(err)
	}

	// Inviting the same address again, with other case and white space, is refused and changes
	// nothing: an administrator who mistypes an address must not reset somebody's account.
	if _, err := svc.InviteAccount(ctx, admin, " JEAN@example.org ", "operator", nil, []string{"entraid"}); !errors.Is(err, ErrUserAlreadyExists) {
		t.Fatalf("inviting an existing address: got %v, want ErrUserAlreadyExists", err)
	}
	if got, _ := repo.GetUser(u.ID); got.Status != model.UserStatusActive || got.Role != model.RoleDeclarant {
		t.Fatalf("a refused invitation must leave the account as it was: %+v", got)
	}
	if sess, _ := repo.GetSession("sess-jean"); sess == nil {
		t.Fatal("a refused invitation must leave the sessions")
	}

	// The explicit re-invitation keeps the account, its role, its WRPs and its providers.
	again, err := svc.ReinviteAccount(ctx, admin, u.ID)
	if err != nil {
		t.Fatalf("ReinviteAccount: %v", err)
	}
	if again.ID != u.ID {
		t.Fatalf("the re-invitation must keep the account: %s != %s", again.ID, u.ID)
	}
	got, _ := repo.GetUser(u.ID)
	if got.Status != model.UserStatusInvited || got.Role != model.RoleDeclarant ||
		len(got.WRPIdentifiers) != 1 || got.WRPIdentifiers[0] != "FR-SIREN-1" ||
		len(got.AllowedProviders) != 1 || got.AllowedProviders[0] != "keycloak" {
		t.Errorf("the account must be invited again with the same role, WRPs and providers: %+v", got)
	}
	if other, _ := repo.GetUserByIdentity("keycloak", "https://kc.example", "old-sub"); other != nil {
		t.Error("the old identity must be unlinked")
	}
	if sess, _ := repo.GetSession("sess-jean"); sess != nil {
		t.Error("the sessions must be ended")
	}
	if _, _, err := ResolveAPIKey(repo, secret, time.Now()); err == nil {
		t.Errorf("the API key %s must be revoked", key.ID)
	}
	if n := countAudit(t, repo, "ACCOUNT_REINVITE"); n != 1 {
		t.Errorf("the re-invitation must be audited once, got %d", n)
	}

	// Nobody re-invites their own account (it would lock them out).
	if _, err := svc.ReinviteAccount(ctx, admin, admin.ID); !errors.Is(err, ErrSelfReinvite) {
		t.Errorf("self re-invitation: got %v, want ErrSelfReinvite", err)
	}
	if _, err := svc.ReinviteAccount(ctx, admin, "usr-unknown"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("unknown account: got %v, want ErrUserNotFound", err)
	}
}

func countAudit(t *testing.T, repo repository.Repository, action string) int {
	t.Helper()
	entries, err := repo.ListAudit(repository.AuditFilter{Action: action})
	if err != nil {
		return 0
	}
	return len(entries)
}

func TestDeactivateAccount_RevokesAPIKeys(t *testing.T) {
	ctx := context.Background()
	repo := newAccountsRepo(t)
	svc := NewAccountService(repo)
	admin, _ := bootstrapActive(svc, ctx, "admin@example.org", "admin", "")
	admin2, _ := bootstrapActive(svc, ctx, "admin2@example.org", "admin2", "")
	op, _ := svc.InviteAccount(ctx, admin, "op@example.org", "operator", nil, nil)
	op.Status = model.UserStatusActive
	_ = repo.SaveUser(op)
	secret, _, err := CreateAPIKey(repo, op.ID, "ci", admin.Username, 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveAPIKey(repo, secret, time.Now()); err != nil {
		t.Fatalf("the key works before the deactivation: %v", err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin2, op.ID); err != nil {
		t.Fatal(err)
	}
	// Reactivating the account must not bring the key back.
	if _, err := svc.ReactivateAccount(ctx, admin2, op.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveAPIKey(repo, secret, time.Now()); err == nil {
		t.Fatal("an API key must not survive the deactivation of its account")
	}
}

// barrierRepo makes two callers of CountActiveAdmins both read the count before either writes.
type barrierRepo struct {
	repository.Repository
	arrived chan struct{}
}

func (b barrierRepo) CountActiveAdmins() (int, error) {
	n, err := b.Repository.CountActiveAdmins()
	b.arrived <- struct{}{}
	for i := 0; i < 2; i++ { // wait (bounded) until the other caller has counted too
		select {
		case <-b.arrived:
		case <-time.After(300 * time.Millisecond):
			return n, err
		}
	}
	return n, err
}

func TestLastAdminCheckIsAtomic(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base)
	a1, _ := bootstrapActive(svc, ctx, "a1@example.org", "a1", "")
	a2, _ := bootstrapActive(svc, ctx, "a2@example.org", "a2", "")

	// Two administrators deactivate each other at the same time.
	racing := NewAccountService(barrierRepo{Repository: base, arrived: make(chan struct{}, 4)})
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, pair := range [][2]*model.User{{a1, a2}, {a2, a1}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = racing.DeactivateAccount(ctx, pair[0], pair[1].ID)
		}()
	}
	wg.Wait()

	if n, _ := base.CountActiveAdmins(); n < 1 {
		t.Fatalf("the registrar was left without an active administrator (results: %v, %v)", results[0], results[1])
	}
	refused := 0
	for _, err := range results {
		if errors.Is(err, ErrLastAdminProtection) {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("exactly one of the two changes must be refused, got %d (%v, %v)", refused, results[0], results[1])
	}
}

func TestAccountChangesFailWhenTheAuditRowCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	admin, _ := bootstrapActive(NewAccountService(base), ctx, "admin@example.org", "admin", "")
	other, _ := bootstrapActive(NewAccountService(base), ctx, "other@example.org", "other", "")
	svc := NewAccountService(auditFailingRepo{base})

	if _, err := svc.InviteAccount(ctx, admin, "new@example.org", "declarant", nil, nil); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("invitation: got %v, want ErrAuditUnavailable", err)
	}
	if _, err := svc.DeactivateAccount(ctx, admin, other.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("deactivation: got %v, want ErrAuditUnavailable", err)
	}
	if _, err := svc.UpdateAccount(ctx, admin, other.ID, "operator", nil, nil); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("update: got %v, want ErrAuditUnavailable", err)
	}
	if _, err := svc.ReactivateAccount(ctx, admin, other.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Errorf("reactivation: got %v, want ErrAuditUnavailable", err)
	}
	// A key is not delivered without its audit row, and is revoked.
	secret, key, err := CreateAPIKey(auditFailingRepo{base}, admin.ID, "ci", admin.Username, 30)
	if err == nil || secret != "" || key != nil {
		t.Fatalf("an API key must not be delivered when its audit row fails: %v", err)
	}
	keys, _ := base.ListAPIKeys("")
	for _, k := range keys {
		if k.RevokedAt == nil {
			t.Errorf("key %s must be revoked", k.ID)
		}
	}
}

// An account address follows the rule of the mail sent to it.
func TestParseAccountEmailIsTheMailboxRule(t *testing.T) {
	for _, bad := range []string{"a@x_y.com", "a@-x.com", strings.Repeat("a", 65) + "@example.org", "a@1.2.3.4", "a@intranet"} {
		if got, err := ParseAccountEmail(bad); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("ParseAccountEmail(%q) = %q, %v; want ErrInvalidEmail", bad, got, err)
		}
	}
}

// A name that the registrar writes as the actor of its own actions is refused for an account, at
// invitation and at bootstrap, whatever its case.
func TestAccounts_ReservedNamesAreRefused(t *testing.T) {
	ctx := context.Background()
	svc := NewAccountService(newAccountsRepo(t))
	admin, _ := bootstrapActive(svc, ctx, "boss@example.org", "boss", "")
	for _, name := range []string{"system", "SYSTEM", "cli", "bootstrap-cli", "oidc_subsystem"} {
		if _, err := svc.InviteAccount(ctx, admin, name+"@example.org", "operator", nil, []string{"keycloak"}); !errors.Is(err, ErrReservedAccountName) {
			t.Errorf("invitation of %q: %v, want ErrReservedAccountName", name, err)
		}
	}
	for _, name := range []string{"system", "cli-claim:someone", "CLI-CLAIM:x", " cli "} {
		if _, err := svc.BootstrapAdmin(ctx, "other@example.org", name, "", "keycloak"); !errors.Is(err, ErrReservedAccountName) {
			t.Errorf("bootstrap with the name %q: %v, want ErrReservedAccountName", name, err)
		}
	}
	if _, err := svc.InviteAccount(ctx, admin, "systematic@example.org", "operator", nil, []string{"keycloak"}); err != nil {
		t.Errorf("a name that only starts with a reserved one was refused: %v", err)
	}
}

// With sign-in by user name, an account that was invited when it was disabled is invited again
// when it is reactivated; only one that was active is active again.
func TestReactivateAccount_DirectSignInKeepsAnInvitationInvited(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base).WithDirectSignIn(true)
	admin, _ := bootstrapActive(svc, ctx, "boss2@example.org", "boss2", "")
	invited, err := svc.InviteAccount(ctx, admin, "pending@example.org", "declarant", nil, []string{"keycloak"})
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
		t.Fatalf("status = %q, want invited", got.Status)
	}
}

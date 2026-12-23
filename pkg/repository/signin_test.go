// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func TestNormalizeEmail_FoldsASCIIOnly(t *testing.T) {
	if got := NormalizeEmail("  Someone@Example.ORG "); got != "someone@example.org" {
		t.Errorf("got %q", got)
	}
	// The Kelvin sign lower-cases to "k" with Unicode rules: it must stay a different address.
	if NormalizeEmail("\u212Aelvin@example.org") == NormalizeEmail("kelvin@example.org") {
		t.Error("two different addresses were folded into one")
	}
	if IsASCII("jos\u00e9@example.org") || !IsASCII("jose@example.org") {
		t.Error("IsASCII")
	}
}

func TestFileRepository_ActivateInvitedUserWritesOnlyWhileInvited(t *testing.T) {
	repo, err := NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(&model.User{ID: "u1", Username: "u1", Email: "u1@example.org", Role: model.RoleDeclarant, Status: model.UserStatusInvited}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	ok, err := repo.ActivateInvitedUser("u1", at)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if u, _ := repo.GetUser("u1"); u.Status != model.UserStatusActive || u.LastLoginAt == nil {
		t.Fatalf("%+v", u)
	}
	if ok, _ := repo.ActivateInvitedUser("u1", at); ok {
		t.Fatal("an active account was activated again")
	}
}

func TestFileRepository_DeleteExpiredSessions(t *testing.T) {
	repo, err := NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = repo.SaveSession(&model.Session{ID: "old", UserID: "u", ExpiresAt: now.Add(-time.Hour)})
	_ = repo.SaveSession(&model.Session{ID: "live", UserID: "u", ExpiresAt: now.Add(time.Hour)})
	n, err := repo.DeleteExpiredSessions(now)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := repo.GetSession("old"); err == nil {
		t.Error("expired session kept")
	}
	if _, err := repo.GetSession("live"); err != nil {
		t.Error("live session removed")
	}
}

func TestPostgresRepository_SignInWritesAndSessionPurge(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	id := fmt.Sprintf("usr-signin-%d", suffix)
	email := fmt.Sprintf("signin-%d@example.org", suffix)
	if err := repo.SaveUser(&model.User{ID: id, Username: email, Email: email, Role: model.RoleDeclarant, Status: model.UserStatusInvited}); err != nil {
		t.Fatal(err)
	}
	// An administrator changes the role and disables the account after sign-in read it: the
	// sign-in must not write its older copy over that.
	changed, _ := repo.GetUser(id)
	changed.Role, changed.Status = model.RoleOperator, model.UserStatusDisabled
	if err := repo.SaveUser(changed); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.ActivateInvitedUser(id, time.Now().UTC()); err != nil || ok {
		t.Fatalf("activation of a disabled account: ok=%v err=%v", ok, err)
	}
	if got, _ := repo.GetUser(id); got.Status != model.UserStatusDisabled || got.Role != model.RoleOperator {
		t.Fatalf("the account was overwritten: %+v", got)
	}
	// An invited account is activated, and only its status and sign-in time change.
	changed.Status = model.UserStatusInvited
	if err := repo.SaveUser(changed); err != nil {
		t.Fatal(err)
	}
	if ok, err := repo.ActivateInvitedUser(id, time.Now().UTC()); err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if got, _ := repo.GetUser(id); got.Status != model.UserStatusActive || got.Role != model.RoleOperator || got.LastLoginAt == nil {
		t.Fatalf("%+v", got)
	}

	// Expired sessions are purged, live ones are kept.
	now := time.Now().UTC()
	_ = repo.SaveSession(&model.Session{ID: fmt.Sprintf("old-%d", suffix), UserID: id, CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-24 * time.Hour), LastActivityAt: now.Add(-48 * time.Hour)})
	_ = repo.SaveSession(&model.Session{ID: fmt.Sprintf("live-%d", suffix), UserID: id, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now})
	if n, err := repo.DeleteExpiredSessions(now); err != nil || n < 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := repo.GetSession(fmt.Sprintf("old-%d", suffix)); err == nil {
		t.Error("expired session kept")
	}
	if _, err := repo.GetSession(fmt.Sprintf("live-%d", suffix)); err != nil {
		t.Error("live session removed")
	}
}

// An empty status does not keep an administrator active (it is stored as invited).
func TestPostgresRepository_EmptyStatusIsNotAnActiveAdmin(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	id := fmt.Sprintf("usr-empty-%d", suffix)
	email := fmt.Sprintf("empty-%d@example.org", suffix)
	if err := repo.SaveUser(&model.User{ID: id, Username: email, Email: email, Role: model.RoleAdmin, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	// Every other administrator is disabled, so this one is the last.
	if _, err := repo.Pool().Exec(context.Background(), "UPDATE users SET status = 'disabled' WHERE role = 'admin' AND status = 'active' AND id <> $1", id); err != nil {
		t.Fatal(err)
	}
	u, _ := repo.GetUser(id)
	u.Status = ""
	if err := repo.SaveUserProtectingLastAdmin(u); !errors.Is(err, ErrLastActiveAdmin) {
		t.Fatalf("saving the last administrator with an empty status: %v, want ErrLastActiveAdmin", err)
	}
}

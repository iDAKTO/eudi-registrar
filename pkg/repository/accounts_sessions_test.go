// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func newTestFileRepo(t *testing.T) *FileRepository {
	t.Helper()
	repo, err := NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	return repo
}

func TestFileRepository_GetUserByEmail_NormalisedAndEmailOnly(t *testing.T) {
	repo := newTestFileRepo(t)
	if err := repo.SaveUser(&model.User{ID: "usr-1", Username: "jean", Email: "Jean.Dupont@Example.org", Role: model.RoleDeclarant}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"jean.dupont@example.org", "  JEAN.DUPONT@EXAMPLE.ORG ", "Jean.Dupont@Example.org"} {
		if u, err := repo.GetUserByEmail(q); err != nil || u == nil || u.ID != "usr-1" {
			t.Errorf("GetUserByEmail(%q) = %v, %v", q, u, err)
		}
	}
	// An identifier or a username is not an e-mail address.
	for _, q := range []string{"usr-1", "jean", ""} {
		if u, err := repo.GetUserByEmail(q); !errors.Is(err, ErrNotFound) || u != nil {
			t.Errorf("GetUserByEmail(%q) must not match: %v, %v", q, u, err)
		}
	}
	// One account per normalised address.
	err := repo.SaveUser(&model.User{ID: "usr-2", Username: "other", Email: "JEAN.DUPONT@example.org", Role: model.RoleDeclarant})
	if !errors.Is(err, ErrConflict) {
		t.Errorf("a second account with the same address in another case: got %v, want ErrConflict", err)
	}
}

func TestFileRepository_SessionIdentifiersAreStoredHashed(t *testing.T) {
	repo := newTestFileRepo(t)
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := repo.SaveSession(&model.Session{ID: id, UserID: "usr-1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, kept := repo.sessions[id]; kept {
		t.Fatal("the session identifier is stored in clear")
	}
	if _, kept := repo.sessions[HashSessionID(id)]; !kept || HashSessionID(id) == id || len(HashSessionID(id)) != 64 {
		t.Fatal("the session must be stored under the hash of its identifier")
	}
	got, err := repo.GetSession(id)
	if err != nil || got.ID != id || got.UserID != "usr-1" {
		t.Fatalf("GetSession by identifier: %+v, %v", got, err)
	}
	// The hash itself is not a credential.
	if _, err := repo.GetSession(HashSessionID(id)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the stored hash must not be accepted as an identifier: %v", err)
	}
	if err := repo.TouchSession(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteSession(id); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetSession(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session still found: %v", err)
	}
}

func TestLogAudit_BoundsAndCleansFreeText(t *testing.T) {
	repo := newTestFileRepo(t)
	entry := &model.AuditEntry{
		Timestamp: time.Now().UTC(),
		Actor:     "oidc\x00_subsystem\r\nFORGED actor",
		IP:        "192.0.2.1",
		UserAgent: strings.Repeat("A", 5000) + "\nForged: header",
		Action:    "TEST",
		Details: map[string]string{
			"claim\nkey": "line1\r\nline2\x1b[31m red \u202eevil",
			"long":       strings.Repeat("x", 100000),
		},
	}
	if err := repo.LogAudit(entry); err != nil {
		t.Fatal(err)
	}
	rows, _ := repo.ListAudit(AuditFilter{Action: "TEST"})
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	got := rows[0]
	if len([]rune(got.UserAgent)) != maxAuditUserAgentLen {
		t.Errorf("user agent has %d characters, want %d", len([]rune(got.UserAgent)), maxAuditUserAgentLen)
	}
	for field, v := range map[string]string{"actor": got.Actor, "userAgent": got.UserAgent, "claim": got.Details["claim key"], "long": got.Details["long"]} {
		if strings.ContainsAny(v, "\r\n\x00\x1b\u202e") {
			t.Errorf("%s still carries control characters: %q", field, v)
		}
	}
	if got.Details["claim key"] != "line1 line2[31m red evil" {
		t.Errorf("unexpected cleaned value: %q", got.Details["claim key"])
	}
	if len([]rune(got.Details["long"])) != maxAuditDetailValueLen {
		t.Errorf("a detail value is not bounded: %d", len(got.Details["long"]))
	}
}

type failingAuditRepo struct{ Repository }

func (failingAuditRepo) LogAudit(*model.AuditEntry) error { return errors.New("storage down") }

func TestRecordAudit_ReportsTheFailure(t *testing.T) {
	repo := newTestFileRepo(t)
	if err := RecordAudit(repo, &model.AuditEntry{Action: "X", Timestamp: time.Now()}); err != nil {
		t.Fatalf("a written row is not an error: %v", err)
	}
	err := RecordAudit(failingAuditRepo{repo}, &model.AuditEntry{Action: "X"})
	if !errors.Is(err, ErrAuditWrite) {
		t.Fatalf("got %v, want ErrAuditWrite", err)
	}
	if err := RecordAudit(nil, &model.AuditEntry{Action: "X"}); !errors.Is(err, ErrAuditWrite) {
		t.Fatalf("no repository: got %v", err)
	}
	TryAudit(failingAuditRepo{repo}, &model.AuditEntry{Action: "X"}) // logged, no panic
}

func TestFileRepository_SaveUserProtectingLastAdmin(t *testing.T) {
	repo := newTestFileRepo(t)
	for i := 1; i <= 2; i++ {
		_ = repo.SaveUser(&model.User{ID: fmt.Sprintf("a%d", i), Username: fmt.Sprintf("a%d", i), Email: fmt.Sprintf("a%d@example.org", i), Role: model.RoleAdmin, Status: model.UserStatusActive})
	}
	demote := func(name string) error {
		u, _ := repo.GetUser(name)
		u.Status = model.UserStatusDisabled
		return repo.SaveUserProtectingLastAdmin(u)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"a1", "a2"} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = demote(name) }()
	}
	wg.Wait()
	if n, _ := repo.CountActiveAdmins(); n != 1 {
		t.Fatalf("%d active administrators left, want 1 (errors: %v, %v)", n, errs[0], errs[1])
	}
	if !errors.Is(errs[0], ErrLastActiveAdmin) && !errors.Is(errs[1], ErrLastActiveAdmin) {
		t.Fatalf("one of the two changes must be refused: %v, %v", errs[0], errs[1])
	}
	// A role change counts too.
	last, _ := repo.GetUserByEmail("a1@example.org")
	if last.Status != model.UserStatusActive {
		last, _ = repo.GetUserByEmail("a2@example.org")
	}
	last.Role = model.RoleOperator
	if err := repo.SaveUserProtectingLastAdmin(last); !errors.Is(err, ErrLastActiveAdmin) {
		t.Fatalf("demoting the last administrator: got %v", err)
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The command does not turn an existing account that is not an administrator into one unless the
// promotion is confirmed; when it is, the audit row records the previous role.
func TestBootstrapAdmin_PromotionNeedsConfirmation(t *testing.T) {
	ctx := context.Background()
	base := newAccountsRepo(t)
	svc := NewAccountService(base)
	declarant := &model.User{Username: "dana", Email: "dana@example.org", Role: model.RoleDeclarant, Status: model.UserStatusActive}
	if err := base.SaveUser(declarant); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.BootstrapAdmin(ctx, "dana@example.org", "dana", ""); !errors.Is(err, ErrPromotionNotConfirmed) {
		t.Fatalf("got %v, want ErrPromotionNotConfirmed", err)
	}
	got, _ := base.GetUserByEmail("dana@example.org")
	if got.Role != model.RoleDeclarant || got.Status != model.UserStatusActive {
		t.Fatalf("the refused command changed the account: %+v", got)
	}

	if _, err := svc.BootstrapAdminPromoting(ctx, true, "dana@example.org", "dana", ""); err != nil {
		t.Fatal(err)
	}
	got, _ = base.GetUserByEmail("dana@example.org")
	if got.Role != model.RoleAdmin {
		t.Fatalf("role = %q after a confirmed promotion", got.Role)
	}
	entries, err := base.ListAudit(repository.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "ADMIN_BOOTSTRAP_UPDATE" {
			found = true
			if e.Details["previous_role"] != string(model.RoleDeclarant) {
				t.Errorf("previous_role = %q, want %q", e.Details["previous_role"], model.RoleDeclarant)
			}
		}
	}
	if !found {
		t.Fatal("no audit row")
	}

	// Resetting an account that is already an administrator needs no confirmation.
	if _, err := svc.BootstrapAdmin(ctx, "dana@example.org", "dana", ""); err != nil {
		t.Fatalf("reset of an administrator: %v", err)
	}
}

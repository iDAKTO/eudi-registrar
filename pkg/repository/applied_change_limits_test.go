// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func appliedChange(account, org string) *model.Request {
	now := time.Now().UTC()
	return &model.Request{
		RequestID:     repository.NewRequestID(),
		Type:          model.ReqTypeUpdateTransparency,
		WRPIdentifier: org,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   account,
		CreatedAt:     now,
		UpdatedAt:     now,
		Decision:      &model.Decision{DecidedAt: now, DecidedBy: "system", Outcome: "ACCEPTED"},
	}
}

// fileAll files the changes at the same time and returns how many were stored and the errors of
// the others.
func fileAll(t *testing.T, repo repository.Repository, limits repository.AppliedChangeLimits, reqs []*model.Request) (int, []error) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	stored := 0
	var refused []error
	for _, r := range reqs {
		wg.Add(1)
		go func(r *model.Request) {
			defer wg.Done()
			err := repository.SaveAppliedChangeWithinLimits(context.Background(), repo, r, limits)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				stored++
			} else {
				refused = append(refused, err)
			}
		}(r)
	}
	wg.Wait()
	return stored, refused
}

// Changes applied at once are bounded per account and per organisation, counted in the storage
// under a lock: requests in flight at the same instant cannot pass the bound together, and
// nothing is stored beyond it.
func TestSaveAppliedChangeWithinLimits_BoundsAreHeldUnderConcurrency(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			run := fmt.Sprintf("%d", time.Now().UnixNano())

			// One account, one organisation: the bound per account.
			account, org := "acct-"+run+"@example.org", "FR-SIREN-A"+run
			var reqs []*model.Request
			for i := 0; i < 12; i++ {
				reqs = append(reqs, appliedChange(account, org))
			}
			stored, refused := fileAll(t, repo, repository.AppliedChangeLimits{PerAccount: 5, PerOrganisation: 50}, reqs)
			if stored != 5 || len(refused) != 7 {
				t.Fatalf("per account: %d stored, %d refused; want 5 and 7", stored, len(refused))
			}
			for _, err := range refused {
				if !errors.Is(err, repository.ErrTooManyAppliedChangesAccount) {
					t.Errorf("refusal: %v", err)
				}
			}
			all, _, _ := repo.ListRequests(repository.RequestFilter{SubmittedBy: account})
			if len(all) != 5 {
				t.Errorf("%d requests stored for the account, want 5", len(all))
			}

			// Several accounts, one organisation: the bound per organisation.
			org2 := "FR-SIREN-B" + run
			reqs = nil
			for i := 0; i < 10; i++ {
				reqs = append(reqs, appliedChange(fmt.Sprintf("acct%d-%s@example.org", i, run), org2))
			}
			stored, refused = fileAll(t, repo, repository.AppliedChangeLimits{PerAccount: 50, PerOrganisation: 4}, reqs)
			if stored != 4 || len(refused) != 6 {
				t.Fatalf("per organisation: %d stored, %d refused; want 4 and 6", stored, len(refused))
			}
			for _, err := range refused {
				if !errors.Is(err, repository.ErrTooManyAppliedChangesOrganisation) {
					t.Errorf("refusal: %v", err)
				}
			}
		})
	}
}

// A change that a reviewer decided, a held one and a refused one do not count as applied at once;
// the changes in flight count against the bound on refused submissions, as each may fail.
func TestSaveAppliedChangeWithinLimits_CountsOnlyChangesAppliedWithoutReview(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			run := fmt.Sprintf("%d", time.Now().UnixNano())
			account, org := "acct-"+run+"@example.org", "FR-SIREN-C"+run
			limits := repository.AppliedChangeLimits{PerAccount: 2, PerOrganisation: 2}

			reviewed := appliedChange(account, org)
			reviewed.Decision.DecidedBy = "operator@example.org"
			held := appliedChange(account, org)
			held.Decision, held.HeldReason = nil, "held"
			refused := appliedChange(account, org)
			refused.Status = model.ReqStatusAutoRejected
			for _, r := range []*model.Request{reviewed, held, refused} {
				if err := repo.SaveRequest(r); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 2; i++ {
				if err := repository.SaveAppliedChangeWithinLimits(context.Background(), repo, appliedChange(account, org), limits); err != nil {
					t.Fatalf("change %d: %v", i, err)
				}
			}
			if err := repository.SaveAppliedChangeWithinLimits(context.Background(), repo, appliedChange(account, org), limits); !errors.Is(err, repository.ErrTooManyAppliedChangesAccount) {
				t.Fatalf("third change: %v, want the account bound", err)
			}

			// In flight: each of them may become a refused submission.
			account2, org2 := "acct2-"+run+"@example.org", "FR-SIREN-D"+run
			big := repository.AppliedChangeLimits{PerAccount: 1000, PerOrganisation: 1000}
			stored := 0
			for i := 0; i < repository.MaxRefusedSubmissionsPerAccount+5; i++ {
				err := repository.SaveAppliedChangeWithinLimits(context.Background(), repo, appliedChange(account2, org2), big)
				if err == nil {
					stored++
				} else if !errors.Is(err, repository.ErrTooManyRefusedSubmissions) {
					t.Fatal(err)
				}
			}
			if stored != repository.MaxRefusedSubmissionsPerAccount {
				t.Fatalf("%d changes in flight stored, want %d", stored, repository.MaxRefusedSubmissionsPerAccount)
			}
		})
	}
}

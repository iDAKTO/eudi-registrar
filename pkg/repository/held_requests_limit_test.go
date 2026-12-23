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

// A change held for an operator is bounded per organisation (one) and per account (at most
// MaxOpenRequestsPerAccount) also when many are filed at the same moment, on both storages; a
// failure of the file that goes with it leaves nothing stored (PostgreSQL).
func TestSaveHeldRequestWithinLimits(t *testing.T) {
	isHeld := func(r *model.Request) bool { return r.HeldReason != "" && r.Status == model.ReqStatusUnderReview }
	prepare := func(r *model.Request) { r.HeldReason = "daily limit" }
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			ctx := context.Background()
			tag := time.Now().UnixNano() % 1_000_000_000
			newChange := func(account string, id string, org string) *model.Request {
				return &model.Request{
					RequestID: id, Type: model.ReqTypeUpdateTransparency, Status: model.ReqStatusUnderReview,
					SubmittedBy: account, WRPIdentifier: org, CreatedAt: time.Now().UTC(), Proposed: model.WalletRelyingParty{Identifier: org},
				}
			}
			concurrently := func(reqs []*model.Request) (stored int, errs []error) {
				errs = make([]error, len(reqs))
				var wg sync.WaitGroup
				start := make(chan struct{})
				for i, r := range reqs {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						errs[i] = repository.SaveHeldRequestWithinLimits(ctx, repo, r, isHeld, prepare, nil)
					}()
				}
				close(start)
				wg.Wait()
				for _, err := range errs {
					if err == nil {
						stored++
					}
				}
				return stored, errs
			}

			t.Run("one per organisation", func(t *testing.T) {
				for round := 0; round < 5; round++ {
					var reqs []*model.Request
					for i := 0; i < 20; i++ {
						reqs = append(reqs, newChange(fmt.Sprintf("acct-org-%d", tag), fmt.Sprintf("same-%d-%d-%d", tag, round, i), fmt.Sprintf("FR-SIREN-H%d-%d", tag, round)))
					}
					stored, errs := concurrently(reqs)
					if stored != 1 {
						t.Fatalf("round %d: %d held requests stored for one organisation, want 1", round, stored)
					}
					for _, err := range errs {
						if err != nil && !errors.Is(err, repository.ErrHeldRequestExists) {
							t.Fatalf("refusal = %v, want ErrHeldRequestExists", err)
						}
					}
				}
			})

			t.Run("bound per account", func(t *testing.T) {
				account := fmt.Sprintf("acct-bound-%d", tag)
				for i := 0; i < repository.MaxOpenRequestsPerAccount-1; i++ {
					r := newChange(account, fmt.Sprintf("old-%d-%d", tag, i), fmt.Sprintf("FR-SIREN-O%d-%d", tag, i))
					if err := repository.SaveHeldRequestWithinLimits(ctx, repo, r, isHeld, prepare, nil); err != nil {
						t.Fatal(err)
					}
				}
				var reqs []*model.Request
				for i := 0; i < 30; i++ {
					reqs = append(reqs, newChange(account, fmt.Sprintf("new-%d-%d", tag, i), fmt.Sprintf("FR-SIREN-N%d-%d", tag, i)))
				}
				stored, errs := concurrently(reqs)
				if stored != 1 {
					t.Fatalf("%d more held requests were stored for an account one below the bound, want 1", stored)
				}
				for _, err := range errs {
					if err != nil && !errors.Is(err, repository.ErrTooManyHeldRequests) {
						t.Fatalf("refusal = %v, want ErrTooManyHeldRequests", err)
					}
				}
			})

			if fx.Name == "PostgresRepository" {
				t.Run("a failing extra step stores nothing", func(t *testing.T) {
					r := newChange(fmt.Sprintf("acct-extra-%d", tag), fmt.Sprintf("extra-%d", tag), fmt.Sprintf("FR-SIREN-E%d", tag))
					boom := errors.New("the file could not be stored")
					err := repository.SaveHeldRequestWithinLimits(ctx, repo, r, isHeld, prepare, func(repository.Repository) error { return boom })
					if !errors.Is(err, boom) {
						t.Fatalf("err = %v", err)
					}
					if got, err := repo.GetRequest(r.RequestID); err == nil && got != nil {
						t.Fatalf("the request was stored although the step after it failed: %+v", got)
					}
				})
			}
		})
	}
}

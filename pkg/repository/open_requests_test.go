// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func openIdentityRequest(id, identifier, account, contactEmail string) *model.Request {
	req := &model.Request{
		RequestID:     id,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: identifier,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   account,
	}
	req.Proposed.LegalName = "Organisation " + identifier
	if contactEmail != "" {
		req.Proposed.Contact = &model.ElectronicAddress{Email: contactEmail}
	}
	return req
}

// The requests of an account are the ones it filed, whatever contact address the declaration
// carries; another account cannot raise someone's count by naming them as the contact.
func TestOpenRequests_CountedBySubmittingAccount(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			for i := 0; i < 3; i++ {
				if err := repo.SaveRequest(openIdentityRequest(fmt.Sprintf("req-a%d", i), fmt.Sprintf("FR-SIREN-A%d", i), "alice@example.org", "contact@company.example")); err != nil {
					t.Fatal(err)
				}
			}
			// Another account files requests that name Alice as their contact.
			for i := 0; i < repository.MaxOpenRequestsPerAccount+2; i++ {
				if err := repo.SaveRequest(openIdentityRequest(fmt.Sprintf("req-m%d", i), fmt.Sprintf("FR-SIREN-M%d", i), "mallory@example.org", "alice@example.org")); err != nil {
					t.Fatal(err)
				}
			}
			// A closed request does not count.
			closed := openIdentityRequest("req-closed", "FR-SIREN-C", "alice@example.org", "")
			closed.Status = model.ReqStatusRefused
			if err := repo.SaveRequest(closed); err != nil {
				t.Fatal(err)
			}

			if n, err := repository.CountOpenIdentityRequests(repo, "alice@example.org"); err != nil || n != 3 {
				t.Fatalf("alice: %d open requests (err %v), want 3", n, err)
			}
			if err := repository.CheckOpenRequestLimit(repo, "alice@example.org"); err != nil {
				t.Fatalf("alice is far from the limit: %v", err)
			}
			if err := repository.CheckOpenRequestLimit(repo, "mallory@example.org"); !errors.Is(err, repository.ErrTooManyOpenRequests) {
				t.Fatalf("mallory is over the limit: %v", err)
			}
			if n, _ := repository.CountOpenIdentityRequests(repo, "contact@company.example"); n != 0 {
				t.Fatalf("the contact address of a declaration is not an account: %d", n)
			}

			byAccount, total, err := repo.ListRequests(repository.RequestFilter{SubmittedBy: "alice@example.org"})
			if err != nil || total != 4 || len(byAccount) != 4 {
				t.Fatalf("SubmittedBy filter: %d requests, total %d, err %v; want 4", len(byAccount), total, err)
			}
		})
	}
}

// The limit and the rule "one open request per account and organisation" hold when many callers
// file at the same time, which is what several replicas do.
func TestSaveRequestWithinLimits_Concurrent(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name+"/limit", func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			const callers = 32
			errs := make([]error, callers)
			var wg sync.WaitGroup
			for i := 0; i < callers; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs[i] = repository.SaveRequestWithinLimits(context.Background(), repo,
						openIdentityRequest(fmt.Sprintf("req-%d", i), fmt.Sprintf("FR-SIREN-%03d", i), "alice@example.org", ""), nil)
				}(i)
			}
			wg.Wait()
			ok, refused := 0, 0
			for _, err := range errs {
				switch {
				case err == nil:
					ok++
				case errors.Is(err, repository.ErrTooManyOpenRequests):
					refused++
				default:
					t.Fatalf("unexpected error: %v", err)
				}
			}
			if ok != repository.MaxOpenRequestsPerAccount || refused != callers-ok {
				t.Fatalf("%d filed and %d refused, want %d and %d", ok, refused, repository.MaxOpenRequestsPerAccount, callers-repository.MaxOpenRequestsPerAccount)
			}
			if n, _ := repository.CountOpenIdentityRequests(repo, "alice@example.org"); n != repository.MaxOpenRequestsPerAccount {
				t.Fatalf("%d requests stored, want %d", n, repository.MaxOpenRequestsPerAccount)
			}
		})
		t.Run(fix.Name+"/same organisation", func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			const callers = 12
			errs := make([]error, callers)
			var wg sync.WaitGroup
			for i := 0; i < callers; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs[i] = repository.SaveRequestWithinLimits(context.Background(), repo,
						openIdentityRequest(fmt.Sprintf("req-%d", i), "FR-SIREN-000000018", "alice@example.org", ""), nil)
				}(i)
			}
			wg.Wait()
			ok := 0
			for _, err := range errs {
				switch {
				case err == nil:
					ok++
				case errors.Is(err, repository.ErrRequestInProgress):
				default:
					t.Fatalf("unexpected error: %v", err)
				}
			}
			if ok != 1 {
				t.Fatalf("%d requests filed for one organisation by one account, want 1", ok)
			}
			// Another account is not blocked by it.
			if err := repository.SaveRequestWithinLimits(context.Background(), repo,
				openIdentityRequest("req-bob", "FR-SIREN-000000018", "bob@example.org", ""), nil); err != nil {
				t.Fatalf("another account must be able to file: %v", err)
			}
		})
	}
}

func refusedSubmission(id, account string, at time.Time) *model.Request {
	req := openIdentityRequest(id, "FR-SIREN-"+id, account, "")
	req.Status = model.ReqStatusAutoRejected
	req.CreatedAt = at
	return req
}

// A submission that fails the automatic checks is stored up to a bound per account over a rolling
// period; beyond it nothing is stored (not even through the extra step). Refusals older than
// the period, and those of another account, do not count; an abandoned refusal still does.
func TestSaveRequestWithinLimits_RefusedSubmissionsAreBounded(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			ctx := context.Background()
			now := time.Now().UTC()

			if err := repo.SaveRequest(refusedSubmission("old", "alice@example.org", now.Add(-2*repository.RefusedSubmissionWindow))); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 5; i++ {
				if err := repo.SaveRequest(refusedSubmission(fmt.Sprintf("bob%d", i), "bob@example.org", now)); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < repository.MaxRefusedSubmissionsPerAccount; i++ {
				extraRan := false
				err := repository.SaveRequestWithinLimits(ctx, repo, refusedSubmission(fmt.Sprintf("a%d", i), "alice@example.org", now), func(repository.Repository) error {
					extraRan = true
					return nil
				})
				if err != nil || !extraRan {
					t.Fatalf("refusal %d under the bound: %v (extra ran: %v)", i, err, extraRan)
				}
			}
			// Abandoning a refusal does not free its place.
			abandoned := refusedSubmission("a0", "alice@example.org", now)
			abandoned.Status = model.ReqStatusAbandoned
			if err := repo.SaveRequest(abandoned); err != nil {
				t.Fatal(err)
			}
			extraRan := false
			err := repository.SaveRequestWithinLimits(ctx, repo, refusedSubmission("over", "alice@example.org", now), func(repository.Repository) error {
				extraRan = true
				return nil
			})
			if !errors.Is(err, repository.ErrTooManyRefusedSubmissions) || extraRan {
				t.Fatalf("over the bound: %v (extra ran: %v)", err, extraRan)
			}
			if got, _ := repo.GetRequest("over"); got != nil {
				t.Fatal("a refused submission over the bound was stored")
			}
			// An open request is not a refusal: it is not held back by them.
			if err := repository.SaveRequestWithinLimits(ctx, repo, openIdentityRequest("ok", "FR-SIREN-OK", "alice@example.org", ""), nil); err != nil {
				t.Fatalf("an open request after refusals: %v", err)
			}
			// Another account is not affected.
			if err := repository.SaveRequestWithinLimits(ctx, repo, refusedSubmission("b-new", "bob@example.org", now), nil); err != nil {
				t.Fatalf("another account: %v", err)
			}
		})
	}
}

// Concurrent refused submissions of one account never pass the bound.
func TestSaveRequestWithinLimits_RefusedSubmissionsConcurrent(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			var wg sync.WaitGroup
			for i := 0; i < repository.MaxRefusedSubmissionsPerAccount+10; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_ = repository.SaveRequestWithinLimits(context.Background(), repo, refusedSubmission(fmt.Sprintf("c%d", i), "carol@example.org", time.Now().UTC()), nil)
				}(i)
			}
			wg.Wait()
			_, total, _ := repo.ListRequests(repository.RequestFilter{SubmittedBy: "carol@example.org"})
			if total != repository.MaxRefusedSubmissionsPerAccount {
				t.Fatalf("%d refused submissions stored, want %d", total, repository.MaxRefusedSubmissionsPerAccount)
			}
		})
	}
}

func TestNewRequestID_IsRandom(t *testing.T) {
	a, b := repository.NewRequestID(), repository.NewRequestID()
	if a == b || !regexp.MustCompile(`^req-[0-9a-f]{32}$`).MatchString(a) {
		t.Fatalf("request identifiers %q and %q are not distinct random identifiers", a, b)
	}
}

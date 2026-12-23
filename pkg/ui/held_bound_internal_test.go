// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// Changes held for an operator are bounded per account and per organisation also when they are
// filed at the same moment: of many concurrent holds, only as many as the bound allows are stored.
func TestHoldForReview_BoundsHoldWhenFiledConcurrently(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &UIHandler{repo: repo}
	alice := &model.User{Username: "alice@example.org", Role: model.RoleDeclarant}
	bob := &model.User{Username: "bob@example.org", Role: model.RoleDeclarant}
	now := time.Now().UTC()
	user := alice
	changeOf := func(id, org string) *model.Request {
		req := &model.Request{
			RequestID: id, Type: model.ReqTypeUpdateTransparency, Status: model.ReqStatusUnderReview,
			SubmittedBy: user.Username, WRPIdentifier: org, CreatedAt: now,
		}
		return req
	}
	run := func(reqs []*model.Request) (held int) {
		var wg sync.WaitGroup
		results := make([]bool, len(reqs))
		start := make(chan struct{})
		for i, r := range reqs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, e := h.holdForReview(r, user, fmt.Errorf("daily limit"))
				if e != nil {
					t.Errorf("hold %d: %+v", i, e)
				}
				results[i] = ok
			}()
		}
		close(start)
		wg.Wait()
		for _, ok := range results {
			if ok {
				held++
			}
		}
		return held
	}

	t.Run("one request held per organisation", func(t *testing.T) {
		for round := 0; round < 10; round++ {
			var reqs []*model.Request
			for i := 0; i < 40; i++ {
				reqs = append(reqs, changeOf(fmt.Sprintf("same-org-%d-%d", round, i), fmt.Sprintf("FR-SIREN-SAME%d", round)))
			}
			if held := run(reqs); held != 1 {
				t.Fatalf("round %d: %d requests were held for one organisation, want 1", round, held)
			}
		}
	})

	t.Run("bound per account", func(t *testing.T) {
		user = bob
		// The account already holds all but one of the changes it may have held.
		for i := 0; i < repository.MaxOpenRequestsPerAccount-1; i++ {
			r := changeOf(fmt.Sprintf("old-%d", i), fmt.Sprintf("FR-SIREN-OLD%d", i))
			workflow.HoldForReview(r, "daily limit", now, 10)
			if err := repo.SaveRequest(r); err != nil {
				t.Fatal(err)
			}
		}
		var reqs []*model.Request
		for i := 0; i < 60; i++ {
			reqs = append(reqs, changeOf(fmt.Sprintf("new-%d", i), fmt.Sprintf("FR-SIREN-NEW%d", i)))
		}
		held := run(reqs)
		mine, _, err := repo.ListRequests(repository.RequestFilter{SubmittedBy: bob.Username, Status: model.ReqStatusUnderReview})
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, r := range mine {
			if isHeldRequest(r) {
				total++
			}
		}
		if total != repository.MaxOpenRequestsPerAccount || held != 1 {
			t.Fatalf("the account holds %d changes for review (%d filed just now), want %d (the bound) and 1", total, held, repository.MaxOpenRequestsPerAccount)
		}
	})
}

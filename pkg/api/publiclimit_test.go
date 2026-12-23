// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// When the table of clients is full, a new client still gets a counter of its own: two new
// clients do not share one, and the client with the oldest window is the one dropped.
func TestRateLimiter_FullTableGivesNewClientsTheirOwnCounter(t *testing.T) {
	lim := newRateLimiter(1)
	start := time.Unix(1_000_000, 0)
	for i := 0; i < maxRateClients; i++ {
		lim.allow(fmt.Sprintf("old-%d", i), start.Add(time.Duration(i)*time.Millisecond))
	}
	now := start.Add(10 * time.Second)
	if ok, _ := lim.allow("new-a", now); !ok {
		t.Fatal("the first new client must be counted on its own")
	}
	if ok, _ := lim.allow("new-b", now); !ok {
		t.Fatal("a second new client must not share the counter of the first")
	}
	if ok, _ := lim.allow("new-a", now); ok {
		t.Fatal("the limit still applies to a client that has a counter")
	}
	if len(lim.clients) != maxRateClients || lim.order.Len() != maxRateClients {
		t.Fatalf("the table grew: %d clients, %d in order", len(lim.clients), lim.order.Len())
	}
	if _, kept := lim.clients["old-0"]; kept {
		t.Error("the oldest client must be the one dropped")
	}
	if _, kept := lim.clients[fmt.Sprintf("old-%d", maxRateClients-1)]; !kept {
		t.Error("the most recent clients must be kept")
	}
}

// A window that has ended starts again from zero, and a refund only takes back a request of the
// window it was counted in.
func TestRateLimiter_WindowAndRefund(t *testing.T) {
	lim := newRateLimiter(2)
	t0 := time.Unix(2_000_000, 0)
	c, over, _ := lim.count("a", t0)
	if over {
		t.Fatal("first request over the limit")
	}
	lim.count("a", t0)
	if _, over, _ := lim.count("a", t0); !over {
		t.Fatal("third request must be over the limit")
	}
	lim.refund(c, t0) // takes one back: the window holds 2 again
	if _, over, _ := lim.count("a", t0); !over {
		t.Fatal("a refund must not make room for more than the request it takes back")
	}
	later := t0.Add(rateWindow + time.Second)
	if _, over, _ := lim.count("a", later); over {
		t.Fatal("a new window starts from zero")
	}
	lim.refund(c, t0) // the old window: no effect on the new one
	lim.count("a", later)
	if _, over, _ := lim.count("a", later); !over {
		t.Fatal("a refund of an ended window must not touch the current one")
	}
}

type blockingListRepo struct {
	repository.Repository
	release chan struct{}
	started chan struct{}
	calls   atomic.Int32
	err     error
}

func (r *blockingListRepo) ListWRPs(repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	r.calls.Add(1)
	select {
	case r.started <- struct{}{}:
	default:
	}
	<-r.release
	if r.err != nil {
		return nil, "", r.err
	}
	return []*model.WalletRelyingParty{{Identifier: "FR-SIREN-1"}}, "", nil
}

// While the register is being read, other callers wait for that same read and stop waiting when
// their own request ends: nobody queues on a lock held across the database call.
func TestWRPListCache_DoesNotHoldItsLockWhileReading(t *testing.T) {
	repo := &blockingListRepo{release: make(chan struct{}), started: make(chan struct{}, 1)}
	cache := &wrpListCache{ttl: time.Minute}
	now := time.Now()

	first := make(chan error, 1)
	go func() { _, err := cache.get(context.Background(), repo, now); first <- err }()
	<-repo.started

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := cache.get(ctx, repo, now); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the second caller got a list before the read ended")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the second caller is stuck behind the lock of the read in progress")
	}

	close(repo.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := repo.calls.Load(); n != 1 {
		t.Fatalf("the register was read %d times, want 1", n)
	}
	if list, err := cache.get(context.Background(), repo, now.Add(time.Second)); err != nil || len(list) != 1 {
		t.Fatalf("the list must be served from the cache: %v %v", list, err)
	}
	if n := repo.calls.Load(); n != 1 {
		t.Fatalf("a cached list was read again (%d reads)", n)
	}
}

// A failed read is not kept: the next call reads again.
func TestWRPListCache_DoesNotKeepAFailure(t *testing.T) {
	repo := &blockingListRepo{release: make(chan struct{}), started: make(chan struct{}, 1), err: errors.New("database down")}
	close(repo.release)
	cache := &wrpListCache{ttl: time.Minute}
	for i := 0; i < 2; i++ {
		if _, err := cache.get(context.Background(), repo, time.Now()); err == nil {
			t.Fatal("the failure must be reported")
		}
	}
	if n := repo.calls.Load(); n != 2 {
		t.Fatalf("%d reads, want 2 (a failure is not cached)", n)
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// blockingRepo holds ListWRPs (the first call of a purge) until it is released.
type blockingRepo struct {
	repository.Repository
	armed   atomic.Bool
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingRepo) ListWRPs(f repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	if b.armed.Load() {
		b.once.Do(func() { close(b.started) })
		<-b.release
	}
	return b.Repository.ListWRPs(f)
}

// The channel returned by StartKeyPurger is closed only when the purge in progress has finished:
// a shutdown that waits on it does not close the database under a running purge.
func TestStartKeyPurger_DoneIsClosedAfterThePurgeInProgress(t *testing.T) {
	_, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	blocking := &blockingRepo{Repository: repo, started: make(chan struct{}), release: make(chan struct{})}
	svc, err := issuance.NewService(blocking, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}

	blocking.armed.Store(true) // the service is built: from now on, a listing blocks
	ctx, cancel := context.WithCancel(context.Background())
	done := svc.StartKeyPurger(ctx)
	select {
	case <-blocking.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first purge did not start")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("the purger reported itself stopped while a purge was still running")
	case <-time.After(300 * time.Millisecond):
	}
	close(blocking.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the purger did not stop after its purge finished")
	}
}

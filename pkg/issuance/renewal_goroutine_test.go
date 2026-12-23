// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// slowRenewalRepo makes the renewal job run until it is told to stop, and counts the reads that the
// CRL and status list refresh make.
type slowRenewalRepo struct {
	repository.Repository
	started chan struct{}
	ticks   atomic.Int64
}

func (r *slowRenewalRepo) RunExclusive(ctx context.Context, job string, fn func(context.Context) error) (bool, error) {
	select {
	case r.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return true, ctx.Err()
}

func (r *slowRenewalRepo) GetStatusList(id string) (*model.StatusListRecord, error) {
	r.ticks.Add(1)
	return r.Repository.GetStatusList(id)
}

// The renewal job runs in its own goroutine: while it runs, the refresh of the CRL and of the status
// list goes on, and stopping the refresher stops the job and waits for it.
func TestRefresher_TheRenewalJobDoesNotDelayTheCRLRefresh(t *testing.T) {
	_, base, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.CRL.CheckInterval = 20 * time.Millisecond
	repo := &slowRenewalRepo{Repository: base, started: make(chan struct{}, 1)}
	svc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartCRLRefresher(ctx)

	select {
	case <-repo.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the renewal job did not start")
	}
	seen := repo.ticks.Load()
	deadline := time.Now().Add(5 * time.Second)
	for repo.ticks.Load() < seen+3 {
		if time.Now().After(deadline) {
			t.Fatal("the CRL and status list refresh stopped while the renewal job was running")
		}
		time.Sleep(10 * time.Millisecond)
	}

	stopped := make(chan struct{})
	go func() { svc.StopCRLRefresher(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stopping the refresher did not stop the renewal job")
	}
}

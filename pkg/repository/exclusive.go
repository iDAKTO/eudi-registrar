// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"fmt"
	"sync"
)

// exclusiveJobs holds the jobs that run in this process, for the file repository (one process).
var exclusiveJobs sync.Map

// RunExclusive runs fn when no other replica is running the job of the same name, and reports
// whether it ran. A replica that finds the job running does not wait: it returns false and leaves
// the work to the one that runs it, which is what a periodic job wants.
//
// With PostgreSQL the claim is a transaction-level advisory lock (pg_try_advisory_xact_lock) on a
// key derived from the job name, held by a transaction that stays open while fn runs: it is
// released when the function returns, and by the database when the connection is lost. With the
// file repository, which has one process, the claim is a mutual exclusion in memory.
func (r *PostgresRepository) RunExclusive(ctx context.Context, job string, fn func(ctx context.Context) error) (bool, error) {
	ran := false
	err := r.WithTx(ctx, func(tx Repository) error {
		pg := tx.(*PostgresRepository)
		var got bool
		if err := pg.qe().QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", exclusiveJobKey(job)).Scan(&got); err != nil {
			return fmt.Errorf("claiming the job %q: %w", job, err)
		}
		if !got {
			return nil
		}
		ran = true
		return fn(ctx)
	})
	return ran, err
}

// RunExclusive is the file repository's version: see PostgresRepository.RunExclusive.
func (r *FileRepository) RunExclusive(ctx context.Context, job string, fn func(ctx context.Context) error) (bool, error) {
	if _, busy := exclusiveJobs.LoadOrStore(r.baseDir+"/"+job, struct{}{}); busy {
		return false, nil
	}
	defer exclusiveJobs.Delete(r.baseDir + "/" + job)
	return true, fn(ctx)
}

// exclusiveJobKey is the advisory lock key of a job: derived from its name with SHA-256 (advisoryKey).
func exclusiveJobKey(job string) int64 {
	return advisoryKey(lockNamespaceJob, job)
}

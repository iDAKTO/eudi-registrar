// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// bulkRevocationsEntity owns the revoked certificates that these tests put in the store.
const bulkRevocationsEntity = "bulk-revocations-org"

// callCounter counts the reads of the store that the revocation list is built from.
type callCounter struct {
	repository.Repository
	expirations, revokedReads atomic.Int64
}

func (c *callCounter) GetCertificateExpiration(ctx context.Context, serial string) (time.Time, error) {
	c.expirations.Add(1)
	return c.Repository.GetCertificateExpiration(ctx, serial)
}

func (c *callCounter) GetRevokedCertificates(ctx context.Context, role string) ([]model.RevokedCertificateEntry, error) {
	c.revokedReads.Add(1)
	return c.Repository.GetRevokedCertificates(ctx, role)
}

// bulkStore is a store that holds n revoked access certificates that are not expired, and a service
// over it that has published the revocation list with all of them. The service starts with an empty
// registry, as a replica that did not take the withdrawals does.
type bulkStore struct {
	svc     *issuance.Service
	counter *callCounter
	cleanup func()
}

// newBulkStore opens the store of a backend with n revoked certificates. With the backend
// "file+registry" the registry of the process holds them too, as on the replica that took the
// withdrawals.
func newBulkStore(t *testing.T, backend string, n int) *bulkStore {
	t.Helper()
	switch backend {
	case "file":
		return newBulkFileStore(t, n, false)
	case "file+registry":
		return newBulkFileStore(t, n, true)
	default:
		return newBulkPostgresStore(t, n)
	}
}

func bulkEntries(n int) []model.RevokedCertificateEntry {
	now := time.Now().UTC()
	entries := make([]model.RevokedCertificateEntry, 0, n)
	for i := 0; i < n; i++ {
		entries = append(entries, model.RevokedCertificateEntry{
			SerialHex:  fmt.Sprintf("%032x", 0x1000000+i),
			EntityID:   bulkRevocationsEntity,
			RevokedAt:  now.Add(-time.Hour),
			ExpiresAt:  now.Add(300 * 24 * time.Hour),
			ReasonCode: 1,
		})
	}
	return entries
}

func newBulkFileStore(t *testing.T, n int, withRegistry bool) *bulkStore {
	t.Helper()
	dir, err := os.MkdirTemp("", "registrar-crl-cost-*")
	if err != nil {
		t.Fatal(err)
	}
	loader, cfg := bulkLoader(t, dir)
	seed, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = seed
	data, err := json.Marshal(bulkEntries(n))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crl", "revoked_certificates.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if withRegistry {
		var revoked []issuance.RevokedWRPAC
		for _, e := range bulkEntries(n) {
			revoked = append(revoked, issuance.RevokedWRPAC{WRPID: e.EntityID, SerialHex: e.SerialHex, RevokedAt: e.RevokedAt, ExpiresAt: e.ExpiresAt, Reason: e.ReasonCode})
		}
		registry, err := json.Marshal(issuance.CRLRegistry{CRLNumber: 1, Revoked: revoked})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "crl", "crl_registry.json"), registry, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	counter := &callCounter{Repository: repo}
	svc, err := issuance.NewService(counter, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	return &bulkStore{svc: svc, counter: counter, cleanup: func() { os.RemoveAll(dir) }}
}

func newBulkPostgresStore(t *testing.T, n int) *bulkStore {
	t.Helper()
	pg, sqlDB := setupPostgresForIssuance(t)
	if pg == nil {
		t.Skip("PostgreSQL is not available")
	}
	dir, err := os.MkdirTemp("", "registrar-crl-cost-*")
	if err != nil {
		t.Fatal(err)
	}
	loader, cfg := bulkLoader(t, dir)
	clean := func() {
		_, _ = sqlDB.Exec("DELETE FROM certificates WHERE entity_id = $1", bulkRevocationsEntity)
	}
	clean()
	if err := insertBulkCertificates(sqlDB, n); err != nil {
		t.Fatal(err)
	}
	counter := &callCounter{Repository: pg}
	svc, err := issuance.NewService(counter, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	return &bulkStore{svc: svc, counter: counter, cleanup: func() {
		clean()
		os.RemoveAll(dir)
		_ = sqlDB.Close()
		pg.Pool().Close()
	}}
}

func insertBulkCertificates(sqlDB *sql.DB, n int) error {
	_, err := sqlDB.Exec(`
		INSERT INTO certificates (serial_number, entity_id, role, cert_pem, chain_pem, not_before, not_after, status, revoked_at, revocation_reason)
		SELECT lpad(to_hex(16777216 + g), 32, '0'), $1, 'WRPAC', '', '', NOW() - INTERVAL '1 day', NOW() + INTERVAL '300 days', 'REVOKED', NOW() - INTERVAL '1 hour', 'keyCompromise'
		FROM generate_series(1, $2::int) AS g`, bulkRevocationsEntity, n)
	return err
}

// bulkLoader builds the demo PKI and the configuration of a service whose data directory is dir.
func bulkLoader(t *testing.T, dir string) (*crypto.CALoader, *config.Config) {
	t.Helper()
	caDir := filepath.Join(dir, "pki")
	issuance.GenerateTestPKI(t, caDir)
	cfg := &config.Config{
		Paths:    config.PathsConfig{DataDir: dir, CADir: caDir},
		Server:   config.ServerConfig{PublicURL: "https://registrar.example.test"},
		Security: config.SecurityConfig{KEKSecret: "test-kek-passphrase-32bytes-secret!", KeyRetentionDays: 7},
		PKI: config.PKIConfig{
			RegisterSignerName: "registrar-signer-v1", WRPACCAName: "ca-wrpac-v1",
			WRPRCSignerName: "wrprc-signer-v2", StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return loader, cfg
}

// The check of the revocation list reads the store a bounded number of times, whatever the number of
// revoked certificates: one read of the revoked rows (with their end of validity), not one query
// for each published entry. It holds when the list is renewed and when nothing changed.
func TestCRLCheck_StoreReadsDoNotGrowWithTheNumberOfRevocations(t *testing.T) {
	for _, backend := range []string{"file", "postgres"} {
		backend := backend
		t.Run(backend, func(t *testing.T) {
			var reads [2]int64
			var lookups [2]int64
			for i, n := range []int{100, 800} {
				b := newBulkStore(t, backend, n)
				defer b.cleanup()
				b.counter.expirations.Store(0)
				b.counter.revokedReads.Store(0)
				if err := b.svc.RegenerateAllPublished(); err != nil {
					t.Fatal(err)
				}
				// Nothing changed: the periodic check compares and signs nothing.
				if err := b.svc.CheckAndRenewCRL(context.Background()); err != nil {
					t.Fatal(err)
				}
				reads[i], lookups[i] = b.counter.revokedReads.Load(), b.counter.expirations.Load()
			}
			if lookups[1] > lookups[0]+2 || lookups[1] > 10 {
				t.Errorf("the end of validity was asked of the store %d times for 100 revocations and %d times for 800: one query for each published entry", lookups[0], lookups[1])
			}
			if reads[1] != reads[0] || reads[1] > 6 {
				t.Errorf("the revoked rows were read %d times for 100 revocations and %d times for 800: want a small constant", reads[0], reads[1])
			}
		})
	}
}

// The work of a check does not grow with the square of the number of revocations when the registry of
// the process holds them: the number of allocations, which does not depend on the machine, grows about
// four times when the number of revocations does, not sixteen times.
func TestCRLCheck_WorkDoesNotGrowQuadratically(t *testing.T) {
	allocations := func(n int) uint64 {
		b := newBulkStore(t, "file+registry", n)
		defer b.cleanup()
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		if err := b.svc.RegenerateAllPublished(); err != nil {
			t.Fatal(err)
		}
		if err := b.svc.CheckAndRenewCRL(context.Background()); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.Mallocs - before.Mallocs
	}
	small, large := allocations(250), allocations(1000)
	if ratio := float64(large) / float64(small); ratio > 7 {
		t.Errorf("%d allocations for 250 revocations and %d for 1000 (x%.1f): the work grows with the square of the number of revocations", small, large, ratio)
	}
}

// TestCRLCheck_Timings prints the time of one publication and one check for 1,000, 4,000 and 8,000
// unexpired revocations. It runs only when REGISTRAR_CRL_TIMINGS is set: it measures, it asserts nothing.
func TestCRLCheck_Timings(t *testing.T) {
	if os.Getenv("REGISTRAR_CRL_TIMINGS") == "" {
		t.Skip("set REGISTRAR_CRL_TIMINGS=1 to measure")
	}
	for _, backend := range []string{"file", "file+registry", "postgres"} {
		for _, n := range []int{1000, 4000, 8000} {
			backend, n := backend, n
			t.Run(fmt.Sprintf("%s/%d", backend, n), func(t *testing.T) {
				store := newBulkStore(t, backend, n)
				defer store.cleanup()
				start := time.Now()
				if err := store.svc.RegenerateAllPublished(); err != nil {
					t.Fatal(err)
				}
				published := time.Since(start)
				start = time.Now()
				if err := store.svc.CheckAndRenewCRL(context.Background()); err != nil {
					t.Fatal(err)
				}
				t.Logf("%s, %d revocations: publication %s, check with nothing to sign %s", backend, n, published.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
			})
		}
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/repository"
)

// reasonStore is a store, file or PostgreSQL, with what a service needs to run over it.
type reasonStore struct {
	name   string
	repo   repository.Repository
	loader *crypto.CALoader
	cfg    *config.Config
	dir    string
	// reopen is a restart: a new handle on the same stored state.
	reopen  func() repository.Repository
	cleanup func(wrpID string)
}

func eachStore(t *testing.T, fn func(t *testing.T, s *reasonStore)) {
	t.Helper()
	t.Run("file", func(t *testing.T) {
		_, repo, loader, cfg, dir := setupTestEnvironment(t)
		defer os.RemoveAll(dir)
		fn(t, &reasonStore{name: "file", repo: repo, loader: loader, cfg: cfg, dir: dir,
			reopen: func() repository.Repository {
				again, err := repository.NewFileRepository(dir)
				if err != nil {
					t.Fatal(err)
				}
				return again
			},
			cleanup: func(string) {}})
	})
	t.Run("postgres", func(t *testing.T) {
		pg, sqlDB := setupPostgresForIssuance(t)
		if pg == nil {
			return
		}
		defer sqlDB.Close()
		defer pg.Pool().Close()
		_, _, loader, cfg, dir := setupTestEnvironment(t)
		defer os.RemoveAll(dir)
		fn(t, &reasonStore{name: "postgres", repo: pg, loader: loader, cfg: cfg, dir: dir,
			reopen: func() repository.Repository { return pg },
			cleanup: func(wrpID string) {
				cleanupWRPData(context.Background(), sqlDB, wrpID, "req-create")
			}})
	})
}

// isPending reports whether an error says that the revocation is committed and its publication pending.
func isPending(err error) bool { return errors.Is(err, issuance.ErrPublicationPending) }

// crlReasonOf returns the reason code that the stored revocation list gives to a serial number.
func crlReasonOf(t *testing.T, repo repository.Repository, serialHex string) (int, bool) {
	t.Helper()
	rec, err := repo.GetCRL("WRPAC")
	if err != nil || rec == nil {
		t.Fatalf("reading the stored revocation list: %v", err)
	}
	rl, err := x509.ParseRevocationList(rec.CRLBytes)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := new(big.Int).SetString(strings.TrimPrefix(serialHex, "0x"), 16)
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(want) == 0 {
			return e.ReasonCode, true
		}
	}
	return 0, false
}

// reasonEnv registers an organisation with one access certificate in the store, served by a replica
// whose publication can be made to fail (a) and by another one that started before the withdrawal (b).
type reasonEnv struct {
	a, b    *issuance.Service
	hr      *hookedRepo
	store   *reasonStore
	wrpID   string
	serial  string
	certID  string
	wrprcID string
}

func newReasonEnv(t *testing.T, s *reasonStore, siren string) *reasonEnv {
	t.Helper()
	wrp := regressionWRP(siren, "Reasons", false, "reasons.org.example")
	s.cleanup(wrp.Identifier)
	t.Cleanup(func() { s.cleanup(wrp.Identifier) })
	hr := &hookedRepo{Repository: s.repo}
	a, err := issuance.NewService(hr, s.loader, s.cfg, s.dir)
	if err != nil {
		t.Fatal(err)
	}
	register(t, a, hr, "req-create", wrp)
	b, err := issuance.NewService(s.repo, s.loader, s.cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	acs := validWRPACs(t, hr, wrp.Identifier)
	if len(acs) != 1 {
		t.Fatalf("one access certificate expected, got %d", len(acs))
	}
	rcs := validWRPRCs(t, hr, wrp.Identifier)
	if len(rcs) != 1 {
		t.Fatalf("one registration certificate expected, got %d", len(rcs))
	}
	return &reasonEnv{a: a, b: b, hr: hr, store: s, wrpID: wrp.Identifier, serial: acs[0].SerialHex, certID: acs[0].ID, wrprcID: rcs[0].ID}
}

// A withdrawal that the periodic job publishes, whichever replica publishes it and after a restart,
// carries the reason that the operator gave. Before, it was listed as "superseded".
func TestCRLReason_PublishedByTheJobIsTheOperatorsReason(t *testing.T) {
	scenarios := []struct {
		name   string
		reason string
		code   int
		// withdraw makes the withdrawal while the publication fails.
		all bool
		// job names who publishes: the other replica, or a process that starts over the stored state.
		job string
	}{
		{"another replica", "keyCompromise", 1, false, "other replica"},
		{"another replica, other reason", "affiliationChanged", 3, false, "other replica"},
		{"after a restart", "privilegeWithdrawn", 9, false, "restart"},
		{"whole organisation, another replica", "", 5, true, "other replica"},
		{"whole organisation, after a restart", "", 5, true, "restart"},
	}
	sirens := map[string]string{"another replica": "000000121", "another replica, other reason": "000000122", "after a restart": "000000123", "whole organisation, another replica": "000000124", "whole organisation, after a restart": "000000126"}
	eachStore(t, func(t *testing.T, s *reasonStore) {
		for _, sc := range scenarios {
			sc := sc
			t.Run(sc.name, func(t *testing.T) {
				e := newReasonEnv(t, s, sirens[sc.name])
				e.hr.failStatusList = true
				var err error
				if sc.all {
					err = e.a.RevokeAllForWRP(e.wrpID, "ended by the test", "operator1")
				} else {
					err = e.a.RevokeCertificateWithReason(e.wrpID, e.certID, sc.reason, "reason text", "operator1")
				}
				e.hr.failStatusList = false
				if !isPending(err) {
					t.Fatalf("the publication was made to fail: want a pending publication, got %v", err)
				}
				if _, listed := crlReasonOf(t, e.store.repo, e.serial); listed {
					t.Fatal("the failed publication left the serial on the stored list: the test shows nothing")
				}
				job, stored := e.b, e.store.repo
				if sc.job == "restart" {
					stored = e.store.reopen()
					restarted, err := issuance.NewService(stored, e.store.loader, e.store.cfg, t.TempDir())
					if err != nil {
						t.Fatal(err)
					}
					job = restarted
				}
				periodicJob(t, job)
				code, listed := crlReasonOf(t, stored, e.serial)
				if !listed {
					t.Fatalf("the periodic job did not publish %s", e.serial)
				}
				if code != sc.code {
					t.Errorf("the list gives reason %d to %s, want %d", code, e.serial, sc.code)
				}
				if sc.all && !statusListRevokes(t, stored, e.wrpID, e.wrprcID) {
					t.Error("the status list published by the job does not revoke the registration certificate")
				}
			})
		}
	})
}

// A withdrawal that was published at once keeps its reason on the list when another replica builds the
// list again.
func TestCRLReason_SurvivesTheRebuildOfAnotherReplica(t *testing.T) {
	eachStore(t, func(t *testing.T, s *reasonStore) {
		e := newReasonEnv(t, s, "000000125")
		if err := e.a.RevokeCertificateWithReason(e.wrpID, e.certID, "keyCompromise", "key stolen", "operator1"); err != nil {
			t.Fatal(err)
		}
		if err := e.b.RegenerateAllPublished(); err != nil {
			t.Fatal(err)
		}
		if code, listed := crlReasonOf(t, e.store.repo, e.serial); !listed || code != 1 {
			t.Errorf("listed %v with reason %d, want listed with reason 1", listed, code)
		}
	})
}

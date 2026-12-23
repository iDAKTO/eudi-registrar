// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// statusListSignerDown makes the signing of the status list fail, as an unreachable signer does.
type statusListSignerDown struct{ issuance.Issuer }

func (statusListSignerDown) SignStatusList(context.Context, string, []int) (string, error) {
	return "", errors.New("simulated failure of the signer")
}

// publicationFailure is a way for the publication of the lists to fail after a withdrawal.
type publicationFailure struct {
	name string
	on   func(hr *hookedRepo, svc *issuance.Service)
	off  func(hr *hookedRepo, svc *issuance.Service)
}

var publicationFailures = []publicationFailure{
	{"status list not saved",
		func(hr *hookedRepo, _ *issuance.Service) { hr.failStatusList = true },
		func(hr *hookedRepo, _ *issuance.Service) { hr.failStatusList = false }},
	{"revocation list not saved",
		func(hr *hookedRepo, _ *issuance.Service) { hr.failSaveCRL = true },
		func(hr *hookedRepo, _ *issuance.Service) { hr.failSaveCRL = false }},
	{"signer down",
		func(_ *hookedRepo, svc *issuance.Service) { svc.SetIssuer(statusListSignerDown{svc.Issuer()}) },
		func(_ *hookedRepo, svc *issuance.Service) {
			svc.SetIssuer(svc.Issuer().(statusListSignerDown).Issuer)
		}},
}

// pendingEnv is an organisation with one access certificate and one registration certificate, served
// by two replicas over one store: a takes the withdrawal, b does not.
type pendingEnv struct {
	a, b    *issuance.Service
	hr      *hookedRepo
	wrpID   string
	wrpac   model.CertificateHistoryEntry
	wrprcID string
	cleanup func()
}

func newPendingEnv(t *testing.T) *pendingEnv {
	t.Helper()
	_, inner, loader, cfg, dir := setupTestEnvironment(t)
	hr := &hookedRepo{Repository: inner}
	a, err := issuance.NewService(hr, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, hr, "req-create", wrp)
	b, err := issuance.NewService(inner, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	e := &pendingEnv{a: a, b: b, hr: hr, wrpID: wrp.Identifier, cleanup: func() { os.RemoveAll(dir) }}
	acs := validWRPACs(t, hr, wrp.Identifier)
	rcs := validWRPRCs(t, hr, wrp.Identifier)
	if len(acs) != 1 || len(rcs) != 1 {
		t.Fatalf("one access certificate and one registration certificate expected, got %d and %d", len(acs), len(rcs))
	}
	e.wrpac, e.wrprcID = acs[0], rcs[0].ID
	return e
}

// crlLists reports whether the revocation list in the store lists the serial, and its number.
func crlLists(t *testing.T, repo repository.Repository, serialHex string) (bool, int64) {
	t.Helper()
	rec, err := repo.GetCRL("WRPAC")
	if err != nil || rec == nil {
		t.Fatalf("reading the stored revocation list: %v", err)
	}
	return derLists(t, rec.CRLBytes, serialHex), rec.CRLNumber
}

func derLists(t *testing.T, der []byte, serialHex string) bool {
	t.Helper()
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	want, ok := new(big.Int).SetString(strings.TrimPrefix(serialHex, "0x"), 16)
	if !ok {
		t.Fatalf("serial %q", serialHex)
	}
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(want) == 0 {
			return true
		}
	}
	return false
}

// statusListRevokes reports whether the stored status list has the registration certificate's bit set.
func statusListRevokes(t *testing.T, repo repository.Repository, wrpID, wrprcID string) bool {
	t.Helper()
	rec, err := repo.GetStatusList("wrprc")
	if err != nil || rec == nil {
		t.Fatalf("reading the stored status list: %v", err)
	}
	indices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(rec.CurrentJWT)
	if err != nil {
		t.Fatal(err)
	}
	idx := storedIndex(t, repo, wrpID, wrprcID)
	for _, i := range indices {
		if i == idx {
			return true
		}
	}
	return false
}

// periodicJob runs what the refresher runs at every tick.
func periodicJob(t *testing.T, svc *issuance.Service) {
	t.Helper()
	if err := svc.CheckAndRenewCRL(context.Background()); err != nil {
		t.Fatalf("the periodic check of the revocation list: %v", err)
	}
	if err := svc.RefreshStatusList(context.Background()); err != nil {
		t.Fatalf("the periodic refresh of the status list: %v", err)
	}
}

// An access certificate that an operator withdrew while the lists could not be published is on the
// revocation list at the next periodic check, not when the list reaches its age. The replica that
// took the withdrawal and the other one do the same, and the replica that took it does not serve
// from its memory a list that is not the stored one.
func TestPublicationPending_PeriodicJobPublishesAWithdrawnAccessCertificate(t *testing.T) {
	for _, f := range publicationFailures {
		for _, replica := range []string{"replica that took the withdrawal", "other replica"} {
			f, replica := f, replica
			t.Run(f.name+"/"+replica, func(t *testing.T) {
				e := newPendingEnv(t)
				defer e.cleanup()
				f.on(e.hr, e.a)
				err := e.a.RevokeCertificateWithReason(e.wrpID, e.wrpac.ID, "keyCompromise", "key stolen", "operator1")
				f.off(e.hr, e.a)
				if !errors.Is(err, issuance.ErrPublicationPending) {
					t.Fatalf("the publication was made to fail: want ErrPublicationPending, got %v", err)
				}
				if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); listed {
					t.Fatal("the failed publication left the serial on the stored list: the test shows nothing")
				}
				if served := e.a.GetCRL(); derLists(t, served, e.wrpac.SerialHex) {
					t.Error("the replica serves from memory a revocation list that is not the stored one")
				}

				job := e.a
				if replica == "other replica" {
					job = e.b
				}
				periodicJob(t, job)
				if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); !listed {
					t.Errorf("after the periodic job the stored revocation list does not list the withdrawn access certificate %s", e.wrpac.SerialHex)
				}
				// keyCompromise is reason 1 of RFC 5280, not the "superseded" (4) that a stored row
				// without a reason would give.
				if code, _ := crlReasonOf(t, e.hr, e.wrpac.SerialHex); code != 1 {
					t.Errorf("the list gives reason %d to the access certificate withdrawn for a compromised key, want 1", code)
				}
			})
		}
	}
}

// The revocation of every certificate of an organisation is answered like a single withdrawal when
// the lists cannot be published, and the periodic job publishes both lists.
func TestPublicationPending_RevokeAllIsAnsweredPendingAndPublishedByTheJob(t *testing.T) {
	for _, f := range publicationFailures {
		for _, replica := range []string{"replica that took the revocation", "other replica"} {
			f, replica := f, replica
			t.Run(f.name+"/"+replica, func(t *testing.T) {
				e := newPendingEnv(t)
				defer e.cleanup()
				f.on(e.hr, e.a)
				err := e.a.RevokeAllForWRP(e.wrpID, "ended by the test", "operator1")
				f.off(e.hr, e.a)
				if !errors.Is(err, issuance.ErrPublicationPending) {
					t.Fatalf("the publication was made to fail: want ErrPublicationPending, got %v", err)
				}
				if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); listed {
					t.Fatal("the failed publication left the serial on the stored list: the test shows nothing")
				}
				job := e.a
				if replica == "other replica" {
					job = e.b
				}
				periodicJob(t, job)
				if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); !listed {
					t.Errorf("after the periodic job the stored revocation list does not list %s", e.wrpac.SerialHex)
				}
				if !statusListRevokes(t, e.hr, e.wrpID, e.wrprcID) {
					t.Error("after the periodic job the stored status list does not revoke the registration certificate")
				}
			})
		}
	}
}

// A suspension or a cancellation revokes the certificates and then records the status in one
// critical section. When the lists cannot be published the certificates are revoked all the same: the
// status is recorded, the lists follow with the periodic job, and the answer says that the publication
// is pending, as the withdrawal of one certificate does, so that the operator is told.
func TestPublicationPending_ARevocationThatIsCommittedStillRecordsTheStatus(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	e.hr.failStatusList = true
	recorded := false
	err := e.a.RevokeAllForWRPThen(e.wrpID, "ended by the test", "operator1", func() error {
		recorded = true
		return nil
	})
	e.hr.failStatusList = false
	if !errors.Is(err, issuance.ErrPublicationPending) {
		t.Errorf("the revocation is committed, the status recorded and the publication pending: want ErrPublicationPending, got %v", err)
	}
	var pending *issuance.PublicationPendingError
	if !errors.As(err, &pending) || pending.RetryWithin <= 0 {
		t.Errorf("the answer carries the time within which the job tries again, got %v", err)
	}
	if !recorded {
		t.Error("the status was not recorded because the lists could not be published")
	}
	periodicJob(t, e.b)
	if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); !listed {
		t.Error("the periodic job does not publish the revocation")
	}
}

// When the status cannot be recorded, that error is the answer: a pending publication does not hide it.
func TestPublicationPending_ARecordThatFailsIsNotHiddenByThePendingPublication(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	e.hr.failStatusList = true
	boom := errors.New("the status could not be saved")
	err := e.a.RevokeAllForWRPThen(e.wrpID, "ended by the test", "operator1", func() error { return boom })
	e.hr.failStatusList = false
	if !errors.Is(err, boom) || errors.Is(err, issuance.ErrPublicationPending) {
		t.Errorf("want the error of the record only, got %v", err)
	}
}

// The refresher checks the lists soon after it starts, then at its interval: a process that is
// restarted more often than the interval still publishes what is pending, and the delay that the
// operator is told counts from the last check, not from the last start.
func TestPublicationPending_RefresherChecksSoonAfterItStarts(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	e.hr.failStatusList = true
	err := e.a.RevokeCertificateWithReason(e.wrpID, e.wrpac.ID, "keyCompromise", "key stolen", "operator1")
	e.hr.failStatusList = false
	if !errors.Is(err, issuance.ErrPublicationPending) {
		t.Fatalf("want a pending publication, got %v", err)
	}
	if e.b.CheckInterval() < 10*time.Minute {
		t.Fatalf("the test needs an interval much longer than its wait, got %s", e.b.CheckInterval())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.b.StartCRLRefresher(ctx)
	defer e.b.StopCRLRefresher()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if listed, _ := crlLists(t, e.hr, e.wrpac.SerialHex); listed {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("the refresher did not publish the pending withdrawal within 20 s of its start (interval %s)", e.b.CheckInterval())
}

// The job signs a new list only when something is missing: a list that lists every stored
// revocation is left alone at every tick, with an expired revocation in the store, too.
func TestPublicationPending_JobDoesNotSignAtEveryTick(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	// A healthy withdrawal: published at once.
	if err := e.a.RevokeCertificateWithReason(e.wrpID, e.wrpac.ID, "keyCompromise", "key stolen", "operator1"); err != nil {
		t.Fatal(err)
	}
	listed, before := crlLists(t, e.hr, e.wrpac.SerialHex)
	if !listed {
		t.Fatal("a healthy withdrawal is published at once")
	}
	for i := 0; i < 3; i++ {
		periodicJob(t, e.a)
		periodicJob(t, e.b)
	}
	if _, after := crlLists(t, e.hr, e.wrpac.SerialHex); after != before {
		t.Errorf("nothing is missing, yet the job signed the list again: number %d, then %d", before, after)
	}
}

// A withdrawal that is pending is published by one tick, and the next tick signs nothing more.
func TestPublicationPending_JobSignsOnceForAPendingWithdrawal(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	e.hr.failSaveCRL = true
	err := e.a.RevokeCertificateWithReason(e.wrpID, e.wrpac.ID, "keyCompromise", "key stolen", "operator1")
	e.hr.failSaveCRL = false
	if !errors.Is(err, issuance.ErrPublicationPending) {
		t.Fatal(err)
	}
	_, n0 := crlLists(t, e.hr, e.wrpac.SerialHex)
	periodicJob(t, e.b)
	listed, n1 := crlLists(t, e.hr, e.wrpac.SerialHex)
	if !listed || n1 != n0+1 {
		t.Fatalf("the first tick publishes the withdrawal with the next number: listed %v, number %d then %d", listed, n0, n1)
	}
	periodicJob(t, e.b)
	periodicJob(t, e.a)
	if _, n2 := crlLists(t, e.hr, e.wrpac.SerialHex); n2 != n1 {
		t.Errorf("the second tick signed again: number %d then %d", n1, n2)
	}
}

// A failure to write the local copy of the registries is not hidden: the withdrawal is answered as
// pending. The write fails here because the file of the registry of revocations cannot be written.
func TestPublicationPending_FailedWriteOfTheRegistriesIsReported(t *testing.T) {
	_, inner, loader, cfg, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	svc, err := issuance.NewService(inner, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, inner, "req-create", wrp)
	acs := validWRPACs(t, inner, wrp.Identifier)
	if len(acs) != 1 {
		t.Fatalf("want one access certificate, got %d", len(acs))
	}
	target := filepath.Join(dir, "crl", "crl_registry.json")
	if err := os.RemoveAll(target); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(target, "occupied"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = svc.RevokeCertificateWithReason(wrp.Identifier, acs[0].ID, "keyCompromise", "key stolen", "operator1")
	if !errors.Is(err, issuance.ErrPublicationPending) {
		t.Fatalf("a registry that cannot be written is reported: want ErrPublicationPending, got %v", err)
	}
	if got := mustGet(t, inner, wrp.Identifier); len(issuance.OperatorHolds(got)) != 1 {
		t.Error("the withdrawal is committed")
	}
	// What the answer says is true of the lists too: they were published in spite of the failure.
	if listed, _ := crlLists(t, inner, acs[0].SerialHex); !listed {
		t.Errorf("the lists are published even when the local registries cannot be written (serial %s)", fmt.Sprint(acs[0].SerialHex))
	}
}

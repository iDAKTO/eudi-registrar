// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Two service instances on one store stand for two replicas: each one keeps its own registry in
// memory. A change applied by the second must see what the first issued.
func TestReplicas_AChangeSeesTheCertificatesIssuedByAnotherInstance(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir) // started before the organisation exists
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	first := validWRPRCs(t, repo, wrp.Identifier)
	if len(first) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(first))
	}

	// B adds a second use: the certificate of the first one, issued by A, stays the only one.
	if err := addUseAutoApplied(t, b, repo, "req-second-use", wrp.Identifier, "second-use"); err != nil {
		t.Fatal(err)
	}
	perUse := map[string]int{}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		perUse[c.IUseID]++
	}
	if perUse["shared-use"] != 1 || perUse["second-use"] != 1 || len(perUse) != 2 {
		t.Fatalf("every use must have exactly one valid certificate, got %v", perUse)
	}

	// B changes the content certified by the first use: the certificate A issued is replaced.
	if err := update(t, b, repo, "req-purpose", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Another purpose"}}
	}); err != nil {
		t.Fatal(err)
	}
	if got := entryByID(t, repo, wrp.Identifier, first[0].ID); got.Status != "REVOKED" {
		t.Errorf("the certificate issued by the other instance must be replaced when its content changes, status %s", got.Status)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 2 {
		t.Errorf("want 2 valid certificates, got %d", n)
	}
}

// The operator's measure and a removal are applied from the stored record too.
func TestReplicas_RemovalByAnotherInstanceRevokesTheCertificate(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	issued := validWRPRCs(t, repo, wrp.Identifier)

	if err := update(t, b, repo, "req-remove", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.Services[0].IntendedUses = nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 0 {
		t.Fatalf("the certificate of a removed use must be revoked, %d valid", n)
	}
	// ... and the revocation is in the status list that B publishes.
	if got := revokedIndices(t, b); len(got) == 0 {
		t.Errorf("the revoked certificate %s is missing from the status list", issued[0].ID)
	}
}

// Lifting a measure and resuming after a suspension, from an instance that did not issue.
func TestReplicas_ResumeFromAnotherInstanceLeavesOneCertificatePerUse(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	if err := b.RevokeAllForWRP(wrp.Identifier, "suspension", "operator1"); err != nil {
		t.Fatal(err)
	}
	reg, _ := repo.GetWRP(wrp.Identifier)
	reg.Status = model.WRPStatusSuspended
	if err := repo.SaveWRP(reg); err != nil {
		t.Fatal(err)
	}
	if err := b.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1"); err != nil {
		t.Fatal(err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 1 {
		t.Fatalf("want 1 valid certificate after the resumption, got %d", n)
	}
}

// The periodic job renews the registration certificates that expire within 30 days, and reports
// the access certificate that does too: a method nothing calls does not protect anyone.
func TestPeriodicJob_RenewsRegistrationCertificatesAndWarnsAboutTheAccessCertificate(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.CRL.CheckInterval = 20 * time.Millisecond
	job, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	old := validWRPRCs(t, repo, wrp.Identifier)

	job.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job.StartCRLRefresher(ctx)
	deadline := time.Now().Add(20 * time.Second)
	for {
		valid := validWRPRCs(t, repo, wrp.Identifier)
		if len(valid) == 1 && valid[0].ID != old[0].ID {
			break
		}
		if time.Now().After(deadline) {
			job.StopCRLRefresher()
			t.Fatal("the periodic job did not renew the registration certificate")
		}
		time.Sleep(20 * time.Millisecond)
	}
	deadline = time.Now().Add(20 * time.Second)
	for len(auditRows(t, repo, issuance.AuditAccessCertificateExpiring, wrp.Identifier)) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	job.StopCRLRefresher()

	warnings := func() int {
		rows, _ := repo.ListAudit(repository.AuditFilter{Action: issuance.AuditAccessCertificateExpiring, TargetID: wrp.Identifier})
		return len(rows)
	}
	if n := warnings(); n != 1 {
		t.Fatalf("one warning is expected for the access certificate that expires within 30 days, got %d", n)
	}
	// A later run does not repeat the warning for the same certificate.
	job.StartCRLRefresher(ctx)
	time.Sleep(300 * time.Millisecond)
	job.StopCRLRefresher()
	if n := warnings(); n != 1 {
		t.Errorf("the warning is written once for a certificate, got %d", n)
	}
}

// Two replicas do not run the job together.
func TestPeriodicJob_RunsOnOneReplicaAtATime(t *testing.T) {
	_, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	inside := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = repo.RunExclusive(context.Background(), "job", func(context.Context) error {
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	ran, err := repo.RunExclusive(context.Background(), "job", func(context.Context) error { return nil })
	if err != nil || ran {
		t.Errorf("a second run must not start while the first one runs: ran %v, err %v", ran, err)
	}
	if ran, _ := repo.RunExclusive(context.Background(), "another-job", func(context.Context) error { return nil }); !ran {
		t.Error("another job is not blocked")
	}
	close(release)
	wg.Wait()
	if ran, _ := repo.RunExclusive(context.Background(), "job", func(context.Context) error { return nil }); !ran {
		t.Error("the job can run again once the first run ended")
	}
}

func auditRows(t *testing.T, repo repository.Repository, action, target string) []*model.AuditEntry {
	t.Helper()
	rows, err := repo.ListAudit(repository.AuditFilter{Action: action, TargetID: target})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Two replicas that revoke at the same moment can each publish a list without the other's
// revocation (the list is written last-writer-wins). The periodic refresh puts it back at once,
// not after the 12 hours of the age limit.
func TestReplicas_TheRefreshRestoresARevocationLostFromThePublishedList(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	withoutRevocation := a.GetStatusList()
	cert := validWRPRCs(t, repo, wrp.Identifier)[0]
	if err := a.RevokeSingleCertificate(wrp.Identifier, cert.ID, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	if len(revokedIndices(t, a)) == 0 {
		t.Fatal("test set-up: the revocation must be in the list")
	}
	// The other replica's list, signed before the revocation, is written after it.
	if err := repo.SaveStatusList(&model.StatusListRecord{ID: "wrprc", CurrentJWT: withoutRevocation}); err != nil {
		t.Fatal(err)
	}
	if err := b.RefreshStatusList(context.Background()); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.GetStatusList("wrprc")
	if err != nil {
		t.Fatal(err)
	}
	indices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(stored.CurrentJWT)
	if err != nil || len(indices) == 0 {
		t.Fatalf("the published list must hold the revocation again: %v, err %v", indices, err)
	}
}

// The same scenario on PostgreSQL: the second replica, started before the organisation existed,
// leaves one valid certificate per use, and the job is claimed by one replica at a time.
func TestPostgresIssuance_ReplicaSeesCertificatesIssuedByAnotherReplica(t *testing.T) {
	pgRepo, sqlDB := setupPostgresForIssuance(t)
	if pgRepo == nil {
		return
	}
	defer sqlDB.Close()
	defer pgRepo.Pool().Close()
	ctx := context.Background()

	_, _, loader, cfg, dataDir := setupTestEnvironment(t)
	defer os.RemoveAll(dataDir)
	a, err := issuance.NewService(pgRepo, loader, cfg, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := issuance.NewService(pgRepo, loader, cfg, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000777", "Replica Org", false, "auth.replica.example")
	cleanupWRPData(ctx, sqlDB, wrp.Identifier, "req-pg-replica", "req-pg-replica-use")
	defer cleanupWRPData(ctx, sqlDB, wrp.Identifier, "req-pg-replica", "req-pg-replica-use")

	register(t, a, pgRepo, "req-pg-replica", wrp)
	if err := addUseAutoApplied(t, b, pgRepo, "req-pg-replica-use", wrp.Identifier, "second-use"); err != nil {
		t.Fatal(err)
	}
	perUse := map[string]int{}
	for _, c := range validWRPRCs(t, pgRepo, wrp.Identifier) {
		perUse[c.IUseID]++
	}
	if perUse["shared-use"] != 1 || perUse["second-use"] != 1 || len(perUse) != 2 {
		t.Fatalf("every use must have exactly one valid certificate, got %v", perUse)
	}
	var live int
	if err := sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM wrprc_tokens WHERE entity_id = $1 AND revoked = FALSE", wrp.Identifier).Scan(&live); err != nil || live != 2 {
		t.Fatalf("the database holds %d live token(s), want 2 (err %v)", live, err)
	}

	// The job is claimed by one replica at a time.
	inside := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = pgRepo.RunExclusive(ctx, "pg-job", func(context.Context) error { close(inside); <-release; return nil })
	}()
	<-inside
	if ran, err := pgRepo.RunExclusive(ctx, "pg-job", func(context.Context) error { return nil }); err != nil || ran {
		t.Errorf("a second replica must not run the job: ran %v, err %v", ran, err)
	}
	close(release)
	<-done
	if ran, err := pgRepo.RunExclusive(ctx, "pg-job", func(context.Context) error { return nil }); err != nil || !ran {
		t.Errorf("the job runs again once released: ran %v, err %v", ran, err)
	}
}

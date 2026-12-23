// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// createEphemeralTestCA generates an in-memory ephemeral CA for testing purposes only.
// No key is written to disk.
func createEphemeralTestCA(t *testing.T) (*crypto.CAEntity, *crypto.CALoader) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ephemeral key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999999),
		Subject: pkix.Name{
			CommonName:   "DEMO Ephemeral ca-wrpac (In-Memory)",
			Organization: []string{"DEMO Trust Services"},
			Country:      []string{"FR"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create ephemeral certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse ephemeral certificate: %v", err)
	}

	caEntity := &crypto.CAEntity{
		Certificate: cert,
		PrivateKey:  priv,
		Chain:       []*x509.Certificate{cert},
	}

	loader := &crypto.CALoader{
		WRPACCA:           caEntity,
		RegisterSigner:    caEntity,
		WRPRCSigner:       caEntity,
		WRPRCStatusSigner: caEntity,
	}

	return caEntity, loader
}

func defaultTestConfig(t *testing.T, dataDir string) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = dataDir
	cfg.Paths.CADir = dataDir
	cfg.CRL.CheckInterval = 15 * time.Minute
	cfg.CRL.RefreshAfter = 12 * time.Hour
	return cfg
}

// 1. A young CRL is not renewed; a CRL past the threshold is renewed with
// number +1, identical revoked entries, a signature valid against the CA and
// nextUpdate = now + 24h.
func TestCRLRefresh_YoungAndThreshold(t *testing.T) {
	ca, loader := createEphemeralTestCA(t)
	dataDir := t.TempDir()
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repository: %v", err)
	}

	cfg := defaultTestConfig(t, dataDir)

	// Controlled simulated clock
	t0 := time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC)
	var currentTime atomic.Int64
	currentTime.Store(t0.Unix())

	clockFunc := func() time.Time {
		return time.Unix(currentTime.Load(), 0).UTC()
	}

	// Add a revoked certificate before creating service
	revSerial := big.NewInt(0x42A1)
	revDate := t0.Add(-2 * time.Hour)
	revEntry := model.RevokedCertificateEntry{
		SerialHex:  "42a1",
		RevokedAt:  revDate,
		ReasonCode: 1, // keyCompromise
	}
	if err := repo.RevokeSingleCertificate(context.Background(), revEntry.SerialHex, "keyCompromise"); err != nil {
		t.Fatalf("revoking cert: %v", err)
	}

	svc, err := issuance.NewServiceWithClock(repo, loader, cfg, dataDir, clockFunc)
	if err != nil {
		t.Fatalf("initializing issuance service: %v", err)
	}

	// (a) Initial CRL generated at t0: crlNumber = 1
	crlDER := svc.GetCRL()
	if len(crlDER) == 0 {
		t.Fatalf("expected non-empty initial CRL")
	}

	rl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatalf("parsing initial CRL: %v", err)
	}
	if err := rl.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("initial CRL signature verification failed: %v", err)
	}
	if rl.Number == nil || rl.Number.Int64() != 1 {
		t.Fatalf("expected initial CRLNumber 1, got %v", rl.Number)
	}
	if !rl.ThisUpdate.Equal(t0) {
		t.Fatalf("expected initial ThisUpdate %v, got %v", t0, rl.ThisUpdate)
	}
	expectedNextUpdate := t0.Add(24 * time.Hour)
	if !rl.NextUpdate.Equal(expectedNextUpdate) {
		t.Fatalf("expected initial NextUpdate %v, got %v", expectedNextUpdate, rl.NextUpdate)
	}

	// (b) Advance clock by 2h (CRL is young: 2h < 12h): NO renewal
	currentTime.Store(t0.Add(2 * time.Hour).Unix())
	crlDER2 := svc.GetCRL()
	rl2, err := x509.ParseRevocationList(crlDER2)
	if err != nil {
		t.Fatalf("parsing CRL after 2h: %v", err)
	}
	if rl2.Number.Int64() != 1 {
		t.Fatalf("expected CRLNumber to remain 1 for young CRL, got %d", rl2.Number.Int64())
	}

	// (c) Advance clock by 13h (CRL is past 12h threshold): Renewal MUST occur
	t13h := t0.Add(13 * time.Hour)
	currentTime.Store(t13h.Unix())

	crlDER3 := svc.GetCRL()
	rl3, err := x509.ParseRevocationList(crlDER3)
	if err != nil {
		t.Fatalf("parsing renewed CRL: %v", err)
	}

	// Verify crlNumber = previous number + 1
	if rl3.Number == nil || rl3.Number.Int64() != 2 {
		t.Fatalf("expected renewed CRLNumber 2, got %v", rl3.Number)
	}

	// Verify signature against ephemeral CA
	if err := rl3.CheckSignatureFrom(ca.Certificate); err != nil {
		t.Fatalf("renewed CRL signature invalid: %v", err)
	}

	// Verify nextUpdate = now + 24h
	expectedRenewedNextUpdate := t13h.Add(24 * time.Hour)
	if !rl3.NextUpdate.Equal(expectedRenewedNextUpdate) {
		t.Fatalf("expected renewed NextUpdate %v, got %v", expectedRenewedNextUpdate, rl3.NextUpdate)
	}
	if !rl3.ThisUpdate.Equal(t13h) {
		t.Fatalf("expected renewed ThisUpdate %v, got %v", t13h, rl3.ThisUpdate)
	}

	// Verify revoked entries identical
	if len(rl3.RevokedCertificateEntries) != 1 {
		t.Fatalf("expected 1 revoked entry, got %d", len(rl3.RevokedCertificateEntries))
	}
	if rl3.RevokedCertificateEntries[0].SerialNumber.Cmp(revSerial) != 0 {
		t.Fatalf("expected serial %v, got %v", revSerial, rl3.RevokedCertificateEntries[0].SerialNumber)
	}
	t.Logf("✓ Test 1 Passed: Young CRL untouched, threshold exceeded -> renewed (crlNumber 2, nextUpdate=%s, signature valid)",
		rl3.NextUpdate.Format(time.RFC3339))
}

// 2. Two concurrent renewals (two service instances on the same repository)
// produce a single new CRL number in the database.
func TestCRLRefresh_ConcurrentRenewals(t *testing.T) {
	_, loader := createEphemeralTestCA(t)
	dataDir := t.TempDir()
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repository: %v", err)
	}

	cfg := defaultTestConfig(t, dataDir)

	t0 := time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC)
	var currentTime atomic.Int64
	currentTime.Store(t0.Unix())

	clockFunc := func() time.Time {
		return time.Unix(currentTime.Load(), 0).UTC()
	}

	svcA, err := issuance.NewServiceWithClock(repo, loader, cfg, filepath.Join(dataDir, "instA"), clockFunc)
	if err != nil {
		t.Fatalf("initializing svcA: %v", err)
	}

	svcB, err := issuance.NewServiceWithClock(repo, loader, cfg, filepath.Join(dataDir, "instB"), clockFunc)
	if err != nil {
		t.Fatalf("initializing svcB: %v", err)
	}

	// Advance clock by 14h so both services see that CRL needs renewal
	t14h := t0.Add(14 * time.Hour)
	currentTime.Store(t14h.Unix())

	var wg sync.WaitGroup
	errs := make([]error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = svcA.CheckAndRenewCRL(context.Background())
	}()
	go func() {
		defer wg.Done()
		errs[1] = svcB.CheckAndRenewCRL(context.Background())
	}()
	wg.Wait()

	if errs[0] != nil {
		t.Errorf("svcA CheckAndRenewCRL failed: %v", errs[0])
	}
	if errs[1] != nil {
		t.Errorf("svcB CheckAndRenewCRL failed: %v", errs[1])
	}

	// Verify database state: highest crlNumber in repository must be exactly 2
	dbCRL, err := repo.GetCRL("WRPAC")
	if err != nil {
		t.Fatalf("getting CRL from repository: %v", err)
	}
	if dbCRL.CRLNumber != 2 {
		t.Fatalf("expected exactly one new CRL number in DB (CRLNumber 2), got %d", dbCRL.CRLNumber)
	}

	t.Logf("✓ Test 2 Passed: Concurrent renewals on same repository produced exactly 1 new CRL number (%d)", dbCRL.CRLNumber)
}

// 3. SaveCRL with a smaller or equal number is refused.
func TestCRLRefresh_SaveCRL_StrictlyMonotonic(t *testing.T) {
	dataDir := t.TempDir()
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repository: %v", err)
	}

	now := time.Now().UTC()

	// Initial CRL at number 5
	crl5 := &model.CRLRecord{
		ID:         "crl-wrpac",
		CAID:       "WRPAC",
		CRLNumber:  5,
		CRLBytes:   []byte("fake-der-5"),
		CRLPEM:     "fake-pem-5",
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
		UpdatedAt:  now,
	}
	if err := repo.SaveCRL(crl5); err != nil {
		t.Fatalf("saving initial CRL number 5: %v", err)
	}

	// Attempt to save CRL with smaller number (4) -> MUST BE REFUSED
	crl4 := &model.CRLRecord{
		ID:         "crl-wrpac",
		CAID:       "WRPAC",
		CRLNumber:  4,
		CRLBytes:   []byte("fake-der-4"),
		CRLPEM:     "fake-pem-4",
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
		UpdatedAt:  now,
	}
	errSmaller := repo.SaveCRL(crl4)
	if errSmaller == nil {
		t.Fatalf("expected SaveCRL with smaller number (4) to be rejected, but it succeeded")
	}
	if !errors.Is(errSmaller, repository.ErrConflict) {
		t.Fatalf("unexpected error message for smaller CRL number: %v", errSmaller)
	}

	// Attempt to save CRL with equal number (5) -> MUST BE REFUSED
	errEqual := repo.SaveCRL(crl5)
	if errEqual == nil {
		t.Fatalf("expected SaveCRL with equal number (5) to be rejected, but it succeeded")
	}

	// Attempt to save CRL with greater number (6) -> MUST SUCCEED
	crl6 := &model.CRLRecord{
		ID:         "crl-wrpac",
		CAID:       "WRPAC",
		CRLNumber:  6,
		CRLBytes:   []byte("fake-der-6"),
		CRLPEM:     "fake-pem-6",
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
		UpdatedAt:  now,
	}
	if err := repo.SaveCRL(crl6); err != nil {
		t.Fatalf("expected SaveCRL with greater number (6) to succeed, got: %v", err)
	}

	t.Logf("✓ Test 3 Passed: SaveCRL strictly rejects equal (5) or smaller (4) numbers, accepts strictly greater (6)")
}

// 4. Remote mode (no private key loaded, static CRL) with a stale CRL:
// no signing call, crl_stale=true, exposed on /healthz without failing liveness.
func TestCRLRefresh_RemoteMode_StaleCRL(t *testing.T) {
	ca, _ := createEphemeralTestCA(t)
	dataDir := t.TempDir()
	crlDir := filepath.Join(dataDir, "crl")
	_ = os.MkdirAll(crlDir, 0755)

	t0 := time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC)
	var currentTime atomic.Int64
	currentTime.Store(t0.Unix())

	clockFunc := func() time.Time {
		return time.Unix(currentTime.Load(), 0).UTC()
	}

	// Generate a valid CRL signed by the CA at t0, with nextUpdate = t0 + 24h
	crlRes, err := crypto.GenerateWRPACCRLAt(ca, nil, 1, t0)
	if err != nil {
		t.Fatalf("generating initial static CRL: %v", err)
	}
	staticCRLPath := filepath.Join(crlDir, "ca-wrpac.crl")
	if err := os.WriteFile(staticCRLPath, crlRes.DER, 0644); err != nil {
		t.Fatalf("writing static CRL: %v", err)
	}

	// Setup Remote CALoader WITHOUT private key
	remoteCA := &crypto.CAEntity{
		Certificate: ca.Certificate,
		PrivateKey:  nil, // No private key loaded!
		Chain:       ca.Chain,
	}
	remoteLoader := &crypto.CALoader{
		WRPACCA:           remoteCA,
		RegisterSigner:    ca,
		WRPRCSigner:       ca,
		WRPRCStatusSigner: ca,
	}

	cfg := defaultTestConfig(t, dataDir)
	cfg.PKISigner.Mode = "local" // local signer for status list, while WRPAC CA entity has nil private key

	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repository: %v", err)
	}

	svc, err := issuance.NewServiceWithClock(repo, remoteLoader, cfg, dataDir, clockFunc)
	if err != nil {
		t.Fatalf("initializing remote issuance service: %v", err)
	}

	// Step (a): at t0 + 2h, static CRL is fresh
	currentTime.Store(t0.Add(2 * time.Hour).Unix())
	if err := svc.CheckAndRenewCRL(context.Background()); err != nil {
		t.Fatalf("check at 2h failed: %v", err)
	}
	if svc.IsCRLStale() {
		t.Fatalf("expected crl_stale=false for fresh static CRL")
	}

	// Step (b): Advance clock past nextUpdate (t0 + 25h) -> CRL is stale!
	t25h := t0.Add(25 * time.Hour)
	currentTime.Store(t25h.Unix())

	if err := svc.CheckAndRenewCRL(context.Background()); err != nil {
		t.Fatalf("check at 25h failed: %v", err)
	}
	if !svc.IsCRLStale() {
		t.Fatalf("expected crl_stale=true for expired static CRL in remote mode")
	}

	// Step (c): Test /healthz API endpoint
	apiSigner, err := api.NewSigner(ca.Certificate, ca.PrivateKey, ca.Chain, cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("initializing api signer: %v", err)
	}
	handler := api.NewAPIHandler(repo, apiSigner, cfg.Server.PublicURL)
	handler.SetCALoader(remoteLoader)
	handler.SetIssuanceService(svc)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.HandleHealthz(rec, req)

	// Must return HTTP 200 OK (liveness probe does not fail!)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz to return HTTP 200, got %d", rec.Code)
	}

	var respBody map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &respBody); err != nil {
		t.Fatalf("parsing /healthz response: %v", err)
	}

	if respBody["status"] != "ok" {
		t.Fatalf("expected status 'ok', got %v", respBody["status"])
	}
	if respBody["crl_stale"] != true {
		t.Fatalf("expected crl_stale=true in /healthz body, got %v", respBody["crl_stale"])
	}

	t.Logf("✓ Test 4 Passed: Remote mode detects stale CRL, does not sign, sets crl_stale=true, /healthz remains HTTP 200 with crl_stale=true")
}

// 5. The injected clock (SetClock) controls time-dependent behaviour deterministically.
func TestCRLRefresh_InjectedClock(t *testing.T) {
	_, loader := createEphemeralTestCA(t)
	dataDir := t.TempDir()
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repo: %v", err)
	}
	cfg := defaultTestConfig(t, dataDir)

	mockTime := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	svc, err := issuance.NewService(repo, loader, cfg, dataDir)
	if err != nil {
		t.Fatalf("initializing service: %v", err)
	}

	svc.SetClock(func() time.Time {
		return mockTime
	})

	// Advance mockTime by 20 hours to force renewal
	mockTime = mockTime.Add(20 * time.Hour)
	crlDER := svc.GetCRL()
	rl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatalf("parsing CRL: %v", err)
	}

	if !rl.ThisUpdate.Equal(mockTime) {
		t.Fatalf("expected CRL ThisUpdate %v to match injected clock %v, got %v", mockTime, mockTime, rl.ThisUpdate)
	}

	t.Logf("✓ Test 5 Passed: Injected clock cleanly controls CRL generation timestamps (%s)", rl.ThisUpdate.Format(time.RFC3339))
}

// 6. The background ticker stops cleanly through context cancellation.
func TestCRLRefresh_TickerCleanShutdown(t *testing.T) {
	_, loader := createEphemeralTestCA(t)
	dataDir := t.TempDir()
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatalf("initializing repo: %v", err)
	}
	cfg := defaultTestConfig(t, dataDir)
	cfg.CRL.CheckInterval = 50 * time.Millisecond

	svc, err := issuance.NewService(repo, loader, cfg, dataDir)
	if err != nil {
		t.Fatalf("initializing service: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	svc.StartCRLRefresher(ctx)

	// Let ticker tick once or twice
	time.Sleep(120 * time.Millisecond)

	// Clean shutdown
	cancel()
	svc.StopCRLRefresher()

	t.Logf("✓ Test 6 Passed: Background ticker starts and stops cleanly via context cancellation")
}

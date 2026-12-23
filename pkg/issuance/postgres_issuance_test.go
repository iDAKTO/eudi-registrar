// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func setupPostgresForIssuance(t *testing.T) (*repository.PostgresRepository, *sql.DB) {
	host := os.Getenv("REGISTRAR_TEST_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" && host != "localhost" {
		t.Fatalf("SECURITY VIOLATION: Integration tests restricted to local host, got host=%s", host)
	}

	cfg := db.Config{
		Host:            host,
		Port:            54329,
		Name:            "test_registrar",
		User:            "registrar_owner",
		Password:        "testpass",
		SSLMode:         "disable",
		AllowDisableSSL: true,
		AllowOwner:      true,
		MaxConns:        10,
		MinConns:        2,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sqlDB, err := db.OpenSQLDB(cfg)
	if err != nil {
		t.Skipf("Local PostgreSQL not reachable on %s:54329 (%v), skipping PostgreSQL integration test", host, err)
		return nil, nil
	}

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		t.Skipf("Local PostgreSQL ping failed on %s:54329 (%v), skipping PostgreSQL integration test", host, err)
		return nil, nil
	}

	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		_ = sqlDB.Close()
		t.Fatalf("running migrations: %v", err)
	}

	pool, err := db.Connect(ctx, cfg)
	if err != nil {
		_ = sqlDB.Close()
		t.Fatalf("connecting pool: %v", err)
	}

	return repository.NewPostgresRepository(pool), sqlDB
}

// Mock issuer for controlled fault-injection tests
type configurableIssuer struct {
	baseIssuer     issuance.Issuer
	wrpacErr       error
	wrprcErr       error
	statusListErr  error
	wrpacCallCount int
	wrprcCallCount int
	slCallCount    int
}

func (m *configurableIssuer) IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error) {
	m.wrpacCallCount++
	if m.wrpacErr != nil {
		return nil, m.wrpacErr
	}
	return m.baseIssuer.IssueWRPAC(ctx, wrp, publicURL, durationDays)
}

func (m *configurableIssuer) SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, statusIndex int, publicURL string, validWRPACCert *x509.Certificate, intermediary *model.WalletRelyingParty, wrprcID string) (string, error) {
	m.wrprcCallCount++
	if m.wrprcErr != nil {
		return "", m.wrprcErr
	}
	return m.baseIssuer.SignWRPRC(ctx, wrp, service, intendedUse, statusIndex, publicURL, validWRPACCert, intermediary, wrprcID)
}

func (m *configurableIssuer) SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error) {
	m.slCallCount++
	if m.statusListErr != nil {
		return "", m.statusListErr
	}
	return m.baseIssuer.SignStatusList(ctx, publicURL, revokedIndices)
}

func cleanupWRPData(ctx context.Context, sqlDB *sql.DB, entityID string, reqIDs ...string) {
	_, _ = sqlDB.ExecContext(ctx, "DELETE FROM wrprc_tokens WHERE entity_id = $1", entityID)
	_, _ = sqlDB.ExecContext(ctx, "DELETE FROM certificates WHERE entity_id = $1", entityID)
	_, _ = sqlDB.ExecContext(ctx, "DELETE FROM encrypted_keys WHERE entity_id = $1", entityID)
	_, _ = sqlDB.ExecContext(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", entityID)
	_, _ = sqlDB.ExecContext(ctx, "DELETE FROM wrp_entities WHERE id = $1", entityID)
	for _, rid := range reqIDs {
		_, _ = sqlDB.ExecContext(ctx, "DELETE FROM registration_requests WHERE id = $1", rid)
	}
}

func queryCounts(ctx context.Context, sqlDB *sql.DB, entityID, reqID string) (int, int, int, int, int, int, string, error) {
	var entCount, verCount, certCount, keyCount, tokCount, slCount int
	var reqStatus string

	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM wrp_entities WHERE id = $1", entityID).Scan(&entCount)
	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM wrp_versions WHERE entity_id = $1", entityID).Scan(&verCount)
	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM certificates WHERE entity_id = $1", entityID).Scan(&certCount)
	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM encrypted_keys WHERE entity_id = $1", entityID).Scan(&keyCount)
	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM wrprc_tokens WHERE entity_id = $1", entityID).Scan(&tokCount)
	_ = sqlDB.QueryRowContext(ctx, "SELECT count(*) FROM status_lists WHERE id = 'wrprc'").Scan(&slCount)
	err := sqlDB.QueryRowContext(ctx, "SELECT status FROM registration_requests WHERE id = $1", reqID).Scan(&reqStatus)
	return entCount, verCount, certCount, keyCount, tokCount, slCount, reqStatus, err
}

func TestPostgresIssuance_TwoPhaseAtomic(t *testing.T) {
	pgRepo, sqlDB := setupPostgresForIssuance(t)
	if pgRepo == nil {
		return
	}
	defer sqlDB.Close()
	defer pgRepo.Pool().Close()

	ctx := context.Background()

	// Setup issuance service with LocalIssuer
	_, _, loader, cfg, dataDir := setupTestEnvironment(t)
	svc, err := issuance.NewService(pgRepo, loader, cfg, dataDir)
	if err != nil {
		t.Fatalf("initializing issuance service with postgres: %v", err)
	}

	baseIssuer := svc.Issuer()

	// =========================================================================
	// Case 1: new entity, nominal success
	// =========================================================================
	t.Run("Case1_NewEntity_NominalSuccess", func(t *testing.T) {
		entityID := "FR-SIREN-111222333"
		reqID := "req-pg-cas1"
		cleanupWRPData(ctx, sqlDB, entityID, reqID)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID)

		now := time.Now().UTC()
		req := &model.Request{
			RequestID:     reqID,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant1@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Entreprise Test Nominal SAS",
				TradeName:  "Test Nominal",
				Country:    "FR",
				URL:        "https://test-nominal.example",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-01",
						ServiceTradeName:  "Service Principal",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-01",
								Status:        "ACTIVE",
								Credentials: []model.Credential{
									{
										Format: "mso_mdoc",
										Type:   "eu.europa.ec.eudi.pid.1",
										Claims: []model.Claim{
											{Path: []any{"family_name"}},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req); err != nil {
			t.Fatalf("saving initial request: %v", err)
		}

		svc.SetIssuer(baseIssuer)
		if err := svc.ApplyAcceptedRequest(req, "operator_audit"); err != nil {
			t.Fatalf("ApplyAcceptedRequest failed: %v", err)
		}

		// Control SELECTs
		entCount, verCount, certCount, keyCount, tokCount, slCount, reqStatus, err := queryCounts(ctx, sqlDB, entityID, reqID)
		if err != nil {
			t.Fatalf("querying control counts: %v", err)
		}

		t.Logf("[CASE 1 CONTROL SELECT] wrp_entities=%d, wrp_versions=%d, certificates=%d, encrypted_keys=%d, wrprc_tokens=%d, status_lists=%d, req_status=%s",
			entCount, verCount, certCount, keyCount, tokCount, slCount, reqStatus)

		if entCount != 1 {
			t.Errorf("expected 1 entity in wrp_entities, got %d", entCount)
		}
		if certCount != 1 {
			t.Errorf("expected 1 certificate in certificates, got %d", certCount)
		}
		if keyCount != 1 {
			t.Errorf("expected 1 encrypted key in encrypted_keys, got %d", keyCount)
		}
		if tokCount != 1 {
			t.Errorf("expected 1 token in wrprc_tokens, got %d", tokCount)
		}
		if slCount < 1 {
			t.Errorf("expected >= 1 in status_lists, got %d", slCount)
		}
		if reqStatus != string(model.ReqStatusApplied) {
			t.Errorf("expected request status %s, got %s", model.ReqStatusApplied, reqStatus)
		}
	})

	// =========================================================================
	// Case 2: the remote signer answers 201 for the WRPAC then 400 for the WRPRC
	// =========================================================================
	t.Run("Case2_RemoteSigner_400_WRPRC_FullRollback", func(t *testing.T) {
		entityID := "FR-SIREN-444555666"
		reqID := "req-pg-cas2"
		cleanupWRPData(ctx, sqlDB, entityID, reqID)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID)

		now := time.Now().UTC()
		req := &model.Request{
			RequestID:     reqID,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant2@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Entreprise Test Signer 400 SAS",
				Country:    "FR",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-01",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-01",
								Status:        "ACTIVE",
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req); err != nil {
			t.Fatalf("saving initial request: %v", err)
		}

		// Mock: WRPAC succeeds (201), WRPRC fails with 400
		mockIss := &configurableIssuer{
			baseIssuer: baseIssuer,
			wrprcErr:   errors.New("the remote signer /internal/v1/wrprc/sign returned status 400: {\"error\":\"incomplete payload: missing mandatory claims: iss\"}"),
		}
		svc.SetIssuer(mockIss)

		err := svc.ApplyAcceptedRequest(req, "operator_audit")
		if err == nil {
			t.Fatalf("expected ApplyAcceptedRequest to fail due to WRPRC 400, but succeeded")
		}

		// Control SELECTs
		entCount, verCount, certCount, keyCount, tokCount, _, reqStatus, qErr := queryCounts(ctx, sqlDB, entityID, reqID)
		if qErr != nil {
			t.Fatalf("querying control counts: %v", qErr)
		}

		t.Logf("[CASE 2 CONTROL SELECT] wrp_entities=%d, wrp_versions=%d, certificates=%d, encrypted_keys=%d, wrprc_tokens=%d, req_status=%s",
			entCount, verCount, certCount, keyCount, tokCount, reqStatus)

		if entCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 entities in wrp_entities, got %d", entCount)
		}
		if verCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 versions in wrp_versions, got %d", verCount)
		}
		if certCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 certificates (no orphan WRPAC), got %d", certCount)
		}
		if keyCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 encrypted keys, got %d", keyCount)
		}
		if tokCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 wrprc tokens, got %d", tokCount)
		}
		if reqStatus != string(model.ReqStatusUnderReview) {
			t.Errorf("expected request status unchanged (%s), got %s", model.ReqStatusUnderReview, reqStatus)
		}
	})

	// =========================================================================
	// Case 3: status list failure
	// =========================================================================
	t.Run("Case3_StatusList_Failure_FullRollback", func(t *testing.T) {
		entityID := "FR-SIREN-777888999"
		reqID := "req-pg-cas3"
		cleanupWRPData(ctx, sqlDB, entityID, reqID)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID)

		now := time.Now().UTC()
		req := &model.Request{
			RequestID:     reqID,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant3@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Entreprise Test SL Fail SAS",
				Country:    "FR",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-01",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-01",
								Status:        "ACTIVE",
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req); err != nil {
			t.Fatalf("saving initial request: %v", err)
		}

		// Mock: WRPAC and WRPRC succeed, Status List fails (500)
		mockIss := &configurableIssuer{
			baseIssuer:    baseIssuer,
			statusListErr: errors.New("the remote signer /internal/v1/statuslist/sign returned status 500: internal server error"),
		}
		svc.SetIssuer(mockIss)

		err := svc.ApplyAcceptedRequest(req, "operator_audit")
		if err == nil {
			t.Fatalf("expected ApplyAcceptedRequest to fail due to Status List error, but succeeded")
		}

		// Control SELECTs
		entCount, verCount, certCount, keyCount, tokCount, _, reqStatus, qErr := queryCounts(ctx, sqlDB, entityID, reqID)
		if qErr != nil {
			t.Fatalf("querying control counts: %v", qErr)
		}

		t.Logf("[CASE 3 CONTROL SELECT] wrp_entities=%d, wrp_versions=%d, certificates=%d, encrypted_keys=%d, wrprc_tokens=%d, req_status=%s",
			entCount, verCount, certCount, keyCount, tokCount, reqStatus)

		if entCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 entities, got %d", entCount)
		}
		if certCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 certificates, got %d", certCount)
		}
		if keyCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 keys, got %d", keyCount)
		}
		if tokCount != 0 {
			t.Errorf("ATOMIICITY VIOLATION: expected 0 tokens, got %d", tokCount)
		}
		if reqStatus != string(model.ReqStatusUnderReview) {
			t.Errorf("expected request status unchanged (%s), got %s", model.ReqStatusUnderReview, reqStatus)
		}
	})

	// =========================================================================
	// Case 4: adding a WRPRC to an existing entity
	// =========================================================================
	t.Run("Case4_AddWRPRC_ToExistingEntity", func(t *testing.T) {
		entityID := "FR-SIREN-333444555"
		reqID1 := "req-pg-cas4-step1"
		reqID2 := "req-pg-cas4-step2"
		cleanupWRPData(ctx, sqlDB, entityID, reqID1, reqID2)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID1, reqID2)

		now := time.Now().UTC()
		// Step 1: initial creation of the entity with use-01
		req1 := &model.Request{
			RequestID:     reqID1,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant4@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Entreprise Test Multi-Usage SAS",
				Country:    "FR",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-01",
						ServiceTradeName:  "Portail Usager",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-01",
								Status:        "ACTIVE",
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req1); err != nil {
			t.Fatalf("saving initial request: %v", err)
		}

		svc.SetIssuer(baseIssuer)
		if err := svc.ApplyAcceptedRequest(req1, "operator_audit"); err != nil {
			t.Fatalf("ApplyAcceptedRequest step 1 failed: %v", err)
		}

		// Check step 1
		entCount1, verCount1, certCount1, _, tokCount1, _, _, _ := queryCounts(ctx, sqlDB, entityID, reqID1)
		t.Logf("[CASE 4 - STEP 1 SELECT] entities=%d, versions=%d, certs=%d, tokens=%d", entCount1, verCount1, certCount1, tokCount1)
		if tokCount1 != 1 {
			t.Fatalf("expected 1 token in step 1, got %d", tokCount1)
		}

		// Step 2: add a new intended use (use-02) to the same service
		savedWRP, err := pgRepo.GetWRP(entityID)
		if err != nil {
			t.Fatalf("getting saved wrp: %v", err)
		}

		proposedUpdate := *savedWRP
		proposedUpdate.Services[0].IntendedUses = append(proposedUpdate.Services[0].IntendedUses, model.IntendedUse{
			IntendedUseID: "use-02",
			Status:        "ACTIVE",
		})

		req2 := &model.Request{
			RequestID:     reqID2,
			Type:          model.ReqTypeUpdateTransparency,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant4@example.org",
			SubmittedAt:   &now,
			Proposed:      proposedUpdate,
		}

		if err := pgRepo.SaveRequest(req2); err != nil {
			t.Fatalf("saving step 2 request: %v", err)
		}

		if err := svc.ApplyAcceptedRequest(req2, "operator_audit"); err != nil {
			t.Fatalf("ApplyAcceptedRequest step 2 failed: %v", err)
		}

		// Control SELECTs for step 2
		entCount2, verCount2, certCount2, keyCount2, tokCount2, _, reqStatus2, qErr := queryCounts(ctx, sqlDB, entityID, reqID2)
		if qErr != nil {
			t.Fatalf("querying control counts step 2: %v", qErr)
		}

		var currentVersion int
		_ = sqlDB.QueryRowContext(ctx, "SELECT version FROM wrp_entities WHERE id = $1", entityID).Scan(&currentVersion)

		t.Logf("[CASE 4 - STEP 2 SELECT] wrp_entities=%d, version=%d, wrp_versions=%d, certificates=%d, encrypted_keys=%d, wrprc_tokens=%d, req_status=%s",
			entCount2, currentVersion, verCount2, certCount2, keyCount2, tokCount2, reqStatus2)

		if entCount2 != 1 {
			t.Errorf("expected 1 entity, got %d", entCount2)
		}
		if currentVersion != 2 {
			t.Errorf("expected version 2, got %d", currentVersion)
		}
		if verCount2 != 1 {
			t.Errorf("expected 1 archived version in wrp_versions, got %d", verCount2)
		}
		if tokCount2 != 2 {
			t.Errorf("expected 2 WRPRC tokens in wrprc_tokens (use-01 + use-02), got %d", tokCount2)
		}
		if reqStatus2 != string(model.ReqStatusApplied) {
			t.Errorf("expected request 2 status %s, got %s", model.ReqStatusApplied, reqStatus2)
		}
	})
}

func isIndexRevokedInJWT(t *testing.T, slJWT string, idx int) bool {
	t.Helper()
	parts := strings.Split(slJWT, ".")
	if len(parts) < 2 {
		t.Fatalf("invalid JWT format: %s", slJWT)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decoding JWT payload: %v", err)
	}
	var payload crypto.StatusListPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshaling status list payload: %v", err)
	}
	compressed, err := base64.RawURLEncoding.DecodeString(payload.StatusList.Lst)
	if err != nil {
		t.Fatalf("decoding lst: %v", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("opening zlib reader: %v", err)
	}
	defer zr.Close()
	rawBits, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("reading zlib bits: %v", err)
	}
	byteIdx := idx / 8
	bitOffset := idx % 8
	if byteIdx >= len(rawBits) {
		return false
	}
	return (rawBits[byteIdx] & (1 << bitOffset)) != 0
}

func TestPostgresIssuance_MultiReplicaSharedState(t *testing.T) {
	pgRepo, sqlDB := setupPostgresForIssuance(t)
	if pgRepo == nil {
		return
	}
	defer sqlDB.Close()
	defer pgRepo.Pool().Close()

	ctx := context.Background()

	// Instance A
	_, _, loaderA, cfgA, dataDirA := setupTestEnvironment(t)
	svcA, err := issuance.NewService(pgRepo, loaderA, cfgA, dataDirA)
	if err != nil {
		t.Fatalf("initializing svcA: %v", err)
	}

	// Instance B (separate data dir, same database)
	dataDirB := t.TempDir()
	svcB, err := issuance.NewService(pgRepo, loaderA, cfgA, dataDirB)
	if err != nil {
		t.Fatalf("initializing svcB: %v", err)
	}

	// =========================================================================
	// Case 1: two concurrent decisions on the same request
	// =========================================================================
	t.Run("Case1_ConcurrentDecision_SameRequest", func(t *testing.T) {
		entityID := "FR-SIREN-888999001"
		reqID := "req-conc-1"
		cleanupWRPData(ctx, sqlDB, entityID, reqID)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID)

		now := time.Now().UTC()
		req := &model.Request{
			RequestID:     reqID,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant_conc@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Acme Concurrency Corp SAS",
				TradeName:  "Acme Conc",
				Country:    "FR",
				URL:        "https://acme-conc.example",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-conc-01",
						ServiceTradeName:  "Portail Usager",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-conc-01",
								Status:        "ACTIVE",
								Credentials: []model.Credential{
									{
										Format: "dc+sd-jwt",
										Type:   "urn:eudi:pid:1",
										Claims: []model.Claim{
											{Path: []any{"family_name"}},
										},
									},
								},
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req); err != nil {
			t.Fatalf("saving initial request: %v", err)
		}

		reqA := *req
		reqB := *req

		var wg sync.WaitGroup
		wg.Add(2)

		var errA, errB error
		startCh := make(chan struct{})

		go func() {
			defer wg.Done()
			<-startCh
			errA = svcA.ApplyAcceptedRequest(&reqA, "operator_A")
		}()

		go func() {
			defer wg.Done()
			<-startCh
			errB = svcB.ApplyAcceptedRequest(&reqB, "operator_B")
		}()

		close(startCh)
		wg.Wait()

		successCount := 0
		conflictCount := 0
		for _, err := range []error{errA, errB} {
			if err == nil {
				successCount++
			} else if errors.Is(err, repository.ErrRequestAlreadyProcessed) || strings.Contains(err.Error(), "request already processed") {
				conflictCount++
			} else {
				t.Errorf("unexpected error from concurrent ApplyAcceptedRequest: %v", err)
			}
		}

		if successCount != 1 || conflictCount != 1 {
			t.Fatalf("expected exactly 1 success and 1 conflict, got %d successes and %d conflicts (errA: %v, errB: %v)",
				successCount, conflictCount, errA, errB)
		}

		// Database checks: a single version, a single WRPRC, a single entity
		entCount, verCount, certCount, _, tokCount, _, reqStatus, err := queryCounts(ctx, sqlDB, entityID, reqID)
		if err != nil {
			t.Fatalf("querying counts: %v", err)
		}
		if entCount != 1 {
			t.Errorf("expected 1 entity, got %d", entCount)
		}
		var currentVer int
		_ = sqlDB.QueryRowContext(ctx, "SELECT version FROM wrp_entities WHERE id = $1", entityID).Scan(&currentVer)
		if currentVer != 1 {
			t.Errorf("expected version 1, got %d", currentVer)
		}
		if verCount != 0 {
			t.Errorf("expected 0 archived versions, got %d", verCount)
		}
		if certCount != 1 {
			t.Errorf("expected 1 certificate (WRPAC), got %d", certCount)
		}
		if tokCount != 1 {
			t.Errorf("expected exactly 1 WRPRC token, got %d", tokCount)
		}
		if reqStatus != string(model.ReqStatusApplied) {
			t.Errorf("expected request status %s, got %s", model.ReqStatusApplied, reqStatus)
		}
	})

	// =========================================================================
	// Case 2: two WRPRCs issued by two Service instances get distinct indices
	// =========================================================================
	t.Run("Case2_TwoWRPRCs_DistinctIndices", func(t *testing.T) {
		entity1 := "FR-SIREN-888999002"
		entity2 := "FR-SIREN-888999003"
		reqID1 := "req-idx-1"
		reqID2 := "req-idx-2"
		cleanupWRPData(ctx, sqlDB, entity1, reqID1)
		cleanupWRPData(ctx, sqlDB, entity2, reqID2)
		defer cleanupWRPData(ctx, sqlDB, entity1, reqID1)
		defer cleanupWRPData(ctx, sqlDB, entity2, reqID2)

		now := time.Now().UTC()
		buildReq := func(rid, eid, name string) *model.Request {
			return &model.Request{
				RequestID:     rid,
				Type:          model.ReqTypeCreate,
				WRPIdentifier: eid,
				Status:        model.ReqStatusUnderReview,
				SubmittedBy:   "declarant@example.org",
				SubmittedAt:   &now,
				Proposed: model.WalletRelyingParty{
					Identifier: eid,
					LegalName:  name,
					Country:    "FR",
					URL:        "https://example.org",
					Services: []model.WalletRelyingPartyService{
						{
							ServiceIdentifier: "srv-01",
							ServiceTradeName:  name,
							Entitlements:      []string{"Service_Provider"},
							IntendedUses: []model.IntendedUse{
								{
									IntendedUseID: "use-01",
									Status:        "ACTIVE",
								},
							},
						},
					},
				},
			}
		}

		req1 := buildReq(reqID1, entity1, "Instance A Corp")
		req2 := buildReq(reqID2, entity2, "Instance B Corp")

		if err := pgRepo.SaveRequest(req1); err != nil {
			t.Fatalf("saving req1: %v", err)
		}
		if err := pgRepo.SaveRequest(req2); err != nil {
			t.Fatalf("saving req2: %v", err)
		}

		if err := svcA.ApplyAcceptedRequest(req1, "operator_A"); err != nil {
			t.Fatalf("svcA ApplyAcceptedRequest failed: %v", err)
		}
		if err := svcB.ApplyAcceptedRequest(req2, "operator_B"); err != nil {
			t.Fatalf("svcB ApplyAcceptedRequest failed: %v", err)
		}

		// Check the tokens in wrprc_tokens
		var idx1, idx2 int
		var uri1, uri2 string
		var iat1, iat2, exp1, exp2 time.Time

		err1 := sqlDB.QueryRowContext(ctx, "SELECT status_list_idx, status_list_uri, iat, exp FROM wrprc_tokens WHERE entity_id = $1", entity1).
			Scan(&idx1, &uri1, &iat1, &exp1)
		if err1 != nil {
			t.Fatalf("querying token 1: %v", err1)
		}

		err2 := sqlDB.QueryRowContext(ctx, "SELECT status_list_idx, status_list_uri, iat, exp FROM wrprc_tokens WHERE entity_id = $1", entity2).
			Scan(&idx2, &uri2, &iat2, &exp2)
		if err2 != nil {
			t.Fatalf("querying token 2: %v", err2)
		}

		t.Logf("Token 1: idx=%d, uri=%s, iat=%v, exp=%v", idx1, uri1, iat1, exp1)
		t.Logf("Token 2: idx=%d, uri=%s, iat=%v, exp=%v", idx2, uri2, iat2, exp2)

		if idx1 == idx2 {
			t.Fatalf("expected distinct status_list_idx, got both %d", idx1)
		}
		if uri1 == "" || uri2 == "" {
			t.Errorf("expected non-empty status_list_uri, got uri1=%q, uri2=%q", uri1, uri2)
		}
		if iat1.IsZero() || iat2.IsZero() || !exp1.After(iat1) || !exp2.After(iat2) {
			t.Errorf("expected valid iat and exp timestamps, got iat1=%v, exp1=%v, iat2=%v, exp2=%v", iat1, exp1, iat2, exp2)
		}
	})

	// =========================================================================
	// Case 3: a revocation made through instance A is visible in the status list served by instance B
	// =========================================================================
	t.Run("Case3_CrossPodRevocation_VisibleInStatusList", func(t *testing.T) {
		entityID := "FR-SIREN-888999004"
		reqID := "req-rev-1"
		cleanupWRPData(ctx, sqlDB, entityID, reqID)
		defer cleanupWRPData(ctx, sqlDB, entityID, reqID)

		now := time.Now().UTC()
		req := &model.Request{
			RequestID:     reqID,
			Type:          model.ReqTypeCreate,
			WRPIdentifier: entityID,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   "declarant_rev@example.org",
			SubmittedAt:   &now,
			Proposed: model.WalletRelyingParty{
				Identifier: entityID,
				LegalName:  "Revocation Target Corp SAS",
				Country:    "FR",
				URL:        "https://rev-target.example",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-01",
						ServiceTradeName:  "Service Principal",
						Entitlements:      []string{"Service_Provider"},
						IntendedUses: []model.IntendedUse{
							{
								IntendedUseID: "use-01",
								Status:        "ACTIVE",
							},
						},
					},
				},
			},
		}

		if err := pgRepo.SaveRequest(req); err != nil {
			t.Fatalf("saving req: %v", err)
		}

		if err := svcA.ApplyAcceptedRequest(req, "operator_A"); err != nil {
			t.Fatalf("svcA ApplyAcceptedRequest failed: %v", err)
		}

		var tokenIdx int
		var tokenID string
		err := sqlDB.QueryRowContext(ctx, "SELECT id, status_list_idx FROM wrprc_tokens WHERE entity_id = $1", entityID).Scan(&tokenID, &tokenIdx)
		if err != nil {
			t.Fatalf("querying token: %v", err)
		}

		// Initially, on instance B, the token must not be revoked
		slB1 := svcB.GetStatusList()
		if slB1 == "" {
			t.Fatalf("expected non-empty status list on instance B")
		}
		if isIndexRevokedInJWT(t, slB1, tokenIdx) {
			t.Fatalf("token index %d should NOT be revoked initially on instance B", tokenIdx)
		}

		// Revoke on instance A
		if err := svcA.RevokeAllForWRP(entityID, "cessation of activity", "operator_A"); err != nil {
			t.Fatalf("svcA.RevokeAllForWRP failed: %v", err)
		}

		// Wait for the TTL (1s) of instance B's micro-cache to expire
		time.Sleep(1100 * time.Millisecond)

		// Read the status list on instance B
		slB2 := svcB.GetStatusList()
		if slB2 == "" {
			t.Fatalf("expected non-empty status list on instance B post-revocation")
		}

		if !isIndexRevokedInJWT(t, slB2, tokenIdx) {
			t.Fatalf("token index %d MUST be marked revoked in Status List served by instance B", tokenIdx)
		}

		// Also check the CRL on instance B
		crlPEM := svcB.GetCRL()
		if len(crlPEM) == 0 {
			t.Fatalf("expected non-empty CRL from instance B")
		}
	})
}

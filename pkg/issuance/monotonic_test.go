// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func makeTestWRPRCJWS(idx int) []byte {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"status":{"status_list":{"idx":%d,"uri":"https://registrar.example.test/status/wrprc.jwt"}},"exp":%d}`, idx, time.Now().Add(365*24*time.Hour).Unix())))
	return []byte(hdr + "." + payload + ".fakesig")
}

func runWithRepos(t *testing.T, testFn func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string)) {
	t.Run("FileRepository", func(t *testing.T) {
		ca, loader := createEphemeralTestCA(t)
		dataDir := t.TempDir()
		repo, err := repository.NewFileRepository(dataDir)
		if err != nil {
			t.Fatalf("initializing file repo: %v", err)
		}
		cfg := defaultTestConfig(t, dataDir)
		testFn(t, repo, ca, loader, cfg, dataDir)
	})

	t.Run("PostgresRepository", func(t *testing.T) {
		pgRepo, sqlDB := setupPostgresForIssuance(t)
		if pgRepo == nil {
			return
		}
		defer sqlDB.Close()

		cleanup := func() {
			_, _ = sqlDB.Exec("DELETE FROM crls")
			_, _ = sqlDB.Exec("DELETE FROM status_lists")
			_, _ = sqlDB.Exec("DELETE FROM wrprc_tokens")
			_, _ = sqlDB.Exec("DELETE FROM certificates")
			_, _ = sqlDB.Exec("DELETE FROM encrypted_keys")
			_, _ = sqlDB.Exec("DELETE FROM registration_requests")
			_, _ = sqlDB.Exec("DELETE FROM wrp_versions")
			_, _ = sqlDB.Exec("DELETE FROM wrp_entities")
		}
		cleanup()
		defer cleanup()

		ca, loader := createEphemeralTestCA(t)
		dataDir := t.TempDir()
		cfg := defaultTestConfig(t, dataDir)
		testFn(t, pgRepo, ca, loader, cfg, dataDir)
	})
}

// 1. "Resurrection": an entity with 1 WRPAC and 2 WRPRC is purged, then a WRPRC
// is issued for ANOTHER entity. The 2 purged indices are still 1 in the new
// status list and the purged WRPAC is still in the new CRL.
func TestMonotonic_ResurrectAfterEntityPurge(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("creating issuance service: %v", err)
		}

		ctx := context.Background()
		now := time.Now().UTC()

		// (a) Seed Entity A with 1 WRPAC and 2 WRPRC tokens
		wrpacSerial := "01020304"
		wrpA := &model.WalletRelyingParty{
			Identifier: "entity-a",
			LegalName:  "Entity A Corp",
			Status:     "REGISTERED",
			Version:    1,
			Certificates: []model.CertificateHistoryEntry{
				{
					ID:        "cert-wrpac-a",
					SerialHex: wrpacSerial,
					Type:      "WRPAC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
				{
					ID:        "token-wrprc-a1",
					Type:      "WRPRC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
				{
					ID:        "token-wrprc-a2",
					Type:      "WRPRC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
			},
		}

		if err := repo.SaveWRP(wrpA); err != nil {
			t.Fatalf("SaveWRP: %v", err)
		}
		if err := repo.SaveWRPACCert("entity-a", wrpacSerial, []byte("PEM_CERT"), []byte("CHAIN")); err != nil {
			t.Fatalf("SaveWRPACCert: %v", err)
		}
		if err := repo.SaveWRPACKeyEnc("entity-a", wrpacSerial, []byte("ENC_KEY")); err != nil {
			t.Fatalf("SaveWRPACKeyEnc: %v", err)
		}

		// Save 2 WRPRC tokens for Entity A (indices 0 and 1)
		if err := repo.SaveWRPRCJWS("entity-a", "token-wrprc-a1", makeTestWRPRCJWS(0)); err != nil {
			t.Fatalf("SaveWRPRCJWS 1: %v", err)
		}
		if err := repo.SaveWRPRCJWS("entity-a", "token-wrprc-a2", makeTestWRPRCJWS(1)); err != nil {
			t.Fatalf("SaveWRPRCJWS 2: %v", err)
		}

		// (b) Prior formal revocation of Entity A
		if err := svc.RevokeAllForWRP("entity-a", "cessationOfOperation", "admin"); err != nil {
			t.Fatalf("RevokeAllForWRP: %v", err)
		}

		// (c) Cascading physical purge of Entity A
		if err := repo.PurgeEntityCascade(ctx, "entity-a"); err != nil {
			t.Fatalf("PurgeEntityCascade: %v", err)
		}

		// Verify rows are physically deleted from DB
		if _, err := repo.GetWRP("entity-a"); err == nil {
			t.Fatalf("expected entity-a to be deleted from repo")
		}

		// (d) Issue a WRPRC for ANOTHER entity (Entity B, index 2)
		wrpB := &model.WalletRelyingParty{
			Identifier: "entity-b",
			LegalName:  "Entity B Corp",
			Status:     "REGISTERED",
			Version:    1,
			Certificates: []model.CertificateHistoryEntry{
				{
					ID:        "token-wrprc-b1",
					Type:      "WRPRC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
			},
		}
		if err := repo.SaveWRP(wrpB); err != nil {
			t.Fatalf("SaveWRP entity-b: %v", err)
		}
		if err := repo.SaveWRPRCJWS("entity-b", "token-wrprc-b1", makeTestWRPRCJWS(2)); err != nil {
			t.Fatalf("SaveWRPRCJWS entity-b: %v", err)
		}

		// Regenerate published objects (simulates new publication cycle)
		if err := svc.RegenerateAllPublished(); err != nil {
			t.Fatalf("RegenerateAllPublished after new entity: %v", err)
		}

		// (e) Check the Token Status List: the 2 purged indices (0 and 1) are still 1 (revoked)
		slRec, err := repo.GetStatusList("wrprc")
		if err != nil {
			t.Fatalf("GetStatusList: %v", err)
		}
		revokedIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(slRec.CurrentJWT)
		if err != nil {
			t.Fatalf("ExtractRevokedIndicesFromStatusListJWT: %v", err)
		}
		idxMap := make(map[int]bool)
		for _, idx := range revokedIndices {
			idxMap[idx] = true
		}
		if !idxMap[0] {
			t.Fatalf("resurrection detected: index 0 (purged token-wrprc-a1) became valid (0) instead of staying revoked (1)")
		}
		if !idxMap[1] {
			t.Fatalf("resurrection detected: index 1 (purged token-wrprc-a2) became valid (0) instead of staying revoked (1)")
		}
		if idxMap[2] {
			t.Fatalf("index 2 (active entity-b) must not be revoked")
		}

		// (f) Check the CRL: the purged WRPAC certificate (01020304) is STILL in the new CRL
		crlRec, err := repo.GetCRL("WRPAC")
		if err != nil {
			t.Fatalf("GetCRL: %v", err)
		}
		rl, err := x509.ParseRevocationList(crlRec.CRLBytes)
		if err != nil {
			t.Fatalf("ParseRevocationList: %v", err)
		}
		expectedSerialBig, _ := new(big.Int).SetString("01020304", 16)
		foundSerial := false
		for _, entry := range rl.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(expectedSerialBig) == 0 {
				foundSerial = true
				break
			}
		}
		if !foundSerial {
			t.Fatalf("resurrection detected: purged WRPAC 01020304 of entity-a disappeared from the regenerated CRL")
		}

		t.Logf("✓ Test Passed: revocations of entity-a (indices 0, 1 and serial 01020304) survived the physical purge")
	})
}

// 2. Same scenario with DeleteCertificate on a single WRPRC.
func TestMonotonic_ResurrectAfterDeleteCertificate(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("creating issuance service: %v", err)
		}

		now := time.Now().UTC()

		wrp := &model.WalletRelyingParty{
			Identifier: "entity-c",
			LegalName:  "Entity C Corp",
			Status:     "REGISTERED",
			Version:    1,
			Certificates: []model.CertificateHistoryEntry{
				{
					ID:        "tok-c1",
					Type:      "WRPRC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
				{
					ID:        "tok-c2",
					Type:      "WRPRC",
					Status:    "VALID",
					IssuedAt:  now,
					ExpiresAt: now.Add(365 * 24 * time.Hour),
				},
			},
		}
		if err := repo.SaveWRP(wrp); err != nil {
			t.Fatalf("SaveWRP: %v", err)
		}

		if err := repo.SaveWRPRCJWS("entity-c", "tok-c1", makeTestWRPRCJWS(5)); err != nil {
			t.Fatalf("SaveWRPRCJWS: %v", err)
		}
		if err := repo.SaveWRPRCJWS("entity-c", "tok-c2", makeTestWRPRCJWS(6)); err != nil {
			t.Fatalf("SaveWRPRCJWS: %v", err)
		}

		// Revoke a single WRPRC (tok-c1)
		if err := svc.RevokeSingleCertificate("entity-c", "tok-c1", "cessationOfOperation", "admin"); err != nil {
			t.Fatalf("RevokeSingleCertificate: %v", err)
		}

		// Physically delete the certificate / token
		if err := repo.DeleteCertificate("WRPRC", "tok-c1"); err != nil {
			t.Fatalf("DeleteCertificate: %v", err)
		}

		// Next regeneration (e.g. a new issuance or a routine tick)
		if err := svc.RegenerateAllPublished(); err != nil {
			t.Fatalf("RegenerateAllPublished: %v", err)
		}

		// Check: index 5 of the deleted tok-c1 must STILL be revoked
		slRec, err := repo.GetStatusList("wrprc")
		if err != nil {
			t.Fatalf("GetStatusList: %v", err)
		}
		revokedIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(slRec.CurrentJWT)
		if err != nil {
			t.Fatalf("ExtractRevokedIndicesFromStatusListJWT: %v", err)
		}
		idxMap := make(map[int]bool)
		for _, idx := range revokedIndices {
			idxMap[idx] = true
		}
		if !idxMap[5] {
			t.Fatalf("resurrection detected: index 5 (deleted tok-c1) became valid (0)")
		}
		if idxMap[6] {
			t.Fatalf("index 6 must not be revoked")
		}

		t.Logf("✓ Test Passed: deleting WRPRC tok-c1 did not reset its index to 0 in the status list")
	})
}

// 3. When revocation fails (mocked or unavailable service), no row is deleted from the database.
func TestDebugDeletePurge_RevocationFailureZeroRowsDeleted(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetDebug(true, "dev")
	// NOTICE: uiHandler.SetIssuanceService(nil) -> service unavailable

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	now := time.Now().UTC()
	targetID := "org-fail-revoke"
	wrp := &model.WalletRelyingParty{
		Identifier: targetID,
		LegalName:  "Fail Revoke Corp",
		Status:     "REGISTERED",
		Version:    1,
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "cert-01",
				SerialHex: "aabbcc",
				Type:      "WRPAC",
				Status:    "VALID",
				IssuedAt:  now,
				ExpiresAt: now.Add(365 * 24 * time.Hour),
			},
		},
	}
	_ = repo.SaveWRP(wrp)
	_ = repo.SaveWRPACCert(targetID, "aabbcc", []byte("CERT"), []byte("CHAIN"))

	reqEntity := &model.Request{
		RequestID:     "req-fail-001",
		Type:          "CREATE",
		WRPIdentifier: targetID,
		Status:        "ACCEPTED",
		SubmittedBy:   "declarant1",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_ = repo.SaveRequest(reqEntity)

	csrfToken := "valid-csrf-token-123"
	form := url.Values{}
	form.Set("confirm_id", targetID)
	form.Set("csrf_token", csrfToken)

	httpReq := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/"+targetID+"/delete", strings.NewReader(form.Encode()))
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.SetPathValue("id", targetID)
	httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), auth.UserContextKey, admin))
	httpReq.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugDeleteEntity(w, httpReq)

	// Must redirect with an error
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=") {
		t.Fatalf("expected redirect with error parameter, got %s", loc)
	}

	// Strict check: no row deleted from the database
	if _, err := repo.GetWRP(targetID); err != nil {
		t.Fatalf("entity was deleted despite the revocation failure: %v", err)
	}
	if _, err := repo.GetRequest("req-fail-001"); err != nil {
		t.Fatalf("request was deleted despite the revocation failure: %v", err)
	}
	certBytes, err := repo.GetWRPACCert(targetID, "aabbcc")
	if err != nil || len(certBytes) == 0 {
		t.Fatalf("certificate was deleted despite the revocation failure: %v", err)
	}

	t.Logf("✓ Test Passed: when revocation fails or is unavailable, no row is deleted")
}

// 4. A corrupt or undecodable list in the database fails the regeneration; an empty or incomplete list is never published.
func TestMonotonic_UndecodableListFailsRegeneration(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("creating issuance service: %v", err)
		}

		now := time.Now().UTC()

		// (a) Corrupt status list
		corruptJWT := "eyJhbGciOiJFUzI1NiJ9.corrupted_payload_not_base64_json.signature"
		if err := repo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: corruptJWT,
			UpdatedAt:  now,
		}); err != nil {
			t.Fatalf("SaveStatusList: %v", err)
		}

		err = svc.RegenerateAllPublished()
		if err == nil {
			t.Fatalf("expected RegenerateAllPublished to fail when status list is corrupted, but it succeeded")
		}
		if !strings.Contains(err.Error(), "generating Token Status List") && !strings.Contains(err.Error(), "status list") {
			t.Fatalf("unexpected error message: %v", err)
		}

		// (b) Corrupt CRL (invalid bytes)
		// Restore a valid status list to isolate the CRL
		validJWT := svc.GetStatusList()
		_ = repo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: validJWT,
			UpdatedAt:  now,
		})

		corruptCRL := &model.CRLRecord{
			ID:         "crl-wrpac",
			CAID:       "WRPAC",
			CRLNumber:  50,
			CRLBytes:   []byte("invalid non-der bytes 0x12345"),
			CRLPEM:     "invalid pem",
			ThisUpdate: now,
			NextUpdate: now.Add(24 * time.Hour),
			UpdatedAt:  now,
		}
		if err := repo.SaveCRL(corruptCRL); err != nil {
			t.Fatalf("SaveCRL: %v", err)
		}

		err = svc.RegenerateAllPublished()
		if err == nil {
			t.Fatalf("expected RegenerateAllPublished to fail when CRL is corrupted, but it succeeded")
		}
		if !strings.Contains(err.Error(), "generating CRL entries") && !strings.Contains(err.Error(), "CRL") {
			t.Fatalf("unexpected error message: %v", err)
		}

		t.Logf("✓ Test Passed: an undecodable list or CRL blocks the regeneration immediately without overwriting")
	})
}

// 5. An expired certificate is absent from the regenerated CRL, a non-expired one
// is kept, an unknown expiry is kept, and no entry extension outside RFC 5280 is present.
func TestMonotonic_CRLPrunesExpiredRetainsNonExpired(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("creating issuance service: %v", err)
		}

		now := time.Now().UTC()

		// Generate a CRL with 3 entries:
		// Entry 1: Serial 0x1111, expires at now - 1h (expired in DB)
		// Entry 2: Serial 0x2222, expires at now + 30 days (valid in DB)
		// Entry 3: Serial 0x3333, expiry unknown in the database (unknown -> KEPT)
		expiredSerial := big.NewInt(0x1111)
		expiredNotAfter := now.Add(-1 * time.Hour)

		validSerial := big.NewInt(0x2222)
		validNotAfter := now.Add(30 * 24 * time.Hour)

		unknownSerial := big.NewInt(0x3333)

		// Seed known certificate expirations in repository
		expiredWRP := &model.WalletRelyingParty{
			Identifier: "wrp-expired-1111",
			LegalName:  "Expired 1111 Corp",
			Status:     "REGISTERED",
			Version:    1,
			Certificates: []model.CertificateHistoryEntry{
				{
					ID:        "cert-1111",
					SerialHex: "1111",
					Type:      "WRPAC",
					Status:    "REVOKED",
					IssuedAt:  now.Add(-365 * 24 * time.Hour),
					ExpiresAt: expiredNotAfter,
				},
			},
		}
		if err := repo.SaveWRP(expiredWRP); err != nil {
			t.Fatalf("SaveWRP expired: %v", err)
		}

		validWRP := &model.WalletRelyingParty{
			Identifier: "wrp-valid-2222",
			LegalName:  "Valid 2222 Corp",
			Status:     "REGISTERED",
			Version:    1,
			Certificates: []model.CertificateHistoryEntry{
				{
					ID:        "cert-2222",
					SerialHex: "2222",
					Type:      "WRPAC",
					Status:    "REVOKED",
					IssuedAt:  now.Add(-10 * 24 * time.Hour),
					ExpiresAt: validNotAfter,
				},
			},
		}
		if err := repo.SaveWRP(validWRP); err != nil {
			t.Fatalf("SaveWRP valid: %v", err)
		}

		entries := []crypto.RevokedCertRecord{
			{
				SerialNumber:   expiredSerial,
				RevocationTime: now.Add(-10 * time.Hour),
				ReasonCode:     5, // cessationOfOperation
				ExpiresAt:      expiredNotAfter,
			},
			{
				SerialNumber:   validSerial,
				RevocationTime: now.Add(-5 * time.Hour),
				ReasonCode:     5, // cessationOfOperation
				ExpiresAt:      validNotAfter,
			},
			{
				SerialNumber:   unknownSerial,
				RevocationTime: now.Add(-3 * time.Hour),
				ReasonCode:     5, // cessationOfOperation
			},
		}

		crlRes, err := crypto.GenerateWRPACCRLAt(ca, entries, 10, now.Add(-2*time.Hour))
		if err != nil {
			t.Fatalf("GenerateWRPACCRLAt: %v", err)
		}

		if err := repo.SaveCRL(&model.CRLRecord{
			ID:         "crl-wrpac",
			CAID:       "WRPAC",
			CRLNumber:  10,
			CRLBytes:   crlRes.DER,
			CRLPEM:     string(crlRes.PEM),
			ThisUpdate: now.Add(-2 * time.Hour),
			NextUpdate: now.Add(22 * time.Hour),
			UpdatedAt:  now.Add(-2 * time.Hour),
		}); err != nil {
			t.Fatalf("SaveCRL: %v", err)
		}

		// Regenerate CRL at time `now`
		if err := svc.RegenerateAllPublished(); err != nil {
			t.Fatalf("RegenerateAllPublished: %v", err)
		}

		// Inspect regenerated CRL
		crlRec, err := repo.GetCRL("WRPAC")
		if err != nil {
			t.Fatalf("GetCRL: %v", err)
		}
		rl, err := x509.ParseRevocationList(crlRec.CRLBytes)
		if err != nil {
			t.Fatalf("ParseRevocationList: %v", err)
		}

		// The list removes expired entries, so it must not say that expired certificates are kept.
		for _, ext := range rl.Extensions {
			if ext.Id.String() == "2.5.29.60" {
				t.Fatalf("the CRL carries an expiredCertsOnCRL extension although it removes expired entries")
			}
		}

		// 1. Walk ALL entries: no entry extension outside RFC 5280
		// RFC 5280 §5.3: standard CRL entry extensions:
		// 2.5.29.21 (reasonCode), 2.5.29.23 (holdInstructionCode), 2.5.29.24 (invalidityDate), 2.5.29.29 (certificateIssuer)
		standardOIDs := map[string]bool{
			"2.5.29.21": true,
			"2.5.29.23": true,
			"2.5.29.24": true,
			"2.5.29.29": true,
		}
		for _, entry := range rl.RevokedCertificateEntries {
			for _, ext := range entry.Extensions {
				if ext.Id.String() == "1.3.6.1.4.1.61026.1.1" {
					t.Fatalf("private OID 1.3.6.1.4.1.61026.1.1 present in entry with serial %x", entry.SerialNumber)
				}
				if !standardOIDs[ext.Id.String()] {
					t.Fatalf("non-standard entry extension %s on serial %x (RFC 5280)", ext.Id.String(), entry.SerialNumber)
				}
			}
		}

		// 2. Check presence / pruning
		foundExpired := false
		foundValid := false
		foundUnknown := false
		for _, entry := range rl.RevokedCertificateEntries {
			if entry.SerialNumber != nil {
				if entry.SerialNumber.Cmp(expiredSerial) == 0 {
					foundExpired = true
				}
				if entry.SerialNumber.Cmp(validSerial) == 0 {
					foundValid = true
				}
				if entry.SerialNumber.Cmp(unknownSerial) == 0 {
					foundUnknown = true
				}
			}
		}

		if foundExpired {
			t.Fatalf("expired certificate 0x1111 is still present in the regenerated CRL")
		}
		if !foundValid {
			t.Fatalf("valid certificate 0x2222 disappeared from the regenerated CRL")
		}
		if !foundUnknown {
			t.Fatalf("certificate 0x3333 with unknown expiry disappeared from the regenerated CRL")
		}

		t.Logf("✓ Test Passed: the expired certificate was pruned, the non-expired and unknown-expiry certificates were kept, and no extension outside RFC 5280 was emitted")
	})
}

// 6. A database error in GetRevokedCertificates or GetRevokedStatusListIndices
// makes the regeneration fail (fail closed); nothing is published or overwritten.
type failingRevokedRepoWrapper struct {
	repository.Repository
	failRevokedCerts   bool
	failRevokedIndices bool
}

func (f *failingRevokedRepoWrapper) GetRevokedCertificates(ctx context.Context, role string) ([]model.RevokedCertificateEntry, error) {
	if f.failRevokedCerts {
		return nil, errors.New("simulated database outage on GetRevokedCertificates")
	}
	return f.Repository.GetRevokedCertificates(ctx, role)
}

func (f *failingRevokedRepoWrapper) GetRevokedStatusListIndices(ctx context.Context, role string) ([]int, error) {
	if f.failRevokedIndices {
		return nil, errors.New("simulated database outage on GetRevokedStatusListIndices")
	}
	return f.Repository.GetRevokedStatusListIndices(ctx, role)
}

func TestMonotonic_RepoErrorFailsRegeneration(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		wrapped := &failingRevokedRepoWrapper{
			Repository: repo,
		}

		svc, err := issuance.NewService(wrapped, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("creating issuance service: %v", err)
		}

		// Snapshot of the valid published state
		crlBefore, err := repo.GetCRL("WRPAC")
		if err != nil {
			t.Fatalf("GetCRL before test: %v", err)
		}
		slBefore, err := repo.GetStatusList("wrprc")
		if err != nil {
			t.Fatalf("GetStatusList before test: %v", err)
		}

		// (a) GetRevokedCertificates fails -> regeneration MUST fail
		wrapped.failRevokedCerts = true
		err = svc.RegenerateAllPublished()
		if err == nil {
			t.Fatalf("FAIL-CLOSED VIOLATION: RegenerateAllPublished should have failed when GetRevokedCertificates returned error, but succeeded!")
		}
		if !strings.Contains(err.Error(), "reading revoked certificates from repository") {
			t.Fatalf("unexpected error message: %v", err)
		}

		// Check: nothing was published or overwritten
		crlAfter1, err := repo.GetCRL("WRPAC")
		if err != nil {
			t.Fatalf("GetCRL after test 1: %v", err)
		}
		if crlAfter1.UpdatedAt.After(crlBefore.UpdatedAt) {
			t.Fatalf("CRL was modified despite repository error!")
		}
		if crlAfter1.CRLNumber != crlBefore.CRLNumber {
			t.Fatalf("CRL number was bumped despite repository error!")
		}

		wrapped.failRevokedCerts = false

		// (b) GetRevokedStatusListIndices fails -> regeneration MUST fail
		wrapped.failRevokedIndices = true
		err = svc.RegenerateAllPublished()
		if err == nil {
			t.Fatalf("FAIL-CLOSED VIOLATION: RegenerateAllPublished should have failed when GetRevokedStatusListIndices returned error, but succeeded!")
		}
		if !strings.Contains(err.Error(), "reading revoked status list indices from repository") {
			t.Fatalf("unexpected error message: %v", err)
		}

		// Check: the status list was not modified
		slAfter2, err := repo.GetStatusList("wrprc")
		if err != nil {
			t.Fatalf("GetStatusList after test 2: %v", err)
		}
		if slAfter2.UpdatedAt.After(slBefore.UpdatedAt) {
			t.Fatalf("Status list was modified despite repository error!")
		}

		wrapped.failRevokedIndices = false

		// (c) With a healthy repository again, the regeneration succeeds
		if err := svc.RegenerateAllPublished(); err != nil {
			t.Fatalf("RegenerateAllPublished failed when repo recovered: %v", err)
		}

		t.Logf("✓ Test Passed: repository errors block the regeneration immediately without publishing")
	})
}

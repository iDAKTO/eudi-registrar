// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

type repoFixture struct {
	Name  string
	Setup func(t *testing.T) (repository.Repository, func())
}

func getRepoFixtures(t *testing.T) []repoFixture {
	fixtures := []repoFixture{
		{
			Name: "FileRepository",
			Setup: func(t *testing.T) (repository.Repository, func()) {
				tmpDir, err := os.MkdirTemp("", "registrar-repo-test-*")
				if err != nil {
					t.Fatalf("failed to create temp dir: %v", err)
				}
				repo, err := repository.NewFileRepository(tmpDir)
				if err != nil {
					os.RemoveAll(tmpDir)
					t.Fatalf("failed to create file repo: %v", err)
				}
				return repo, func() { os.RemoveAll(tmpDir) }
			},
		},
	}

	// Local PostgreSQL fixture if available
	host := os.Getenv("REGISTRAR_TEST_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	if host == "127.0.0.1" || host == "localhost" {
		cfg := db.Config{
			Host:            host,
			Port:            54329,
			Name:            "test_registrar",
			User:            "registrar_owner",
			Password:        "testpass",
			SSLMode:         "disable",
			AllowDisableSSL: true,
			AllowOwner:      true,
			MaxConns:        5,
			MinConns:        1,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if sqlDB, err := db.OpenSQLDB(cfg); err == nil {
			if err := sqlDB.PingContext(ctx); err == nil {
				_ = db.RunMigrations(ctx, sqlDB)
				sqlDB.Close()

				fixtures = append(fixtures, repoFixture{
					Name: "PostgresRepository",
					Setup: func(t *testing.T) (repository.Repository, func()) {
						setupCtx, setupCancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer setupCancel()

						pool, err := db.Connect(setupCtx, cfg)
						if err != nil {
							t.Fatalf("connecting to test postgres: %v", err)
						}
						// Clean tables for isolated test run
						// The user triggers of the audit log are set aside for the clean-up: the role
						// script adds one that refuses TRUNCATE, and a clean-up that fails without a
						// word leaves the rows of other tests behind.
						if _, err := pool.Exec(setupCtx, "ALTER TABLE audit_log DISABLE TRIGGER USER; TRUNCATE wrp_entities, wrp_versions, registration_requests, certificates, encrypted_keys, wrprc_tokens, audit_log, attachments, outbox, sessions, user_identities, users CASCADE; ALTER TABLE audit_log ENABLE TRIGGER USER;"); err != nil {
							t.Fatalf("emptying the test tables: %v", err)
						}
						repo := repository.NewPostgresRepository(pool)
						return repo, func() {
							pool.Close()
						}
					},
				})
			} else {
				sqlDB.Close()
			}
		}
	}

	return fixtures
}

func TestRepository_WRP_CRUD(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			wrp := &model.WalletRelyingParty{
				Identifier:  "FR-SIREN-000000018",
				LegalName:   "Acme Bank",
				Country:     "FR",
				Status:      model.WRPStatusRegistered,
				RegistryURI: "http://localhost:8080/wrp/FR-SIREN-000000018",
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-acme-onboarding",
						ServiceTradeName:  "Acme Onboarding",
						Entitlements:      []string{"Service_Provider"},
						Status:            "ACTIVE",
					},
				},
				RegisteredAt: time.Now().UTC(),
				UpdatedAt:    time.Now().UTC(),
			}

			// 1. Save
			if err := repo.SaveWRP(wrp); err != nil {
				t.Fatalf("SaveWRP failed: %v", err)
			}

			// 2. Get
			fetched, err := repo.GetWRP(wrp.Identifier)
			if err != nil {
				t.Fatalf("GetWRP failed: %v", err)
			}
			if fetched.LegalName != wrp.LegalName {
				t.Errorf("GetWRP legalName = %q, want %q", fetched.LegalName, wrp.LegalName)
			}

			// 3. List & Filter
			res, nextCursor, err := repo.ListWRPs(repository.WRPFilter{
				Status: model.WRPStatusRegistered,
				Limit:  10,
			})
			if err != nil {
				t.Fatalf("ListWRPs failed: %v", err)
			}
			if len(res) != 1 {
				t.Errorf("ListWRPs expected 1 result, got %d", len(res))
			}
			if nextCursor != "" {
				t.Errorf("expected empty nextCursor, got %s", nextCursor)
			}
		})
	}
}

func TestRepository_Article10_VersionArchivingAndNoDeletion(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			wrpID := "FR-SIREN-000000018"
			wrp := &model.WalletRelyingParty{
				Identifier:  wrpID,
				LegalName:   "Acme Bank V1",
				Country:     "FR",
				Status:      model.WRPStatusRegistered,
				RegistryURI: "http://localhost:8080/wrp/" + wrpID,
				Version:     1,
			}

			// 1. Initial save version 1
			if err := repo.SaveWRP(wrp); err != nil {
				t.Fatalf("initial SaveWRP failed: %v", err)
			}

			// 2. Update to version 2
			wrp.LegalName = "Acme Bank V2 Renamed"
			if err := repo.SaveWRP(wrp); err != nil {
				t.Fatalf("update SaveWRP failed: %v", err)
			}

			// Verify current version is 2
			current, err := repo.GetWRP(wrpID)
			if err != nil {
				t.Fatalf("GetWRP failed: %v", err)
			}
			if current.Version != 2 || current.LegalName != "Acme Bank V2 Renamed" {
				t.Errorf("expected version 2 with renamed title, got version %d, name %q", current.Version, current.LegalName)
			}

			// Verify archived version 1 is retrievable via GetWRPVersion
			v1, err := repo.GetWRPVersion(wrpID, 1)
			if err != nil {
				t.Fatalf("GetWRPVersion(1) failed: %v", err)
			}
			if v1.LegalName != "Acme Bank V1" {
				t.Errorf("GetWRPVersion(1) legalName = %q, want 'Acme Bank V1'", v1.LegalName)
			}

			// List versions
			versions, err := repo.ListWRPVersions(wrpID)
			if err != nil {
				t.Fatalf("ListWRPVersions failed: %v", err)
			}
			if len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
				t.Errorf("ListWRPVersions expected [1, 2], got %v", versions)
			}

			// 3. Status change to cancelled: No physical deletion
			current.Status = model.WRPStatusCancelled
			if err := repo.SaveWRP(current); err != nil {
				t.Fatalf("cancellation SaveWRP failed: %v", err)
			}

			canc, err := repo.GetWRP(wrpID)
			if err != nil {
				t.Fatalf("GetWRP after cancellation failed: %v", err)
			}
			if canc.Status != model.WRPStatusCancelled {
				t.Errorf("expected cancelled status, got %s", canc.Status)
			}
		})
	}
}

func TestRepository_Request_Lifecycle(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			now := time.Now().UTC()
			due := now.Add(14 * 24 * time.Hour)
			req := &model.Request{
				RequestID:     "REQ-2026-0001",
				WRPIdentifier: "FR-SIREN-000000018",
				Type:          model.ReqTypeUpdateIdentity,
				Status:        model.ReqStatusUnderReview,
				SubmittedBy:   "alice",
				SubmittedAt:   &now,
				ResponseDueAt: &due,
				Evidence: []model.EvidenceEntry{
					{Kind: "power_of_attorney", Ref: "Mandat 2026-01"},
				},
				CreatedAt: now,
				UpdatedAt: now,
			}

			if err := repo.SaveRequest(req); err != nil {
				t.Fatalf("SaveRequest failed: %v", err)
			}

			fetched, err := repo.GetRequest(req.RequestID)
			if err != nil {
				t.Fatalf("GetRequest failed: %v", err)
			}
			if fetched.Status != model.ReqStatusUnderReview {
				t.Errorf("expected status UNDER_REVIEW, got %s", fetched.Status)
			}
			if len(fetched.Evidence) != 1 || fetched.Evidence[0].Kind != "power_of_attorney" {
				t.Errorf("expected evidence in fetched request")
			}

			// List requests
			list, total, err := repo.ListRequests(repository.RequestFilter{
				WRPIdentifier: "FR-SIREN-000000018",
			})
			if err != nil {
				t.Fatalf("ListRequests failed: %v", err)
			}
			if total != 1 || len(list) != 1 {
				t.Errorf("expected 1 request, got total=%d len=%d", total, len(list))
			}
		})
	}
}

func TestRepository_Certificates_And_KeyPurge(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			wrpID := "FR-SIREN-000000018"
			serial := "01020304"
			certPEM := []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----")
			chainPEM := []byte("-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----")
			encKey := []byte("encrypted-private-key-payload")

			// Save WRPAC
			if err := repo.SaveWRPACCert(wrpID, serial, certPEM, chainPEM); err != nil {
				t.Fatalf("SaveWRPACCert failed: %v", err)
			}

			gotCert, err := repo.GetWRPACCert(wrpID, serial)
			if err != nil {
				t.Fatalf("GetWRPACCert failed: %v", err)
			}
			if string(gotCert) != string(certPEM) {
				t.Errorf("cert content mismatch")
			}

			// Save and retrieve encrypted key
			if err := repo.SaveWRPACKeyEnc(wrpID, serial, encKey); err != nil {
				t.Fatalf("SaveWRPACKeyEnc failed: %v", err)
			}

			gotKey, err := repo.GetWRPACKeyEnc(wrpID, serial)
			if err != nil {
				t.Fatalf("GetWRPACKeyEnc failed: %v", err)
			}
			if string(gotKey) != string(encKey) {
				t.Errorf("enc key content mismatch")
			}

			// Delete key (sole physical purge allowed: after download or 7 days)
			if err := repo.DeleteWRPACKeyEnc(wrpID, serial); err != nil {
				t.Fatalf("DeleteWRPACKeyEnc failed: %v", err)
			}

			_, err = repo.GetWRPACKeyEnc(wrpID, serial)
			if err == nil {
				t.Errorf("expected error after deleting encrypted key, got nil")
			}

			// Verify certificate remains intact after key purge!
			gotCertAfterPurge, err := repo.GetWRPACCert(wrpID, serial)
			if err != nil || string(gotCertAfterPurge) != string(certPEM) {
				t.Errorf("certificate must remain preserved after key purge (Article 10)")
			}
		})
	}
}

func TestRepository_Audit(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			entry := &model.AuditEntry{
				Timestamp:  time.Now().UTC(),
				Actor:      "alice",
				Role:       "declarant",
				Action:     "WRP_CREATE_DRAFT",
				TargetType: "REQUEST",
				TargetID:   "REQ-2026-0001",
			}

			if err := repo.LogAudit(entry); err != nil {
				t.Fatalf("LogAudit failed: %v", err)
			}

			logs, err := repo.ListAudit(repository.AuditFilter{Actor: "alice"})
			if err != nil {
				t.Fatalf("ListAudit failed: %v", err)
			}
			if len(logs) != 1 {
				t.Errorf("expected 1 audit log, got %d", len(logs))
			}
		})
	}
}

// File-specific test verifying exact disk file layout for FileRepository
func TestFileRepository_SpecificDiskFiles(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-repo-disk-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	repo, err := repository.NewFileRepository(tmpDir)
	if err != nil {
		t.Fatal(err)
	}

	wrpID := "FR-SIREN-123456789"
	wrp := &model.WalletRelyingParty{
		Identifier:  wrpID,
		LegalName:   "File Entity",
		Country:     "FR",
		Status:      model.WRPStatusRegistered,
		RegistryURI: "http://localhost:8080/wrp/" + wrpID,
		Version:     1,
	}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}

	filePath := filepath.Join(tmpDir, "wrp", wrpID+".json")
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		t.Fatalf("expected WRP file on disk at %s", filePath)
	}
}

// A write based on a version older than the stored one is refused: another change was saved
// in between and would be lost.
func TestFileRepository_SaveWRP_RefusesAStaleVersion(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Acme", Country: "FR", Status: model.WRPStatusRegistered}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}
	first, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	second := *first
	if err := repo.SaveWRP(&second); err != nil { // another writer saves from the same version
		t.Fatal(err)
	}
	stale := *first
	stale.LegalName = "Lost update"
	if err := repo.SaveWRP(&stale); !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected repository.ErrConflict for a stale version, got %v", err)
	}
	if got, _ := repo.GetWRP(wrp.Identifier); got.LegalName != "Acme" {
		t.Errorf("the stale write changed the record: %q", got.LegalName)
	}
}

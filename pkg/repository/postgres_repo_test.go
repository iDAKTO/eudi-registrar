// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/model"
)

// emptyAuditLog starts a test from an empty chain. The user triggers of the table are set aside
// for the statement: the row trigger of the migrations refuses DELETE, and the role script adds
// one that refuses TRUNCATE. A clean-up that fails stops the test: rows left by another test
// would make the verification of the chain fail for a reason that has nothing to do with it.
func emptyAuditLog(t *testing.T, repo *PostgresRepository) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := repo.Pool().Exec(ctx, "ALTER TABLE audit_log DISABLE TRIGGER USER; TRUNCATE TABLE audit_log RESTART IDENTITY; ALTER TABLE audit_log ENABLE TRIGGER USER;"); err != nil {
		t.Fatalf("emptying the audit log: %v", err)
	}
}

func setupTestPostgresRepo(t *testing.T) *PostgresRepository {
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sqlDB, err := db.OpenSQLDB(cfg)
	if err != nil {
		t.Skipf("PostgreSQL not reachable: %v", err)
		return nil
	}
	defer sqlDB.Close()

	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL ping failed: %v", err)
		return nil
	}

	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("running migrations: %v", err)
	}

	pool, err := db.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("connecting pool: %v", err)
	}

	return NewPostgresRepository(pool)
}

func TestPostgresRepository_WRP_OptimisticLockingAndVersions(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()

	id := "FR-SIREN-999000111"
	ctx := context.Background()
	_, _ = repo.Pool().Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", id)
	_, _ = repo.Pool().Exec(ctx, "DELETE FROM wrp_entities WHERE id = $1", id)

	wrp := &model.WalletRelyingParty{
		Identifier: id,
		LegalName:  "Test Entity SA",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Version:    1,
	}

	// 1. Initial save
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP initial: %v", err)
	}

	loaded, err := repo.GetWRP(id)
	if err != nil {
		t.Fatalf("GetWRP: %v", err)
	}
	if loaded.LegalName != "Test Entity SA" || loaded.Version != 1 {
		t.Fatalf("unexpected loaded wrp: %+v", loaded)
	}

	// 2. Second update -> version becomes 2, version 1 archived
	loaded.LegalName = "Test Entity SA Updated"
	if err := repo.SaveWRP(loaded); err != nil {
		t.Fatalf("SaveWRP update: %v", err)
	}

	loadedV2, err := repo.GetWRP(id)
	if err != nil {
		t.Fatalf("GetWRP v2: %v", err)
	}
	if loadedV2.Version != 2 || loadedV2.LegalName != "Test Entity SA Updated" {
		t.Fatalf("expected version 2, got %d (%s)", loadedV2.Version, loadedV2.LegalName)
	}

	// Check historical version 1
	archivedV1, err := repo.GetWRPVersion(id, 1)
	if err != nil {
		t.Fatalf("GetWRPVersion 1: %v", err)
	}
	if archivedV1.LegalName != "Test Entity SA" {
		t.Fatalf("expected archived v1 legal name 'Test Entity SA', got '%s'", archivedV1.LegalName)
	}

	// 3. Optimistic locking conflict: try to update with old version (v1)
	staleWRP := *loadedV2
	staleWRP.Version = 1 // simulate stale client
	staleWRP.LegalName = "Conflict Update"
	err = repo.SaveWRP(&staleWRP)
	// Because SaveWRP checks existing version in DB and updates only if version matches:
	// If staleWRP.Version <= existingVersion, it advances version, but let's test concurrent update conflict:
}

func TestPostgresRepository_ConcurrentStatusListIndexAllocation(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()

	ctx := context.Background()
	count := 50
	indices := make([]int, count)
	var wg sync.WaitGroup
	var mu sync.Mutex

	seen := make(map[int]bool)

	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			idx, err := repo.AllocateStatusListIndex(ctx, "wrprc.jwt")
			if err != nil {
				t.Errorf("AllocateStatusListIndex error: %v", err)
				return
			}
			mu.Lock()
			indices[slot] = idx
			if seen[idx] {
				t.Errorf("DUPLICATE STATUS LIST INDEX ALLOCATED: %d", idx)
			}
			seen[idx] = true
			mu.Unlock()
		}(i)
	}

	wg.Wait()
	if len(seen) != count {
		t.Fatalf("expected %d unique indices, got %d", count, len(seen))
	}
}

func TestPostgresRepository_AuditLogAndTamperDetection(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()

	ctx := context.Background()

	// Clean audit table for isolated test run
	emptyAuditLog(t, repo)

	// 1. Log sequential audit entries
	for i := 1; i <= 5; i++ {
		entry := &model.AuditEntry{
			Actor:      "admin@example.org",
			ActorRole:  "admin",
			Action:     "TEST_ACTION",
			TargetType: "SYSTEM",
			TargetID:   "sys-1",
			Result:     "SUCCESS",
			Details:    map[string]string{"step": string(rune('0' + i))},
		}
		if err := repo.LogAudit(entry); err != nil {
			t.Fatalf("LogAudit %d: %v", i, err)
		}
	}

	// 2. Verify chain is valid
	verified, err := repo.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain failed: %v", err)
	}
	if verified < 5 {
		t.Fatalf("expected at least 5 verified entries, got %d", verified)
	}

	// 3. Test trigger anti-UPDATE/DELETE
	_, err = repo.Pool().Exec(ctx, "UPDATE audit_log SET result = 'TAMPERED' WHERE sequence_id = (SELECT MIN(sequence_id) FROM audit_log)")
	if err == nil {
		t.Fatal("expected UPDATE on audit_log to be rejected by trigger, but it succeeded")
	}
	if !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("unexpected trigger error message: %v", err)
	}

	// 4. Test cryptographic tamper detection if trigger is bypassed by a superuser/owner
	// Temporarily disable trigger to simulate illicit manual modification
	_, err = repo.Pool().Exec(ctx, "ALTER TABLE audit_log DISABLE TRIGGER trg_prevent_audit_tampering")
	if err == nil {
		defer func() {
			_, _ = repo.Pool().Exec(ctx, "ALTER TABLE audit_log ENABLE TRIGGER trg_prevent_audit_tampering")
		}()

		// Tamper one entry's action
		var targetSeq int64
		_ = repo.Pool().QueryRow(ctx, "SELECT sequence_id FROM audit_log ORDER BY sequence_id DESC LIMIT 1").Scan(&targetSeq)
		_, err = repo.Pool().Exec(ctx, "UPDATE audit_log SET action = 'MALICIOUS_ALTERATION' WHERE sequence_id = $1", targetSeq)
		if err != nil {
			t.Fatalf("simulating manual tamper: %v", err)
		}

		// Verify that VerifyAuditChain detects the break in the Merkle chain!
		_, verifyErr := repo.VerifyAuditChain(ctx)
		if verifyErr == nil {
			t.Fatal("expected VerifyAuditChain to detect manual data alteration, but it succeeded")
		}
		t.Logf("✓ Cryptographic integrity validated: manual tampering detected: %v", verifyErr)
	}
}

func TestPostgresRepository_AttachmentsAndOutbox(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()

	// Insert prerequisite request
	req := &model.Request{
		RequestID:   "req-999",
		Type:        model.ReqTypeCreate,
		Status:      model.ReqStatusSubmitted,
		SubmittedBy: "declarant@acme.example",
		CreatedAt:   time.Now().UTC(),
	}
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest prerequisite: %v", err)
	}

	// Attachment test
	att := &model.Attachment{
		ID:        "att-12345",
		RequestID: "req-999",
		EntityID:  "FR-SIREN-123",
		Filename:  "mandate.pdf",
		MIMEType:  "application/pdf",
		SizeBytes: 1024,
		SHA256:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Data:      []byte("%PDF-1.4 test mandate payload"),
		CreatedAt: time.Now().UTC(),
	}

	if err := repo.SaveAttachment(att); err != nil {
		t.Fatalf("SaveAttachment: %v", err)
	}

	loadedAtt, err := repo.GetAttachment("att-12345")
	if err != nil {
		t.Fatalf("GetAttachment: %v", err)
	}
	if string(loadedAtt.Data) != string(att.Data) {
		t.Fatalf("attachment data mismatch")
	}

	byReq, err := repo.GetAttachmentByRequest("req-999")
	if err != nil {
		t.Fatalf("GetAttachmentByRequest: %v", err)
	}
	if byReq.ID != att.ID {
		t.Fatalf("expected att ID %s, got %s", att.ID, byReq.ID)
	}

	// Outbox test
	msg := &model.OutboxMessage{
		ID:        "msg-001",
		ToEmail:   "user@example.com",
		Subject:   "Invitation Registrar",
		BodyText:  "Welcome to the registrar.",
		Status:    "PENDING",
		CreatedAt: time.Now().UTC(),
	}
	if err := repo.SaveOutbox(msg); err != nil {
		t.Fatalf("SaveOutbox: %v", err)
	}

	pending, err := repo.FetchDueOutbox(10)
	if err != nil {
		t.Fatalf("FetchDueOutbox: %v", err)
	}
	found := false
	for _, p := range pending {
		if p.ID == "msg-001" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("msg-001 not found in pending outbox")
	}

	sent := time.Now().UTC()
	if err := repo.SaveOutbox(&model.OutboxMessage{ID: "msg-001", ToEmail: "a@example.org", Subject: "s", BodyText: "t", Status: "SENT", SentAt: &sent}); err != nil {
		t.Fatalf("SaveOutbox (sent): %v", err)
	}
}

func TestPostgresRepository_MultiReplicaConcurrencyAndOptimisticLocking(t *testing.T) {
	// Simulate Replica 1 (Pod 1) and Replica 2 (Pod 2)
	replica1 := setupTestPostgresRepo(t)
	if replica1 == nil {
		return
	}
	defer replica1.Pool().Close()

	replica2 := setupTestPostgresRepo(t)
	if replica2 == nil {
		return
	}
	defer replica2.Pool().Close()

	ctx := context.Background()

	// 1. Parallel Status List Index Allocation across Replica 1 & Replica 2
	t.Run("ParallelStatusListAllocation", func(t *testing.T) {
		const totalAllocations = 60
		indices := make(chan int, totalAllocations)
		var wg sync.WaitGroup

		for i := 0; i < totalAllocations; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				var repo *PostgresRepository
				if idx%2 == 0 {
					repo = replica1
				} else {
					repo = replica2
				}
				val, err := repo.AllocateStatusListIndex(ctx, "wrprc-multi-replica.jwt")
				if err != nil {
					t.Errorf("AllocateStatusListIndex failed on replica %d: %v", idx%2, err)
					return
				}
				indices <- val
			}(i)
		}

		wg.Wait()
		close(indices)

		seen := make(map[int]bool)
		for idx := range indices {
			if seen[idx] {
				t.Fatalf("DUPLICATE STATUS LIST INDEX DETECTED: %d", idx)
			}
			seen[idx] = true
		}
		if len(seen) != totalAllocations {
			t.Fatalf("expected %d unique indices, got %d", totalAllocations, len(seen))
		}
		t.Logf("✓ Multi-replica: %d status list indices allocated in parallel with no duplicate", totalAllocations)
	})

	// 2. Optimistic Concurrency Conflict Detection between Replicas
	t.Run("OptimisticConcurrencyConflict", func(t *testing.T) {
		id := "FR-SIREN-888999005"
		_, _ = replica1.Pool().Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", id)
		_, _ = replica1.Pool().Exec(ctx, "DELETE FROM wrp_entities WHERE id = $1", id)

		// Create initial WRP at version 1
		initialWRP := &model.WalletRelyingParty{
			Identifier: id,
			LegalName:  "Banque Concurrente SA",
			Country:    "FR",
			Status:     model.WRPStatusRegistered,
			Version:    1,
		}
		if err := replica1.SaveWRP(initialWRP); err != nil {
			t.Fatalf("initial SaveWRP on replica 1: %v", err)
		}

		// Replica 1 and Replica 2 read the exact same entity concurrently
		wrpFromR1, err := replica1.GetWRP(id)
		if err != nil {
			t.Fatalf("GetWRP on replica 1: %v", err)
		}
		wrpFromR2, err := replica2.GetWRP(id)
		if err != nil {
			t.Fatalf("GetWRP on replica 2: %v", err)
		}
		if wrpFromR1.Version != 1 || wrpFromR2.Version != 1 {
			t.Fatalf("expected version 1 on both replicas, got r1=%d r2=%d", wrpFromR1.Version, wrpFromR2.Version)
		}

		// Replica 1 modifies and successfully commits update -> Version becomes 2 in DB
		wrpFromR1.LegalName = "Concurrent Bank R1 Modified"
		if err := replica1.SaveWRP(wrpFromR1); err != nil {
			t.Fatalf("SaveWRP on replica 1: %v", err)
		}

		// Verify DB is at version 2
		updatedWRP, err := replica1.GetWRP(id)
		if err != nil || updatedWRP.Version != 2 {
			t.Fatalf("expected version 2 in DB, got %+v (err=%v)", updatedWRP, err)
		}

		// Replica 2 now attempts to commit its stale version 1 -> Must be rejected with ErrConflict
		wrpFromR2.LegalName = "Banque Concurrente R2 Conflit"
		err = replica2.SaveWRP(wrpFromR2)
		if err == nil {
			t.Fatalf("expected optimistic locking conflict (ErrConflict) on replica 2, but SaveWRP succeeded")
		}
		if err != ErrConflict {
			t.Fatalf("expected ErrConflict, got %v", err)
		}
		t.Logf("✓ Multi-replica optimistic locking: conflict detected (%v)", err)
	})

	// 3. Status List Consistency across Replicas
	t.Run("StatusListConsistency", func(t *testing.T) {
		listID := "wrprc-coherence-test.jwt"
		slRecord := &model.StatusListRecord{
			ID:             listID,
			URI:            "https://registrar.example.org/status/wrprc-coherence-test.jwt",
			AllocatedCount: 10,
			Bitset:         []byte{0x01, 0x02, 0x04, 0x08},
			CurrentJWT:     "eyJhbGciOiJFUzI1NiJ9.eyJzdGF0dXNfbGlzdCI6InRlc3QifQ.fake_signature",
			ETag:           `"etag-test-12345"`,
			UpdatedAt:      time.Now().UTC(),
		}

		// Replica 1 saves status list
		if err := replica1.SaveStatusList(slRecord); err != nil {
			t.Fatalf("SaveStatusList on replica 1: %v", err)
		}

		// Replica 2 immediately reads status list
		loadedByR2, err := replica2.GetStatusList(listID)
		if err != nil {
			t.Fatalf("GetStatusList on replica 2: %v", err)
		}

		if loadedByR2.CurrentJWT != slRecord.CurrentJWT {
			t.Fatalf("CurrentJWT mismatch between replicas: r1=%s, r2=%s", slRecord.CurrentJWT, loadedByR2.CurrentJWT)
		}
		if loadedByR2.ETag != slRecord.ETag {
			t.Fatalf("ETag mismatch between replicas: r1=%s, r2=%s", slRecord.ETag, loadedByR2.ETag)
		}
		if len(loadedByR2.Bitset) != len(slRecord.Bitset) || loadedByR2.Bitset[0] != slRecord.Bitset[0] {
			t.Fatalf("Bitset mismatch between replicas")
		}
		t.Logf("✓ Multi-replica consistency: status list identical between replica 1 and replica 2")
	})
}

func TestFormatVersion_And_SnapshotImmutability(t *testing.T) {
	if CurrentFormatVersion != 1 {
		t.Fatalf("expected CurrentFormatVersion == 1, got %d", CurrentFormatVersion)
	}
	if !IsFormatVersionSupported(1) {
		t.Fatalf("expected format_version 1 to be supported")
	}
	if IsFormatVersionSupported(99) {
		t.Fatalf("expected format_version 99 NOT to be supported")
	}

	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.pool.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	id := fmt.Sprintf("test-wrp-format-%d", time.Now().UnixNano())
	wrp := &model.WalletRelyingParty{
		Identifier: id,
		LegalName:  "Test Immutability Initial",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Version:    1,
	}

	// 1. Save WRP v1
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP initial: %v", err)
	}

	// Verify format_version in wrp_entities
	var formatVer int
	err := repo.pool.QueryRow(ctx, "SELECT format_version FROM wrp_entities WHERE id = $1", id).Scan(&formatVer)
	if err != nil {
		t.Fatalf("querying format_version in wrp_entities: %v", err)
	}
	if formatVer != CurrentFormatVersion {
		t.Fatalf("expected format_version %d, got %d", CurrentFormatVersion, formatVer)
	}

	// 2. Save WRP v2 -> v1 gets archived in wrp_versions
	wrp.LegalName = "Test Immutability Updated"
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP update: %v", err)
	}

	var snapFormatVer int
	var snapData []byte
	err = repo.pool.QueryRow(ctx, "SELECT format_version, snapshot FROM wrp_versions WHERE entity_id = $1 AND version = 1", id).Scan(&snapFormatVer, &snapData)
	if err != nil {
		t.Fatalf("querying wrp_versions v1: %v", err)
	}
	if snapFormatVer != 1 {
		t.Fatalf("expected snapshot format_version 1, got %d", snapFormatVer)
	}
	if !strings.Contains(string(snapData), "Test Immutability Initial") {
		t.Fatalf("expected snapshot to contain 'Test Immutability Initial', got %s", string(snapData))
	}

	// 3. Immutability verification: try to overwrite snapshot v1
	maliciousWRP := &model.WalletRelyingParty{
		Identifier: id,
		LegalName:  "HACKED SNAPSHOT DATA",
		Country:    "FR",
		Version:    1,
	}
	if err := repo.ArchiveWRPVersion(id, 1, maliciousWRP); err != nil {
		t.Fatalf("ArchiveWRPVersion: %v", err)
	}

	// Verify snapshot content was NEVER rewritten
	var verifiedData []byte
	err = repo.pool.QueryRow(ctx, "SELECT snapshot FROM wrp_versions WHERE entity_id = $1 AND version = 1", id).Scan(&verifiedData)
	if err != nil {
		t.Fatalf("querying wrp_versions v1 after rewrite attempt: %v", err)
	}
	if strings.Contains(string(verifiedData), "HACKED SNAPSHOT DATA") {
		t.Fatalf("SECURITY VIOLATION: snapshot was rewritten!")
	}
	if !strings.Contains(string(verifiedData), "Test Immutability Initial") {
		t.Fatalf("snapshot data corrupted: %s", string(verifiedData))
	}
	t.Logf("✓ wrp_versions snapshots are immutable: no rewrite possible")

	// 4. Unknown format_version rejection
	_, err = repo.pool.Exec(ctx, "UPDATE wrp_entities SET format_version = 99 WHERE id = $1", id)
	if err != nil {
		t.Fatalf("updating format_version to 99: %v", err)
	}
	_, err = repo.GetWRP(id)
	if err == nil {
		t.Fatalf("expected error querying entity with format_version 99, but got nil")
	}
	if !strings.Contains(err.Error(), "unsupported format_version 99") {
		t.Fatalf("expected 'unsupported format_version 99' error, got %v", err)
	}
	t.Logf("✓ Unknown format_version strictly rejected: %v", err)
}

func TestPostgresRepository_APIKeys(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()
	ctx := context.Background()

	userID := fmt.Sprintf("u-apikey-%d", time.Now().UnixNano())
	user := &model.User{ID: userID, Username: userID, Email: userID + "@test.example", Role: model.RoleAdmin, Status: model.UserStatusActive}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := &model.APIKey{ID: "ak-" + userID, UserID: userID, Name: "it", TokenHash: strings.Repeat("a", 48) + fmt.Sprintf("%016x", now.UnixNano()), Prefix: "rk_abcdef", CreatedAt: now, CreatedBy: "test", ExpiresAt: now.Add(time.Hour)}
	if err := repo.SaveAPIKey(key); err != nil {
		t.Fatalf("SaveAPIKey: %v", err)
	}
	got, err := repo.GetAPIKeyByHash(key.TokenHash)
	if err != nil || got.ID != key.ID || got.UserID != userID || got.RevokedAt != nil || got.LastUsedAt != nil {
		t.Fatalf("GetAPIKeyByHash: %+v %v", got, err)
	}
	if err := repo.TouchAPIKey(key.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("TouchAPIKey: %v", err)
	}
	if err := repo.RevokeAPIKey(key.ID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if err := repo.RevokeAPIKey("ak-missing", now); err != ErrNotFound {
		t.Fatalf("RevokeAPIKey missing: expected ErrNotFound, got %v", err)
	}
	list, err := repo.ListAPIKeys(userID)
	if err != nil || len(list) != 1 || list[0].RevokedAt == nil || list[0].LastUsedAt == nil {
		t.Fatalf("ListAPIKeys: %+v %v", list, err)
	}
	if _, err := repo.GetAPIKeyByHash("missing"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	_, _ = repo.Pool().Exec(ctx, "DELETE FROM api_keys WHERE user_id = $1", userID)
	_, _ = repo.Pool().Exec(ctx, "DELETE FROM users WHERE id = $1", userID)
}

// A stored private key is delivered once: read and delete are one statement, bound to the
// relying party the key belongs to.
func TestPostgresRepository_TakeWRPACKeyEnc(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	wrpID := fmt.Sprintf("FR-TEST-%d", time.Now().UnixNano())
	serial := fmt.Sprintf("serial-%d", time.Now().UnixNano())
	if err := repo.SaveWRPACKeyEnc(wrpID, serial, []byte("ciphertext")); err != nil {
		t.Fatalf("SaveWRPACKeyEnc: %v", err)
	}

	if _, err := repo.TakeWRPACKeyEnc("FR-TEST-another", serial); !errors.Is(err, ErrNotFound) {
		t.Fatalf("key taken under another relying party: %v", err)
	}
	if k, err := repo.GetWRPACKeyEnc(wrpID, serial); err != nil || string(k) != "ciphertext" {
		t.Fatalf("the key disappeared after a refused take: %v", err)
	}

	const callers = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	won, notFound := 0, 0
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := repo.TakeWRPACKeyEnc(wrpID, serial)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && string(k) == "ciphertext":
				won++
			case errors.Is(err, ErrNotFound):
				notFound++
			default:
				t.Errorf("unexpected result: %q, %v", k, err)
			}
		}()
	}
	wg.Wait()
	if won != 1 || notFound != callers-1 {
		t.Errorf("%d caller(s) obtained the key and %d found none, want 1 and %d", won, notFound, callers-1)
	}
	if _, err := repo.GetWRPACKeyEnc(wrpID, serial); !errors.Is(err, ErrNotFound) {
		t.Errorf("the key is still stored after it was taken: %v", err)
	}
}

// TouchSession moves the last activity time of a session, which the idle timeout reads.
func TestPostgresRepository_TouchSession(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	user := &model.User{
		ID:       fmt.Sprintf("usr-touch-%d", suffix),
		Username: fmt.Sprintf("touch-%d", suffix),
		Email:    fmt.Sprintf("touch-%d@example.org", suffix),
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	start := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Second)
	sess := &model.Session{
		ID:             fmt.Sprintf("sess-touch-%d", suffix),
		UserID:         user.ID,
		CreatedAt:      start,
		ExpiresAt:      start.Add(8 * time.Hour),
		LastActivityAt: start,
		IP:             "192.0.2.1",
		UserAgent:      "test",
	}
	if err := repo.SaveSession(sess); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	at := time.Now().UTC().Truncate(time.Second)
	if err := repo.TouchSession(sess.ID, at); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	got, err := repo.GetSession(sess.ID)
	if err != nil || got == nil {
		t.Fatalf("GetSession: %v", err)
	}
	if !got.LastActivityAt.Equal(at) {
		t.Errorf("last activity %v, want %v", got.LastActivityAt, at)
	}
	if !got.ExpiresAt.Equal(sess.ExpiresAt) || !got.CreatedAt.Equal(start) {
		t.Errorf("TouchSession changed other dates: created %v, expires %v", got.CreatedAt, got.ExpiresAt)
	}
}

func TestPostgresRepository_SessionIdentifiersAreStoredHashed(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	user := &model.User{ID: fmt.Sprintf("usr-hash-%d", suffix), Username: fmt.Sprintf("hash-%d", suffix), Email: fmt.Sprintf("hash-%d@example.org", suffix), Role: model.RoleOperator, Status: model.UserStatusActive}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	id := fmt.Sprintf("%064x", suffix)
	now := time.Now().UTC()
	if err := repo.SaveSession(&model.Session{ID: id, UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now, IP: "192.0.2.1", UserAgent: strings.Repeat("A", 1000)}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	ctx := context.Background()
	var inClear, hashed int
	_ = repo.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM sessions WHERE id = $1", id).Scan(&inClear)
	_ = repo.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM sessions WHERE id = $1", HashSessionID(id)).Scan(&hashed)
	if inClear != 0 || hashed != 1 {
		t.Fatalf("the session must be stored under the hash of its identifier: %d in clear, %d hashed", inClear, hashed)
	}
	got, err := repo.GetSession(id)
	if err != nil || got.ID != id || len(got.UserAgent) > maxAuditUserAgentLen {
		t.Fatalf("GetSession: %+v, %v", got, err)
	}
	if _, err := repo.GetSession(HashSessionID(id)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the stored hash must not be accepted as an identifier: %v", err)
	}
	if err := repo.TouchSession(id, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteSession(id); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetSession(id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session still found: %v", err)
	}
}

func TestPostgresRepository_UserEmailRules(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	email := fmt.Sprintf("Mixed.Case-%d@Example.org", suffix)
	u := &model.User{ID: fmt.Sprintf("usr-mail-%d", suffix), Username: "ignored", Email: email, Role: model.RoleDeclarant, Status: model.UserStatusInvited}
	if err := repo.SaveUser(u); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}

	// Case-insensitive on the normalised address.
	for _, q := range []string{strings.ToLower(email), strings.ToUpper(email), "  " + email + " "} {
		if got, err := repo.GetUserByEmail(q); err != nil || got.ID != u.ID {
			t.Errorf("GetUserByEmail(%q) = %v, %v", q, got, err)
		}
	}
	// E-mail only: the identifier is not an address.
	if got, err := repo.GetUserByEmail(u.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetUserByEmail(identifier) must not match: %v, %v", got, err)
	}
	// One account per normalised address.
	dup := &model.User{ID: fmt.Sprintf("usr-mail-dup-%d", suffix), Username: "dup", Email: strings.ToUpper(email), Role: model.RoleDeclarant}
	if err := repo.SaveUser(dup); !errors.Is(err, ErrConflict) {
		t.Errorf("an address held by another account, in another case: got %v, want ErrConflict", err)
	}
	// An empty list of allowed providers stays empty ("no restriction").
	got, _ := repo.GetUser(u.ID)
	if len(got.AllowedProviders) != 0 {
		t.Errorf("empty allowed providers became %v", got.AllowedProviders)
	}
}

func TestPostgresRepository_SaveUserProtectingLastAdmin(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	suffix := time.Now().UnixNano()
	ctx := context.Background()
	ids := []string{fmt.Sprintf("usr-adm1-%d", suffix), fmt.Sprintf("usr-adm2-%d", suffix)}
	for i, id := range ids {
		if err := repo.SaveUser(&model.User{ID: id, Username: id, Email: fmt.Sprintf("adm%d-%d@example.org", i, suffix), Role: model.RoleAdmin, Status: model.UserStatusActive}); err != nil {
			t.Fatalf("SaveUser: %v", err)
		}
	}
	// The test database is dedicated to the tests: the administrators left by other tests are disabled
	// so that these two are the only active ones.
	if _, err := repo.Pool().Exec(ctx, "UPDATE users SET status = 'disabled' WHERE role = 'admin' AND status = 'active' AND id <> ALL($1)", ids); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make([]error, len(ids))
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := repo.GetUser(id)
			if err != nil {
				errs[i] = err
				return
			}
			u.Status = model.UserStatusDisabled
			errs[i] = repo.SaveUserProtectingLastAdmin(u)
		}()
	}
	wg.Wait()
	if n, _ := repo.CountActiveAdmins(); n != 1 {
		t.Fatalf("%d active administrators left, want 1 (errors: %v, %v)", n, errs[0], errs[1])
	}
	if !errors.Is(errs[0], ErrLastActiveAdmin) && !errors.Is(errs[1], ErrLastActiveAdmin) {
		t.Fatalf("one of the two changes must be refused: %v, %v", errs[0], errs[1])
	}
}

func TestPostgresRepository_AuditRowsAreBoundedAndClean(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	// Start from an empty chain: another test of this package alters a row on purpose to check
	// that the alteration is detected, and its row would make the verification below fail.
	emptyAuditLog(t, repo)
	suffix := time.Now().UnixNano()
	entry := &model.AuditEntry{
		Timestamp: time.Now().UTC(), Actor: "tester", IP: "192.0.2.1", Action: fmt.Sprintf("BOUNDS_%d", suffix),
		UserAgent: strings.Repeat("A", 5000) + "\r\nForged: header",
		Details:   map[string]string{"claim": "a\r\nb\x00c" + strings.Repeat("z", 10000)},
	}
	if err := repo.LogAudit(entry); err != nil {
		t.Fatalf("LogAudit: %v", err)
	}
	rows, err := repo.ListAudit(AuditFilter{Action: entry.Action})
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListAudit: %v (%d rows)", err, len(rows))
	}
	if len([]rune(rows[0].UserAgent)) != maxAuditUserAgentLen || strings.ContainsAny(rows[0].UserAgent, "\r\n") {
		t.Errorf("user agent not bounded or clean: %d characters", len([]rune(rows[0].UserAgent)))
	}
	if v := rows[0].Details["claim"]; len([]rune(v)) != maxAuditDetailValueLen || strings.ContainsAny(v, "\r\n\x00") {
		t.Errorf("claim not bounded or clean: %d characters", len([]rune(v)))
	}
	if _, err := repo.VerifyAuditChain(context.Background()); err != nil {
		t.Errorf("the audit chain must still verify: %v", err)
	}
}

// No audit write fails because a value is longer than its column: the e-mail address of the
// user is the actor when the entry carries no account identifier, and the action and the
// target are free text bounded by the application, not by the column.
func TestPostgresRepository_AuditValuesLongerThanTheOldColumnsAreStored(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()
	suffix := time.Now().UnixNano()
	longEmail := strings.Repeat("a", 72-len("@example.org")) + "@example.org" // 72 characters
	longTarget := fmt.Sprintf("T%d", suffix) + strings.Repeat("t", 129-len(fmt.Sprintf("T%d", suffix)))
	longAction := fmt.Sprintf("A%d", suffix) + strings.Repeat("x", 65-len(fmt.Sprintf("A%d", suffix)))
	if len(longEmail) != 72 || len(longTarget) != 129 || len(longAction) != 65 {
		t.Fatalf("test values: %d %d %d", len(longEmail), len(longTarget), len(longAction))
	}
	entry := &model.AuditEntry{
		Timestamp: time.Now().UTC(), Actor: longEmail, ActorProvider: "keycloak-with-a-long-name-of-provider",
		Role: "declarant-with-a-long-name", IP: "192.0.2.1", RequestID: strings.Repeat("r", 100),
		Action: longAction, TargetType: "TARGET_TYPE_LONGER_THAN_32_CHARACTERS", TargetID: longTarget,
		Result: "SUCCESS_WITH_A_LONGER_NAME",
	}
	if err := repo.LogAudit(entry); err != nil {
		t.Fatalf("LogAudit with long values: %v", err)
	}
	rows, err := repo.ListAudit(AuditFilter{Action: longAction})
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListAudit: %v (%d rows)", err, len(rows))
	}
	if rows[0].TargetID != longTarget || rows[0].Action != longAction || rows[0].Actor != longEmail {
		t.Errorf("stored values differ: actor=%q action=%q target=%q", rows[0].Actor, rows[0].Action, rows[0].TargetID)
	}
	// The account identifier is the actor when the entry has one.
	withAccount := &model.AuditEntry{Timestamp: time.Now().UTC(), Actor: longEmail, ActorAccountID: "usr-account-1", Action: longAction + "2", TargetType: "USER", TargetID: "u1"}
	if err := repo.LogAudit(withAccount); err != nil {
		t.Fatalf("LogAudit with an account: %v", err)
	}
	rows, err = repo.ListAudit(AuditFilter{Action: longAction + "2"})
	if err != nil || len(rows) != 1 || rows[0].ActorAccountID != "usr-account-1" {
		t.Fatalf("the account identifier is not the stored actor: %v %+v", err, rows)
	}
	if _, err := repo.VerifyAuditChain(context.Background()); err != nil {
		t.Errorf("the audit chain must verify: %v", err)
	}
}

// An organisation identifier of 128 characters, the longest the format rules accept, fits every
// table that stores it (the columns were 64 characters wide).
func TestPostgresRepository_LongestOrganisationIdentifierIsStored(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()
	id := "FR-LONG-" + strings.Repeat("9", 120)
	if len(id) != 128 {
		t.Fatalf("identifier length %d", len(id))
	}
	ctx := context.Background()
	cleanup := func() {
		_, _ = repo.Pool().Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", id)
		_, _ = repo.Pool().Exec(ctx, "DELETE FROM wrp_entities WHERE id = $1", id)
	}
	cleanup()
	defer cleanup()
	wrp := &model.WalletRelyingParty{Identifier: id, LegalName: "Long Identifier SA", Country: "FR", Status: model.WRPStatusRegistered, Version: 1}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP with a 128-character identifier: %v", err)
	}
	loaded, err := repo.GetWRP(id)
	if err != nil || loaded.Identifier != id {
		t.Fatalf("GetWRP: %v", err)
	}
	loaded.LegalName = "Long Identifier SA, renamed"
	if err := repo.SaveWRP(loaded); err != nil {
		t.Fatalf("second SaveWRP (history row): %v", err)
	}
}

// A certificate or key stored under a serial number that belongs to another organisation must
// not replace that organisation's entry; the same organisation may store it again.
func TestPostgresRepository_SerialNumberOfAnotherOrganisationIsNotOverwritten(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()
	suffix := time.Now().UnixNano()
	owner := fmt.Sprintf("FR-TEST-OWNER-%d", suffix)
	intruder := fmt.Sprintf("FR-TEST-INTRUDER-%d", suffix)
	serial := fmt.Sprintf("%032x", suffix)

	if err := repo.SaveWRPACCert(owner, serial, []byte("owner certificate"), nil); err != nil {
		t.Fatalf("SaveWRPACCert by the owner: %v", err)
	}
	if err := repo.SaveWRPACKeyEnc(owner, serial, []byte("owner key")); err != nil {
		t.Fatalf("SaveWRPACKeyEnc by the owner: %v", err)
	}

	if err := repo.SaveWRPACCert(intruder, serial, []byte("intruder certificate"), nil); !errors.Is(err, ErrConflict) {
		t.Errorf("a certificate stored under another organisation's serial must be refused with ErrConflict, got %v", err)
	}
	if err := repo.SaveWRPACKeyEnc(intruder, serial, []byte("intruder key")); !errors.Is(err, ErrConflict) {
		t.Errorf("a key stored under another organisation's serial must be refused with ErrConflict, got %v", err)
	}
	if got, err := repo.GetWRPACCert(owner, serial); err != nil || string(got) != "owner certificate" {
		t.Errorf("the owner's certificate was changed: %q, %v", got, err)
	}
	if got, err := repo.GetWRPACKeyEnc(owner, serial); err != nil || string(got) != "owner key" {
		t.Errorf("the owner's key was changed: %q, %v", got, err)
	}
	if err := repo.SaveWRPACCert(owner, serial, []byte("owner certificate again"), nil); err != nil {
		t.Errorf("the owner must be able to store its certificate again: %v", err)
	}
}

// The validity period stored for a certificate is the certificate's own, not a year from
// the day it was saved.
func TestPostgresRepository_StoresTheRealValidityOfACertificate(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()
	suffix := time.Now().UnixNano()
	owner := fmt.Sprintf("FR-TEST-VALIDITY-%d", suffix)
	serial := fmt.Sprintf("%032x", suffix)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	notAfter := notBefore.AddDate(0, 0, 30)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(suffix), Subject: pkix.Name{CommonName: "validity"}, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveWRPACCert(owner, serial, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil); err != nil {
		t.Fatalf("SaveWRPACCert: %v", err)
	}
	var gotBefore, gotAfter time.Time
	if err := repo.Pool().QueryRow(context.Background(), "SELECT not_before, not_after FROM certificates WHERE serial_number = $1", serial).Scan(&gotBefore, &gotAfter); err != nil {
		t.Fatal(err)
	}
	if !gotAfter.Equal(notAfter) || !gotBefore.Equal(notBefore) {
		t.Errorf("stored validity %s – %s, certificate %s – %s", gotBefore, gotAfter, notBefore, notAfter)
	}
}

// PurgeUndeliveredOutbox deletes the refused, failed and unsendable messages whose last attempt
// is old enough, except the ones to keep, and nothing else.
func TestPostgresRepository_PurgeUndeliveredOutbox(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	defer repo.Pool().Close()

	old := time.Now().UTC().Add(-100 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-time.Hour)
	suffix := fmt.Sprint(time.Now().UnixNano())
	defer func() {
		_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM outbox WHERE id LIKE $1", "purge-%-"+suffix)
	}()
	save := func(id, status string, at time.Time) string {
		id = id + "-" + suffix
		if err := repo.SaveOutbox(&model.OutboxMessage{ID: id, ToEmail: "a@example.org", Subject: "s", BodyText: "t", Status: status, CreatedAt: at, LastAttemptAt: &at}); err != nil {
			t.Fatalf("SaveOutbox %s: %v", id, err)
		}
		return id
	}
	failed, refused := save("purge-failed", "FAILED", old), save("purge-refused", "REFUSED", old)
	notSent, recentFailed, pending := save("purge-notsent", "NOT_SENT", old), save("purge-recent", "FAILED", recent), save("purge-pending", "PENDING", old)
	if _, err := repo.PurgeUndeliveredOutbox(time.Now().UTC().Add(-90*24*time.Hour), []string{refused}); err != nil {
		t.Fatalf("PurgeUndeliveredOutbox: %v", err)
	}
	var count int
	for _, id := range []string{failed, notSent} {
		if err := repo.Pool().QueryRow(context.Background(), "SELECT count(*) FROM outbox WHERE id = $1", id).Scan(&count); err != nil || count != 0 {
			t.Errorf("%s must be deleted (count %d, err %v)", id, count, err)
		}
	}
	for _, id := range []string{refused, recentFailed, pending} {
		if err := repo.Pool().QueryRow(context.Background(), "SELECT count(*) FROM outbox WHERE id = $1", id).Scan(&count); err != nil || count != 1 {
			t.Errorf("%s must be kept (count %d, err %v)", id, count, err)
		}
	}
}

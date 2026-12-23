// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
)

func TestIntegration_LocalPostgresSafeguardAndMigrations(t *testing.T) {
	// Guard: Ensure REGISTRAR_DB_HOST is localhost or 127.0.0.1
	host := os.Getenv("REGISTRAR_TEST_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}

	if host != "127.0.0.1" && host != "localhost" {
		t.Fatalf("SECURITY VIOLATION: Integration tests are strictly restricted to local host, got host=%s", host)
	}

	cfg := Config{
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Wait for DB readiness
	var sqlDB *sql.DB
	var lastErr error
	for i := 0; i < 15; i++ {
		db, err := OpenSQLDB(cfg)
		if err == nil {
			if pingErr := db.PingContext(ctx); pingErr == nil {
				sqlDB = db
				break
			} else {
				lastErr = pingErr
				db.Close()
			}
		} else {
			lastErr = err
		}
		time.Sleep(500 * time.Millisecond)
	}

	if sqlDB == nil {
		t.Skipf("Local PostgreSQL container not reachable on 127.0.0.1:54329 (%v), skipping integration test", lastErr)
		return
	}
	defer sqlDB.Close()

	// 1. Run migrations
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("RunMigrations failed: %v", err)
	}

	// 2. Check goose version
	ver, err := GetMigrationVersion(ctx, sqlDB)
	if err != nil {
		t.Fatalf("GetMigrationVersion failed: %v", err)
	}
	if ver < 1 {
		t.Fatalf("Expected migration version >= 1, got %d", ver)
	}

	// 3. Test RunCheck
	var buf bytes.Buffer
	res, err := RunCheck(ctx, cfg, &buf)
	if err != nil {
		t.Fatalf("RunCheck failed: %v", err)
	}
	if res.CurrentUser != "registrar_owner" {
		t.Fatalf("Expected current_user registrar_owner, got %s", res.CurrentUser)
	}
	if strings.Contains(buf.String(), "testpass") {
		t.Fatalf("RunCheck leaked password in output:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "CONNECTION SUCCEEDED") {
		t.Fatalf("RunCheck missing success status:\n%s", buf.String())
	}

	// 4. Test Role Guard: If AllowOwner=false, Connect or VerifyRole must refuse the owner role
	pool, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("Connect with AllowOwner=true failed: %v", err)
	}
	defer pool.Close()

	cfgWithoutOwner := cfg
	cfgWithoutOwner.AllowOwner = false
	if err := VerifyRole(ctx, pool, cfgWithoutOwner); err == nil {
		t.Fatal("VerifyRole with AllowOwner=false should have failed for the owner role, got nil")
	} else if !strings.Contains(err.Error(), "refusal to start: the application role owns the application tables or is a superuser") {
		t.Fatalf("Unexpected error from VerifyRole: %v", err)
	}
}

func TestIntegration_RegistrarApp_LeastPrivileges(t *testing.T) {
	host := os.Getenv("REGISTRAR_TEST_DB_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" && host != "localhost" {
		t.Fatalf("SECURITY VIOLATION: Integration tests restricted to local host, got host=%s", host)
	}

	ownerCfg := Config{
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

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ownerDB, err := OpenSQLDB(ownerCfg)
	if err != nil {
		t.Skipf("Local PostgreSQL not reachable on 127.0.0.1:54329, skipping: %v", err)
		return
	}
	defer ownerDB.Close()

	if err := ownerDB.PingContext(ctx); err != nil {
		t.Skipf("Local PostgreSQL ping failed, skipping: %v", err)
		return
	}

	// 1. Ensure migrations are up to version 2
	if err := RunMigrations(ctx, ownerDB); err != nil {
		t.Fatalf("running migrations: %v", err)
	}

	// 2. Setup registrar_app role and apply minimal grants directly from the REAL db/sql/create_registrar_app.sql file
	candidatePaths := []string{
		"../../db/sql/create_registrar_app.sql",
		"../db/sql/create_registrar_app.sql",
		"db/sql/create_registrar_app.sql",
	}
	var scriptBytes []byte
	var readErr error
	for _, p := range candidatePaths {
		if b, err := os.ReadFile(p); err == nil {
			scriptBytes = b
			break
		} else {
			readErr = err
		}
	}
	if len(scriptBytes) == 0 {
		t.Fatalf("reading real db/sql/create_registrar_app.sql: %v", readErr)
	}

	cleanSQL := roleScriptAsSQL(string(scriptBytes), "app_secret_pass")

	// Execute the REAL create_registrar_app.sql script (zero duplicated GRANT statements)
	if _, err := ownerDB.ExecContext(ctx, cleanSQL); err != nil {
		t.Fatalf("executing real create_registrar_app.sql: %v", err)
	}
	t.Logf("✓ Script db/sql/create_registrar_app.sql executed successfully")

	// 3. Connect as registrar_app (with AllowOwner: false)
	appCfg := Config{
		Host:            host,
		Port:            54329,
		Name:            "test_registrar",
		User:            "registrar_app",
		Password:        "app_secret_pass",
		SSLMode:         "disable",
		AllowDisableSSL: true,
		AllowOwner:      false,
		MaxConns:        5,
		MinConns:        1,
	}

	appPool, err := Connect(ctx, appCfg)
	if err != nil {
		t.Fatalf("connecting as registrar_app: %v", err)
	}
	defer appPool.Close()

	// 3b. The start-up schema check must pass with the application role itself
	// (it reads the goose version table): the documented role has to be able to start the server.
	appSQL, err := OpenSQLDB(appCfg)
	if err != nil {
		t.Fatalf("opening a database/sql connection as registrar_app: %v", err)
	}
	defer appSQL.Close()
	if err := CheckMigrationVersion(ctx, appSQL); err != nil {
		t.Fatalf("the start-up migration check fails for registrar_app (missing grant on the goose version table?): %v", err)
	}
	t.Logf("✓ start-up migration check permitted for registrar_app")

	// 4. Case: DELETE on wrp_versions is REJECTED
	_, err = appPool.Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = 'test-non-existent'")
	if err == nil {
		t.Fatal("SECURITY ERROR: DELETE on wrp_versions succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unexpected error for DELETE wrp_versions: %v", err)
	}
	t.Logf("✓ DELETE on wrp_versions rejected for registrar_app: %v", err)

	// 5. Case: UPDATE on wrp_versions is REJECTED
	_, err = appPool.Exec(ctx, "UPDATE wrp_versions SET status = 'HACKED' WHERE entity_id = 'test-non-existent'")
	if err == nil {
		t.Fatal("SECURITY ERROR: UPDATE on wrp_versions succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unexpected error for UPDATE wrp_versions: %v", err)
	}
	t.Logf("✓ UPDATE on wrp_versions rejected for registrar_app: %v", err)

	// 6. Case: DELETE on audit_log is REJECTED
	_, err = appPool.Exec(ctx, "DELETE FROM audit_log WHERE sequence_id = 999999")
	if err == nil {
		t.Fatal("SECURITY ERROR: DELETE on audit_log succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") && !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("unexpected error for DELETE audit_log: %v", err)
	}
	t.Logf("✓ DELETE on audit_log rejected for registrar_app: %v", err)

	// 7. Case: UPDATE on audit_log is REJECTED
	_, err = appPool.Exec(ctx, "UPDATE audit_log SET action = 'TAMPERED' WHERE sequence_id = 999999")
	if err == nil {
		t.Fatal("SECURITY ERROR: UPDATE on audit_log succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") && !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("unexpected error for UPDATE audit_log: %v", err)
	}
	t.Logf("✓ UPDATE on audit_log rejected for registrar_app: %v", err)

	// 8. Case: DELETE on certificates is REJECTED
	_, err = appPool.Exec(ctx, "DELETE FROM certificates WHERE serial_number = 'test-non-existent'")
	if err == nil {
		t.Fatal("SECURITY ERROR: DELETE on certificates succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unexpected error for DELETE certificates: %v", err)
	}
	t.Logf("✓ DELETE on certificates rejected for registrar_app: %v", err)

	// 9. Case: DELETE on wrprc_tokens is REJECTED
	_, err = appPool.Exec(ctx, "DELETE FROM wrprc_tokens WHERE id = 'test-non-existent'")
	if err == nil {
		t.Fatal("SECURITY ERROR: DELETE on wrprc_tokens succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unexpected error for DELETE wrprc_tokens: %v", err)
	}
	t.Logf("✓ DELETE on wrprc_tokens rejected for registrar_app: %v", err)

	// 10. Case: DELETE on registration_requests is REJECTED
	_, err = appPool.Exec(ctx, "DELETE FROM registration_requests WHERE id = 'test-non-existent'")
	if err == nil {
		t.Fatal("SECURITY ERROR: DELETE on registration_requests succeeded for registrar_app! Expected permission denied")
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("unexpected error for DELETE registration_requests: %v", err)
	}
	t.Logf("✓ DELETE on registration_requests rejected for registrar_app: %v", err)

	// 10b. Case: the single delivery of a stored private key (read and delete in one statement) is PERMITTED
	keyID := fmt.Sprintf("test-key-least-%d", time.Now().UnixNano())
	if _, err = appPool.Exec(ctx, "INSERT INTO encrypted_keys (key_id, entity_id, encrypted_key) VALUES ($1, 'test-entity', $2)", keyID, []byte("ciphertext")); err != nil {
		t.Fatalf("INSERT into encrypted_keys failed for registrar_app: %v", err)
	}
	var taken []byte
	if err = appPool.QueryRow(ctx, "DELETE FROM encrypted_keys WHERE key_id = $1 AND entity_id = 'test-entity' RETURNING encrypted_key", keyID).Scan(&taken); err != nil || string(taken) != "ciphertext" {
		t.Fatalf("DELETE ... RETURNING on encrypted_keys failed for registrar_app: %v (%q)", err, taken)
	}
	t.Logf("✓ DELETE ... RETURNING on encrypted_keys permitted for registrar_app")

	// 11. Case: INSERT and SELECT on wrp_versions are PERMITTED
	testEntityID := fmt.Sprintf("test-ent-least-%d", time.Now().UnixNano())
	_, err = appPool.Exec(ctx, "INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data, format_version) VALUES ($1, $2, 'FR', 'Test App Entity', 'REGISTERED', 1, NOW(), NOW(), '{}', 1)", testEntityID, "sub-"+testEntityID)
	if err != nil {
		t.Fatalf("INSERT into wrp_entities failed for registrar_app: %v", err)
	}
	_, err = appPool.Exec(ctx, "INSERT INTO wrp_versions (entity_id, version, status, snapshot, created_at, format_version) VALUES ($1, 1, 'REGISTERED', '{}', NOW(), 1)", testEntityID)
	if err != nil {
		t.Fatalf("expected INSERT on wrp_versions to succeed for registrar_app, got error: %v", err)
	}
	var readVer int
	err = appPool.QueryRow(ctx, "SELECT version FROM wrp_versions WHERE entity_id = $1", testEntityID).Scan(&readVer)
	if err != nil || readVer != 1 {
		t.Fatalf("expected SELECT on wrp_versions to succeed for registrar_app, got ver=%d err=%v", readVer, err)
	}
	t.Logf("✓ INSERT and SELECT on wrp_versions permitted for registrar_app")

	// 12. Case: the audit log can be written through the repository (LogAudit) as registrar_app,
	// and the hash chain verifies, also with concurrent writers.
	// Start from an empty log (the owner may truncate; the append-only triggers are disabled for that).
	if _, err := ownerDB.ExecContext(ctx, "ALTER TABLE audit_log DISABLE TRIGGER trg_prevent_audit_tampering; ALTER TABLE audit_log DISABLE TRIGGER trg_prevent_audit_truncate; TRUNCATE TABLE audit_log RESTART IDENTITY; ALTER TABLE audit_log ENABLE TRIGGER trg_prevent_audit_tampering; ALTER TABLE audit_log ENABLE TRIGGER trg_prevent_audit_truncate;"); err != nil {
		t.Fatalf("emptying audit_log as owner: %v", err)
	}
	auditRepo := repository.NewPostgresRepository(appPool)
	if err := auditRepo.LogAudit(&model.AuditEntry{
		ActorProvider: "local", ActorAccountID: "test-app", ActorRole: "admin", IP: "127.0.0.1",
		RequestID: "req-1", Action: "TEST_LEAST_PRIVILEGES", TargetType: "test", TargetID: "target-1",
		Result: "SUCCESS", Details: map[string]string{"k": "v"},
	}); err != nil {
		t.Fatalf("LogAudit as registrar_app failed (the role must not need UPDATE on audit_log): %v", err)
	}
	var actRead string
	err = appPool.QueryRow(ctx, "SELECT action FROM audit_log ORDER BY sequence_id DESC LIMIT 1").Scan(&actRead)
	if err != nil || actRead != "TEST_LEAST_PRIVILEGES" {
		t.Fatalf("expected SELECT on audit_log to succeed for registrar_app, got act=%s err=%v", actRead, err)
	}
	if n, err := auditRepo.VerifyAuditChain(ctx); err != nil || n != 1 {
		t.Fatalf("audit chain after one entry: verified=%d err=%v", n, err)
	}
	t.Logf("✓ LogAudit permitted for registrar_app and the chain verifies")

	// Concurrent writers must produce one linear chain (no fork, no lost entry).
	const writers, perWriter = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*perWriter)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				e := &model.AuditEntry{
					ActorProvider: "local", ActorAccountID: fmt.Sprintf("writer-%d", w), ActorRole: "admin",
					IP: "127.0.0.1", RequestID: fmt.Sprintf("req-%d-%d", w, i), Action: "TEST_CONCURRENT",
					TargetType: "test", TargetID: fmt.Sprintf("t-%d-%d", w, i), Result: "SUCCESS",
				}
				if err := auditRepo.LogAudit(e); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent LogAudit failed: %v", err)
	}
	if n, err := auditRepo.VerifyAuditChain(ctx); err != nil || n != 1+writers*perWriter {
		t.Fatalf("audit chain after concurrent writes: verified=%d (want %d) err=%v", n, 1+writers*perWriter, err)
	}
	var distinctPrev int
	if err := appPool.QueryRow(ctx, "SELECT COUNT(DISTINCT prev_hash) FROM audit_log").Scan(&distinctPrev); err != nil || distinctPrev != 1+writers*perWriter {
		t.Fatalf("audit chain forked: distinct prev_hash=%d err=%v", distinctPrev, err)
	}
	t.Logf("✓ %d concurrent audit writes produce a single linear chain", writers*perWriter)

	// 13. Case: DELETE on sessions is PERMITTED
	_, err = appPool.Exec(ctx, "DELETE FROM sessions WHERE id = 'test-session-non-existent'")
	if err != nil {
		t.Fatalf("expected DELETE on sessions to succeed for registrar_app, got error: %v", err)
	}
	t.Logf("✓ DELETE on sessions permitted for registrar_app")

	// 14. Case: DELETE on encrypted_keys is PERMITTED (purge after download)
	_, err = appPool.Exec(ctx, "DELETE FROM encrypted_keys WHERE key_id = 'test-key-non-existent'")
	if err != nil {
		t.Fatalf("expected DELETE on encrypted_keys to succeed for registrar_app, got error: %v", err)
	}
	t.Logf("✓ DELETE on encrypted_keys permitted for registrar_app (purge after download)")

	// 15. Case: DELETE on outbox is PERMITTED
	_, err = appPool.Exec(ctx, "DELETE FROM outbox WHERE id = 'test-outbox-non-existent'")
	if err != nil {
		t.Fatalf("expected DELETE on outbox to succeed for registrar_app, got error: %v", err)
	}
	t.Logf("✓ DELETE on outbox permitted for registrar_app")
}

// roleScriptAsSQL turns the psql script of the application role into plain SQL for
// the test: the password and owner variables are replaced by literals, the branch that stops
// the script when the variable is missing is dropped, \gset ends its statement and
// the other psql meta-commands (\set, \c, \echo) are removed.
func roleScriptAsSQL(script, password string) string {
	script = strings.ReplaceAll(script, ":'app_password'", "'"+password+"'")
	script = strings.ReplaceAll(script, ":'owner_name'", "'registrar_owner'")
	var out []string
	inElse := false
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "\\else"):
			inElse = true
		case strings.HasPrefix(trimmed, "\\endif"):
			inElse = false
		case inElse:
		case strings.HasPrefix(trimmed, "\\gset"):
			out = append(out, ";")
		case strings.HasPrefix(trimmed, "\\"):
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// The queue of mandatory notices is stored in PostgreSQL with its delivery tracking:
// recipients, context, attempts, next attempt, undelivered listing and a claim that
// only one worker wins.
func TestIntegration_OutboxDeliveryTracking(t *testing.T) {
	ownerCfg := Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sqlDB, err := OpenSQLDB(ownerCfg)
	if err != nil {
		t.Skipf("Local PostgreSQL not reachable: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Skipf("Local PostgreSQL ping failed: %v", err)
	}
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("running migrations: %v", err)
	}
	pool, err := Connect(ctx, ownerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := repository.NewPostgresRepository(pool)

	id := fmt.Sprintf("outbox-test-%d", time.Now().UnixNano())
	defer pool.Exec(context.Background(), "DELETE FROM outbox WHERE id = $1", id)
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	msg := &model.OutboxMessage{
		ID: id, ToEmail: "a@b.internal, c@d.internal", Subject: "subject", BodyText: "text", BodyHTML: "<p>html</p>",
		CreatedAt: created, Recipients: []string{"a@b.internal", "c@d.internal"}, Category: "legal_art9_5_wrp",
		IsMandatory: true, WRPIdentifier: "FR-SIREN-912345678", HistoryIndex: 3, NextAttemptAt: created,
	}
	if err := repo.SaveOutbox(msg); err != nil {
		t.Fatalf("SaveOutbox: %v", err)
	}

	undelivered, err := repo.ListUndeliveredMandatoryOutbox()
	if err != nil {
		t.Fatalf("ListUndeliveredMandatoryOutbox: %v", err)
	}
	var got *model.OutboxMessage
	for _, m := range undelivered {
		if m.ID == id {
			got = m
		}
	}
	if got == nil {
		t.Fatal("the mandatory notice is not listed as undelivered")
	}
	if got.Status != "PENDING" || !got.IsMandatory || got.WRPIdentifier != "FR-SIREN-912345678" || got.HistoryIndex != 3 ||
		got.MaxAttempts != 12 || len(got.Recipients) != 2 || got.Recipients[1] != "c@d.internal" || got.Category != "legal_art9_5_wrp" || got.BodyHTML != "<p>html</p>" {
		t.Fatalf("unexpected stored notice: %+v", got)
	}

	// Only one worker wins the claim.
	// The lease is computed by the database clock (now() plus the duration).
	won, err := repo.ClaimOutbox(id, got.NextAttemptAt, 2*time.Minute)
	if err != nil || !won {
		t.Fatalf("first claim: won=%v err=%v", won, err)
	}
	if won, _ := repo.ClaimOutbox(id, got.NextAttemptAt, 3*time.Minute); won {
		t.Fatal("a second worker must not win the same claim")
	}
	// The lease is two minutes from the clock of the database, whatever the clock of this process.
	var secs float64
	if err := pool.QueryRow(ctx, "SELECT EXTRACT(EPOCH FROM (next_attempt_at - now())) FROM outbox WHERE id = $1", id).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs < 100 || secs > 125 {
		t.Fatalf("the lease must end about 120 s from now (database clock), it ends in %.1f s", secs)
	}

	// A failed attempt is recorded, then the delivery.
	got.Attempts, got.ErrorMessage, got.RetryIn = 1, "connection refused", 90*time.Second
	if err := repo.SaveOutbox(got); err != nil {
		t.Fatal(err)
	}
	// A retry is computed by the database clock too (RetryIn).
	if err := pool.QueryRow(ctx, "SELECT EXTRACT(EPOCH FROM (next_attempt_at - now())) FROM outbox WHERE id = $1", id).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs < 70 || secs > 95 {
		t.Fatalf("the retry must be due about 90 s from now (database clock), it is due in %.1f s", secs)
	}
	now := time.Now().UTC()
	got.Attempts, got.Status, got.SentAt, got.ErrorMessage = 2, "SENT", &now, ""
	if err := repo.SaveOutbox(got); err != nil {
		t.Fatal(err)
	}
	after, _ := repo.ListUndeliveredMandatoryOutbox()
	for _, m := range after {
		if m.ID == id {
			t.Fatal("a delivered notice must leave the undelivered list")
		}
	}
	if won, _ := repo.ClaimOutbox(id, time.Now(), time.Minute); won {
		t.Fatal("a sent message cannot be claimed")
	}
}

// With PostgreSQL storage, the notifier queues the mandatory notices in the database, one per
// legal recipient, and a disabled mail server leaves them pending (never SENT).
func TestIntegration_NotifierQueuesMandatoryNoticesInPostgreSQL(t *testing.T) {
	ownerCfg := Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Connect(ctx, ownerCfg)
	if err != nil {
		t.Skipf("Local PostgreSQL not reachable: %v", err)
	}
	defer pool.Close()
	sqlDB, err := OpenSQLDB(ownerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	repo := repository.NewPostgresRepository(pool)

	wrpID := fmt.Sprintf("FR-SIREN-OUTBOX-%d", time.Now().UnixNano())
	defer pool.Exec(context.Background(), "DELETE FROM outbox WHERE wrp_identifier = $1", wrpID)

	n := notify.NewSMTPNotifierWithRepository(config.SMTPConfig{
		Enabled: false, From: "registrar@registrar.test.invalid",
		WRPACProviderEmail: "wrpac@ca-provider.internal", WRPRCProviderEmail: "wrprc@ca-provider.internal",
	}, repo, nil)
	defer n.Close()

	err = n.QueueWRPStatusChange(ctx, nil, notify.LegalStatusChangeParams{
		WRP:        &model.WRP{Identifier: wrpID, LegalName: "Outbox Test"},
		PrevStatus: model.WRPStatusRegistered, NewStatus: model.WRPStatusSuspended,
		Origin: "Supervision", Reason: "test", WRPRecipients: []string{"contact@wrp.test.invalid"},
	})
	if err != nil {
		t.Fatalf("QueueWRPStatusChange: %v", err)
	}
	// One delivery pass: the gateway is disabled, so every notice stays pending with the reason.
	if err := n.ProcessOutbox(ctx); err != nil {
		t.Fatalf("ProcessOutbox: %v", err)
	}
	rows, err := pool.Query(ctx, "SELECT category, status, attempts, is_mandatory, error_message FROM outbox WHERE wrp_identifier = $1", wrpID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	categories := map[string]bool{}
	for rows.Next() {
		var category, status string
		var attempts int
		var mandatory bool
		var errMsg *string
		if err := rows.Scan(&category, &status, &attempts, &mandatory, &errMsg); err != nil {
			t.Fatal(err)
		}
		categories[category] = true
		if status != "PENDING" || attempts != 0 || !mandatory || errMsg == nil || *errMsg == "" {
			t.Errorf("notice %s: status=%s attempts=%d mandatory=%v error=%v", category, status, attempts, mandatory, errMsg)
		}
	}
	if len(categories) != 3 || !categories[notify.CategoryLegalWRP] || !categories[notify.CategoryLegalWRPACProvider] || !categories[notify.CategoryLegalWRPRCProvider] {
		t.Fatalf("expected one notice for the organisation and one per provider in the database, got %v", categories)
	}
}

// outboxTestRepo opens the test database (skips the test if it is not reachable) and
// returns a repository and the pool.
func outboxTestRepo(t *testing.T) (*repository.PostgresRepository, *pgxpool.Pool) {
	t.Helper()
	ownerCfg := Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := Connect(ctx, ownerCfg)
	if err != nil {
		t.Skipf("Local PostgreSQL not reachable: %v", err)
	}
	t.Cleanup(pool.Close)
	sqlDB, err := OpenSQLDB(ownerCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if err := RunMigrations(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	return repository.NewPostgresRepository(pool), pool
}

// sendersFor returns a Sender that accepts the messages whose subject contains tag and records
// their recipients, and leaves every other message pending (not its business).
type taggedSender struct {
	tag  string
	mu   sync.Mutex
	sent [][]string
}

func (s *taggedSender) Send(ctx context.Context, msg notify.EmailMessage) error {
	if !strings.Contains(msg.Subject, s.tag) {
		return notify.ErrSMTPDisabled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, msg.To)
	return nil
}

// An account invitation is queued with an address in to_email only (no recipient list).
// It must be delivered to that address, through the SQL repository and the delivery worker.
func TestIntegration_OutboxInvitationShapedMessageIsDelivered(t *testing.T) {
	repo, pool := outboxTestRepo(t)
	ctx := context.Background()
	tag := fmt.Sprintf("r3m08-%d", time.Now().UnixNano())
	id := "inv-" + tag
	defer pool.Exec(ctx, "DELETE FROM outbox WHERE id = $1", id)

	// The shape of pkg/auth invitationMessage: ToEmail only.
	if err := repo.SaveOutbox(&model.OutboxMessage{
		ID: id, ToEmail: "someone@invitee.test.invalid", Subject: "Invitation " + tag, BodyText: "Hello",
		CreatedAt: time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("SaveOutbox: %v", err)
	}
	var stored string
	if err := pool.QueryRow(ctx, "SELECT recipients::text FROM outbox WHERE id = $1", id).Scan(&stored); err != nil || stored != "[]" {
		t.Fatalf("the row is stored with an empty recipient list (as before the fix): %q %v", stored, err)
	}

	sender := &taggedSender{tag: tag}
	ob := notify.NewRepositoryOutboxManager(repo, sender, nil)
	if err := ob.ProcessOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	sender.mu.Lock()
	sent := sender.sent
	sender.mu.Unlock()
	if len(sent) != 1 || len(sent[0]) != 1 || sent[0][0] != "someone@invitee.test.invalid" {
		t.Fatalf("the invitation must be delivered to its address, got %v", sent)
	}
	var status string
	if err := pool.QueryRow(ctx, "SELECT status FROM outbox WHERE id = $1", id).Scan(&status); err != nil || status != "SENT" {
		t.Fatalf("status %q (%v), want SENT", status, err)
	}
}

// Only the rows that are due are read, in SQL. More than 100 undeliverable rows (refused
// for good, or waiting for a later attempt) never keep a newer notice from being delivered, and the
// refused mandatory notices stay visible in the undelivered list.
func TestIntegration_OutboxUndeliverableRowsDoNotBlockNewerOnes(t *testing.T) {
	repo, pool := outboxTestRepo(t)
	ctx := context.Background()
	tag := fmt.Sprintf("r3m16-%d", time.Now().UnixNano())
	defer pool.Exec(ctx, "DELETE FROM outbox WHERE id LIKE $1", "%"+tag+"%")

	old := time.Now().UTC().Add(-72 * time.Hour)
	for i := 0; i < 120; i++ {
		// Refused for good: a final state.
		if err := repo.SaveOutbox(&model.OutboxMessage{
			ID: fmt.Sprintf("refused-%s-%d", tag, i), Recipients: []string{"x@y.test.invalid"}, Subject: "refused " + tag,
			Status: "REFUSED", IsMandatory: true, CreatedAt: old, NextAttemptAt: old, Attempts: 1,
		}); err != nil {
			t.Fatal(err)
		}
		// Pending, waiting for a later attempt.
		if err := repo.SaveOutbox(&model.OutboxMessage{
			ID: fmt.Sprintf("later-%s-%d", tag, i), Recipients: []string{"x@y.test.invalid"}, Subject: "later " + tag,
			Status: "PENDING", IsMandatory: true, CreatedAt: old, NextAttemptAt: time.Now().UTC().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	newestID := "newest-" + tag
	if err := repo.SaveOutbox(&model.OutboxMessage{
		ID: newestID, Recipients: []string{"new@y.test.invalid"}, Subject: "newest " + tag,
		Status: "PENDING", IsMandatory: true, CreatedAt: time.Now().UTC(), NextAttemptAt: time.Now().UTC().Add(-time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	due, err := repo.FetchDueOutbox(100)
	if err != nil {
		t.Fatal(err)
	}
	foundNewest := false
	for _, m := range due {
		switch {
		case m.ID == newestID:
			foundNewest = true
		case strings.Contains(m.ID, tag):
			t.Fatalf("%s is not due and must not be read", m.ID)
		}
	}
	if !foundNewest {
		t.Fatal("the newest due notice must be read although more than 100 older rows are undeliverable")
	}

	sender := &taggedSender{tag: "newest " + tag}
	ob := notify.NewRepositoryOutboxManager(repo, sender, nil)
	if err := ob.ProcessOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	sender.mu.Lock()
	n := len(sender.sent)
	sender.mu.Unlock()
	if n != 1 {
		t.Fatalf("the newest notice must be delivered, %d sent", n)
	}

	// The refused mandatory notices are visible to the operator's alert.
	undelivered, err := repo.ListUndeliveredMandatoryOutbox()
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for _, m := range undelivered {
		if strings.HasPrefix(m.ID, "refused-"+tag) {
			refused++
		}
	}
	if refused != 120 {
		t.Fatalf("the 120 refused notices must stay listed as undelivered, got %d", refused)
	}
}

// Delivered rows are deleted after the retention period.
func TestIntegration_OutboxPurgeSent(t *testing.T) {
	repo, pool := outboxTestRepo(t)
	ctx := context.Background()
	tag := fmt.Sprintf("purge-%d", time.Now().UnixNano())
	defer pool.Exec(ctx, "DELETE FROM outbox WHERE id LIKE $1", "%"+tag+"%")
	old := time.Now().UTC().Add(-90 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-time.Hour)
	for id, sentAt := range map[string]time.Time{"old-" + tag: old, "recent-" + tag: recent} {
		sent := sentAt
		if err := repo.SaveOutbox(&model.OutboxMessage{ID: id, ToEmail: "a@b.test.invalid", Subject: "s", Status: "SENT", SentAt: &sent, CreatedAt: sent}); err != nil {
			t.Fatal(err)
		}
	}
	pending := "pending-" + tag
	if err := repo.SaveOutbox(&model.OutboxMessage{ID: pending, ToEmail: "a@b.test.invalid", Subject: "s", CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PurgeSentOutbox(time.Now().Add(-30 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	exists := func(id string) bool {
		var n int
		_ = pool.QueryRow(ctx, "SELECT COUNT(*) FROM outbox WHERE id = $1", id).Scan(&n)
		return n == 1
	}
	if exists("old-"+tag) || !exists("recent-"+tag) || !exists(pending) {
		t.Fatalf("only the old delivered row is purged: old=%v recent=%v pending=%v", exists("old-"+tag), exists("recent-"+tag), exists(pending))
	}
}

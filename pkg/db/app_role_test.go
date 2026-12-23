// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"database/sql"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// appRoleFixture is a migrated scratch database with the application role created by the real
// db/sql/create_registrar_app.sql, and a connection pool opened as that role.
type appRoleFixture struct {
	owner *sql.DB
	cfg   Config
	app   *repository.PostgresRepository
}

const appRolePassword = "app_secret_pass"

func newAppRoleFixture(t *testing.T) *appRoleFixture {
	t.Helper()
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := openScratch(t, cfg)
	if err := RunMigrations(ctx, owner); err != nil {
		t.Fatalf("running migrations: %v", err)
	}
	script, err := os.ReadFile("../../db/sql/create_registrar_app.sql")
	if err != nil {
		t.Fatalf("reading the role script: %v", err)
	}
	if _, err := owner.ExecContext(ctx, roleScriptAsSQL(string(script), appRolePassword)); err != nil {
		t.Fatalf("executing the role script: %v", err)
	}
	appCfg := cfg
	appCfg.User, appCfg.Password, appCfg.AllowOwner = "registrar_app", appRolePassword, false
	pool, err := Connect(ctx, appCfg)
	if err != nil {
		t.Fatalf("connecting as registrar_app: %v", err)
	}
	t.Cleanup(pool.Close)
	return &appRoleFixture{owner: owner, cfg: cfg, app: repository.NewPostgresRepository(pool)}
}

// expectedAppPrivileges is the contract of the role script: the privileges registrar_app holds
// on each table. A table that is not listed fails the test, so a new table cannot be added
// without deciding what the application may do with it.
var expectedAppPrivileges = map[string]string{
	// append-only
	"audit_log":    "INSERT,SELECT",
	"wrp_versions": "INSERT,SELECT",
	// read, write, no delete
	"wrp_entities":          "INSERT,SELECT,UPDATE",
	"registration_requests": "INSERT,SELECT,UPDATE",
	"users":                 "INSERT,SELECT,UPDATE",
	"certificates":          "INSERT,SELECT,UPDATE",
	"wrprc_tokens":          "INSERT,SELECT,UPDATE",
	"status_lists":          "INSERT,SELECT,UPDATE",
	"crls":                  "INSERT,SELECT,UPDATE",
	"attachments":           "INSERT,SELECT,UPDATE",
	"api_keys":              "INSERT,SELECT,UPDATE",
	// may delete: sessions (sign-out), linked identities (invite again), the queue of mails,
	// the stored private keys (delivered once)
	"sessions":        "DELETE,INSERT,SELECT,UPDATE",
	"user_identities": "DELETE,INSERT,SELECT,UPDATE",
	"outbox":          "DELETE,INSERT,SELECT,UPDATE",
	"encrypted_keys":  "DELETE,INSERT,SELECT,UPDATE",
	// the normalised lookup of the identifiers, maintained by a trigger of the owner
	"wrp_identifier_index": "SELECT",
	// the schema version, read at start-up
	"goose_db_version": "SELECT",
}

// The role holds exactly the privileges of the contract: none missing (the application would
// fail), none more (the role would exceed least privilege). TRUNCATE, REFERENCES and TRIGGER
// are never granted.
func TestAppRole_PrivilegesAreExactlyTheContract(t *testing.T) {
	f := newAppRoleFixture(t)
	ctx := context.Background()

	rows, err := f.owner.QueryContext(ctx, "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()

	seen := map[string]bool{}
	for _, table := range tables {
		seen[table] = true
		want, ok := expectedAppPrivileges[table]
		if !ok {
			t.Errorf("table %s has no entry in expectedAppPrivileges: decide what registrar_app may do with it, then update db/sql/create_registrar_app.sql and this list", table)
			continue
		}
		var held []string
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
			var ok bool
			if err := f.owner.QueryRowContext(ctx, "SELECT has_table_privilege('registrar_app', $1, $2)", "public."+table, priv).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				held = append(held, priv)
			}
		}
		sort.Strings(held)
		if got := strings.Join(held, ","); got != want {
			t.Errorf("registrar_app on %s holds %q, the contract is %q", table, got, want)
		}
	}
	for table := range expectedAppPrivileges {
		if !seen[table] {
			t.Errorf("expectedAppPrivileges lists %s, which does not exist", table)
		}
	}

	var super, createRole, createDB, inherit bool
	if err := f.owner.QueryRowContext(ctx, "SELECT rolsuper, rolcreaterole, rolcreatedb, rolinherit FROM pg_roles WHERE rolname = 'registrar_app'").Scan(&super, &createRole, &createDB, &inherit); err != nil {
		t.Fatal(err)
	}
	if super || createRole || createDB || inherit {
		t.Errorf("registrar_app attributes: super=%v createrole=%v createdb=%v inherit=%v, want all false", super, createRole, createDB, inherit)
	}
}

// Every kind of statement the application runs in normal operation works as registrar_app:
// each INSERT, UPDATE and DELETE, SELECT ... FOR UPDATE and advisory lock of the repository.
// The list is derived from pkg/repository/postgres_repo.go; a statement that needs a privilege
// the script does not grant fails here, with the name of the operation.
func TestAppRole_RunsEveryStatementOfNormalOperation(t *testing.T) {
	f := newAppRoleFixture(t)
	repo := f.app
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Second)
	step := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s failed as registrar_app: %v", name, err)
		}
	}

	// Accounts: INSERT/UPDATE users, advisory lock, "invite again" (DELETE user_identities).
	admin := &model.User{ID: "u-admin", Username: "admin", Email: "admin@example.org", Role: model.RoleAdmin, Status: model.UserStatusActive}
	step("SaveUser", repo.SaveUser(admin))
	declarant := &model.User{ID: "u-decl", Username: "decl", Email: "decl@example.org", Role: model.RoleDeclarant, Status: model.UserStatusInvited}
	step("SaveUserProtectingLastAdmin (advisory lock, read, write)", repo.SaveUserProtectingLastAdmin(declarant))
	step("LinkIdentity", repo.LinkIdentity(&model.UserIdentity{ID: "id-1", UserID: "u-decl", Provider: "keycloak", Iss: "https://idp.example.org", Sub: "sub-1", EmailAtLink: "decl@example.org", LinkedAt: now, LastAuthenticatedAt: now}))
	step("UnlinkIdentity (invite again: DELETE FROM user_identities)", repo.UnlinkIdentity("u-decl", "keycloak"))
	step("LinkIdentity again", repo.LinkIdentity(&model.UserIdentity{ID: "id-2", UserID: "u-decl", Provider: "keycloak", Iss: "https://idp.example.org", Sub: "sub-2", EmailAtLink: "decl@example.org", LinkedAt: now, LastAuthenticatedAt: now}))
	if _, err := repo.GetUserByIdentity("keycloak", "https://idp.example.org", "sub-2"); err != nil {
		t.Errorf("GetUserByIdentity: %v", err)
	}

	// Sessions: INSERT, UPDATE (activity), DELETE (sign-out, disabled account).
	step("SaveSession", repo.SaveSession(&model.Session{ID: "sess-1", UserID: "u-decl", ExpiresAt: now.Add(time.Hour), IP: "192.0.2.1", UserAgent: "test"}))
	step("TouchSession", repo.TouchSession("sess-1", now.Add(time.Minute)))
	step("DeleteSession", repo.DeleteSession("sess-1"))
	step("SaveSession", repo.SaveSession(&model.Session{ID: "sess-2", UserID: "u-decl", ExpiresAt: now.Add(time.Hour), IP: "192.0.2.1", UserAgent: "test"}))
	step("DeleteUserSessions", repo.DeleteUserSessions("u-decl"))

	// API keys: INSERT, UPDATE (use, revoke).
	step("SaveAPIKey", repo.SaveAPIKey(&model.APIKey{ID: "ak-1", UserID: "u-admin", Name: "k", TokenHash: strings.Repeat("a", 64), Prefix: "rk_abc", CreatedAt: now, CreatedBy: "test", ExpiresAt: now.Add(time.Hour)}))
	step("TouchAPIKey", repo.TouchAPIKey("ak-1", now))
	step("RevokeAPIKey", repo.RevokeAPIKey("ak-1", now))

	// Organisation: INSERT, SELECT ... FOR UPDATE, UPDATE and the history row.
	wrp := &model.WalletRelyingParty{Identifier: "FR-TEST-1", LegalName: "Test SA", Country: "FR", Status: model.WRPStatusRegistered, Version: 1}
	step("SaveWRP (insert)", repo.SaveWRP(wrp))
	wrp.LegalName = "Test SA renamed"
	step("SaveWRP (SELECT FOR UPDATE, UPDATE, history)", repo.SaveWRP(wrp))

	// Requests and mandates.
	req := &model.Request{RequestID: "req-1", Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "decl@example.org", CreatedAt: now}
	step("SaveRequest", repo.SaveRequest(req))
	step("LockRequestForReview (SELECT FOR UPDATE)", repo.WithTx(ctx, func(tx repository.Repository) error {
		_, err := tx.LockRequestForReview(ctx, "req-1")
		return err
	}))
	req.Status = model.ReqStatusNeedsSupplement
	step("SaveRequest (update)", repo.SaveRequest(req))
	step("SaveAttachment", repo.SaveAttachment(&model.Attachment{ID: "att-1", RequestID: "req-1", EntityID: "FR-TEST-1", Filename: "mandate.pdf", MIMEType: "application/pdf", SizeBytes: 4, SHA256: strings.Repeat("0", 64), Data: []byte("%PDF"), CreatedAt: now}))

	// Certificates, private key delivered once, tokens, revocations.
	step("SaveWRPACCert", repo.SaveWRPACCert("FR-TEST-1", "0a0b", []byte("cert"), []byte("chain")))
	step("SaveWRPACKeyEnc", repo.SaveWRPACKeyEnc("FR-TEST-1", "0a0b", []byte("key")))
	if _, err := repo.TakeWRPACKeyEnc("FR-TEST-1", "0a0b"); err != nil {
		t.Errorf("TakeWRPACKeyEnc (DELETE ... RETURNING) failed as registrar_app: %v", err)
	}
	step("SaveWRPACKeyEnc", repo.SaveWRPACKeyEnc("FR-TEST-1", "0a0b", []byte("key")))
	step("DeleteWRPACKeyEnc", repo.DeleteWRPACKeyEnc("FR-TEST-1", "0a0b"))
	step("SaveWRPRCJWS", repo.SaveWRPRCJWS("FR-TEST-1", "rc-1", []byte("a.b.c")))
	step("RevokeWRPRCToken", repo.RevokeWRPRCToken(ctx, "rc-1", "test"))
	step("RevokeAllWRPRCTokensForEntity", repo.RevokeAllWRPRCTokensForEntity(ctx, "FR-TEST-1", "test"))
	step("RevokeSingleCertificate", repo.RevokeSingleCertificate(ctx, "0a0b", "test"))
	step("RevokeCertificatesForEntity", repo.RevokeCertificatesForEntity(ctx, "FR-TEST-1", "test"))

	// Status list (sequence) and CRL (advisory lock inside a transaction).
	step("SaveStatusList", repo.SaveStatusList(&model.StatusListRecord{ID: "wrprc", ETag: "e"}))
	if _, err := repo.AllocateStatusListIndex(ctx, "wrprc"); err != nil {
		t.Errorf("AllocateStatusListIndex (nextval) failed as registrar_app: %v", err)
	}
	step("AcquireCRLLock and SaveCRL", repo.WithTx(ctx, func(tx repository.Repository) error {
		if err := tx.AcquireCRLLock(ctx); err != nil {
			return err
		}
		return tx.SaveCRL(&model.CRLRecord{ID: "crl-1", CAID: "ca-1", CRLNumber: 1, CRLBytes: []byte("der"), ETag: "e"})
	}))

	// Mail queue: INSERT, UPDATE (claim, sent), DELETE is covered by the privilege contract.
	step("SaveOutbox", repo.SaveOutbox(&model.OutboxMessage{ID: "msg-1", ToEmail: "a@example.org", Subject: "s", BodyText: "t", Status: "PENDING", CreatedAt: now}))
	won, err := repo.ClaimOutbox("msg-1", now, time.Minute)
	step("ClaimOutbox", err)
	_ = won
	sent := time.Now().UTC()
	step("SaveOutbox (sent)", repo.SaveOutbox(&model.OutboxMessage{ID: "msg-1", ToEmail: "a@example.org", Subject: "s", BodyText: "t", Status: "SENT", SentAt: &sent, CreatedAt: now}))

	// Audit log: INSERT and SELECT with the advisory lock, no UPDATE.
	step("LogAudit", repo.LogAudit(&model.AuditEntry{Actor: "admin@example.org", ActorAccountID: "u-admin", Action: "TEST", TargetType: "T", TargetID: "x"}))
	if n, err := repo.VerifyAuditChain(ctx); err != nil || n != 1 {
		t.Errorf("VerifyAuditChain: verified=%d err=%v", n, err)
	}

	// Debug-only operations delete from tables the role cannot delete from. They are meant to
	// be refused: (DeleteWRP: wrp_versions, wrp_entities; DeleteCertificate: certificates,
	// wrprc_tokens; PurgeEntityCascade: the same and attachments, requests; DeleteRequest).
	refused := map[string]error{
		"DeleteWRP":         repo.DeleteWRP("FR-TEST-1"),
		"DeleteCertificate": repo.DeleteCertificate("WRPAC", "0a0b"),
		"DeleteRequest":     repo.DeleteRequest("req-1"),
		"PurgeEntityCascade": func() error {
			return repo.WithTx(ctx, func(tx repository.Repository) error { return tx.PurgeEntityCascade(ctx, "FR-TEST-1") })
		}(),
	}
	for name, err := range refused {
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s must be refused to registrar_app with \"permission denied\", got %v", name, err)
		}
	}
	// Nothing was removed.
	var n int
	if err := f.owner.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM wrp_entities) + (SELECT count(*) FROM registration_requests) + (SELECT count(*) FROM certificates)").Scan(&n); err != nil || n != 3 {
		t.Errorf("the refused deletions left %d rows (err=%v), want 3", n, err)
	}
	for _, stmt := range []string{
		"UPDATE audit_log SET result = 'X'", "DELETE FROM audit_log", "UPDATE wrp_versions SET status = 'X'",
		"DELETE FROM wrp_versions", "TRUNCATE audit_log", "SELECT * FROM audit_log FOR UPDATE",
	} {
		if _, err := repo.Pool().Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s must be refused to registrar_app, got %v", stmt, err)
		}
	}
}

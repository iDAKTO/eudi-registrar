// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/model"
)

// icuRepository returns a repository on a scratch database whose collation is ICU en-US (not
// byte order), migrated to the current version; the database is dropped at the end of the test.
func icuRepository(t *testing.T) (*PostgresRepository, context.Context) {
	t.Helper()
	cfg := db.Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	admin, err := db.OpenSQLDB(cfg)
	if err != nil {
		t.Skipf("PostgreSQL not reachable: %v", err)
	}
	t.Cleanup(func() { admin.Close() })
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL ping failed: %v", err)
	}

	scratch := fmt.Sprintf("test_collation_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, fmt.Sprintf(
		`CREATE DATABASE %s TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C' LOCALE_PROVIDER icu ICU_LOCALE 'en-US'`, scratch)); err != nil {
		t.Skipf("this PostgreSQL cannot create an ICU database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", scratch))
	})

	scratchCfg := cfg
	scratchCfg.Name = scratch
	sqlDB, err := db.OpenSQLDB(scratchCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		sqlDB.Close()
		t.Fatalf("running migrations: %v", err)
	}
	sqlDB.Close()
	pool, err := db.Connect(ctx, scratchCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return NewPostgresRepository(pool), ctx
}

// A database whose collation is not byte order (ICU, en-US) sorts "a" before "B"; the register
// is still listed in byte order, each organisation once, whatever the size of the pages.
func TestPostgresRepository_ListWRPsOnADatabaseWithAnICUCollation(t *testing.T) {
	repo, ctx := icuRepository(t)
	pool := repo.Pool()

	var lowerBeforeUpper bool
	if err := pool.QueryRow(ctx, `SELECT 'a'::text < 'B'::text`).Scan(&lowerBeforeUpper); err != nil || !lowerBeforeUpper {
		t.Fatalf("the scratch database does not use a non-byte collation (a < B = %v, err %v)", lowerBeforeUpper, err)
	}

	var want []string
	for i := 0; i < 130; i++ {
		for _, id := range []string{fmt.Sprintf("FR-SIREN-A%03d", i), fmt.Sprintf("fr-siren-b%03d", i), fmt.Sprintf("Fr-Siren-%03d_c", i)} {
			if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: id, Country: "FR", Status: model.WRPStatusRegistered}); err != nil {
				t.Fatal(err)
			}
			want = append(want, id)
		}
	}
	sort.Strings(want)

	for _, limit := range []int{1, 2, 50, 200} {
		var got []string
		cursor := ""
		for pages := 0; ; pages++ {
			if pages > len(want)+1 {
				t.Fatalf("limit %d: the cursors do not end", limit)
			}
			page, next, err := repo.ListWRPs(WRPFilter{Limit: limit, Cursor: cursor})
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range page {
				got = append(got, w.Identifier)
			}
			if next == "" {
				break
			}
			cursor = next
		}
		if len(got) != len(want) {
			t.Fatalf("limit %d: %d organisations read, want %d", limit, len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("limit %d: position %d is %q, want %q", limit, i, got[i], want[i])
			}
		}
	}

	all, next, err := repo.ListWRPs(WRPFilter{})
	if err != nil || next != "" || len(all) != len(want) {
		t.Fatalf("no limit: %d organisations, cursor %q, err %v; want %d", len(all), next, err, len(want))
	}
}

// An account whose stored address holds a character that the collation of the database folds
// (the Kelvin sign into "k") is not reached by the address with the ASCII letter.
func TestPostgresRepository_GetUserByEmailFoldsAsciiLettersOnly(t *testing.T) {
	repo, _ := icuRepository(t)
	stored := "admin@\u212Aelvin.example" // KELVIN SIGN
	if err := repo.SaveUser(&model.User{ID: "u-kelvin", Username: stored, Email: stored, DisplayName: "Kelvin", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(&model.User{ID: "u-ascii", Username: "mixed@example.org", Email: "Mixed@Example.org", DisplayName: "Mixed", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	if u, err := repo.GetUserByEmail("admin@kelvin.example"); err == nil {
		t.Fatalf("the ASCII address must not reach the account stored with a Kelvin sign: %+v", u)
	}
	if u, err := repo.GetUserByEmail(stored); err != nil || u.ID != "u-kelvin" {
		t.Fatalf("the exact stored address must find the account: %v %v", u, err)
	}
	if u, err := repo.GetUserByEmail("MIXED@example.ORG"); err != nil || u.ID != "u-ascii" {
		t.Fatalf("ASCII letters are folded: %v %v", u, err)
	}
}

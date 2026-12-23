// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// publicListRepos returns the storages the public list is checked against: file storage, and
// PostgreSQL when the test container is reachable (emptied first).
func publicListRepos(t *testing.T) map[string]repository.Repository {
	t.Helper()
	fileRepo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repos := map[string]repository.Repository{"file": fileRepo}

	cfg := db.Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if os.Getenv("REGISTRAR_TEST_DB_HOST") != "" && os.Getenv("REGISTRAR_TEST_DB_HOST") != "127.0.0.1" {
		return repos
	}
	sqlDB, err := db.OpenSQLDB(cfg)
	if err != nil {
		return repos
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		return repos
	}
	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("running migrations: %v", err)
	}
	pool, err := db.Connect(ctx, cfg)
	if err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "TRUNCATE wrp_entities, wrp_versions CASCADE"); err != nil {
		t.Fatalf("emptying the register: %v", err)
	}
	repos["postgres"] = repository.NewPostgresRepository(pool)
	return repos
}

// The public list shows every organisation: the total is the size of the register, and
// following the cursors reaches all of them, once each, also past the twentieth.
func TestAPI_PublicListShowsEveryOrganisation(t *testing.T) {
	const n = 47
	for name, repo := range publicListRepos(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < n; i++ {
				err := repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: fmt.Sprintf("FR-SIREN-%09d", 500+i), LegalName: fmt.Sprintf("Listed %d", i),
					Country: "FR", Status: model.WRPStatusRegistered,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			_, signer, _ := setupTestServer(t)
			handler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
			handler.SetPublicRateLimit(0)
			router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))

			get := func(target string) map[string]any {
				t.Helper()
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s: %d %s", target, rec.Code, rec.Body.String())
				}
				parsed, err := api.VerifyJWS(rec.Body.String())
				if err != nil {
					t.Fatalf("VerifyJWS: %v", err)
				}
				return parsed.PayloadRaw
			}

			first := get("/wrp?limit=100")
			pagination, _ := first["pagination"].(map[string]any)
			if total, _ := pagination["total"].(float64); int(total) != n {
				t.Fatalf("total = %v, want %d", pagination["total"], n)
			}
			if data, _ := first["data"].([]any); len(data) != n {
				t.Fatalf("one page of 100 holds %d organisations, want %d", len(data), n)
			}

			seen := map[string]bool{}
			target := "/wrp?limit=20"
			for pages := 0; pages < 10; pages++ {
				page := get(target)
				for _, item := range page["data"].([]any) {
					id := item.(map[string]any)["identifier"].(string)
					if seen[id] {
						t.Fatalf("%s listed twice", id)
					}
					seen[id] = true
				}
				meta, _ := page["pagination"].(map[string]any)
				next, _ := meta["next_cursor"].(string)
				if next == "" {
					break
				}
				target = "/wrp?limit=20&cursor=" + next
			}
			if len(seen) != n {
				t.Fatalf("paging reached %d organisations, want %d", len(seen), n)
			}
		})
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// nestedClaimPathBody is a declaration (about 20 KB) whose claim path is nested depth arrays deep.
func nestedClaimPathBody(t *testing.T, identifier string, depth int) []byte {
	t.Helper()
	doc := seedDeclaration(t)
	doc["identifier"] = identifier
	services, _ := doc["services"].([]any)
	if len(services) == 0 {
		t.Fatal("the seed declaration has no service")
	}
	svc := services[0].(map[string]any)
	svc["intendedUses"] = []any{map[string]any{
		"purpose": []any{map[string]any{"lang": "en", "value": "Age check"}},
		"credentials": []any{map[string]any{
			"format": "dc+sd-jwt", "type": "urn:test:1",
			"claims": []any{map[string]any{"path": json.RawMessage(`[` + strings.Repeat("[", depth) + `"x"` + strings.Repeat("]", depth) + `]`)}},
		}},
	}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func postRaw(reg *signInRegister, role string, raw []byte) (int, string) {
	req := reg.NewRequest(role, http.MethodPost, "/wrp?mandateRef=KBIS-1", nil)
	req.Body = nopCloser{strings.NewReader(string(raw))}
	req.ContentLength = int64(len(raw))
	req.Header.Set("Content-Type", "application/json")
	if csrf := reg.Role(role).csrf; csrf != "" && reg.Role(role).cookie != nil {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := reg.Serve(req)
	return rec.Code, rec.Body.String()
}

// A declaration whose nesting is out of proportion is refused with 400 before anything is
// decoded or stored, so that no request is stored that cannot be read again. The account can file
// again, and a declaration of the deepest ordinary shape is still processed.
func TestJSONCreationRouteRefusesADeclarationNestedTooDeeply(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		const deepID = "FR-SIREN-000000182"
		raw := nestedClaimPathBody(t, deepID, 9990)
		if len(raw) > 25<<10 {
			t.Fatalf("the body is %d bytes: not the small body of the report", len(raw))
		}
		if code, body := postRaw(reg, "declarant", raw); code != http.StatusBadRequest || !strings.Contains(body, "nested") {
			t.Errorf("a claim path nested 9,991 deep: HTTP %d %.120q, want 400 that says it is nested too deeply", code, body)
		}
		all, _, err := reg.Repo.ListRequests(repository.RequestFilter{})
		if err != nil {
			t.Fatalf("listing the requests after the refusal: %v", err)
		}
		for _, r := range all {
			if r.WRPIdentifier == deepID {
				t.Errorf("request %s was stored for a refused declaration", r.RequestID)
			}
		}
		if _, _, err := reg.Repo.ListRequests(repository.RequestFilter{SubmittedBy: "alice"}); err != nil {
			t.Errorf("the account cannot list its requests: %v", err)
		}

		// The account files again.
		doc := seedDeclaration(t)
		doc["identifier"] = "FR-SIREN-000000174"
		raw, _ = json.Marshal(doc)
		if code, body := postRaw(reg, "declarant", raw); code >= 500 || code == http.StatusBadRequest || code == http.StatusTooManyRequests {
			t.Errorf("the account files again after a refusal: HTTP %d %.200s", code, body)
		}

		// The deepest ordinary shape, with margin: a claim path of a few nested levels is not refused for its depth.
		code, body := postRaw(reg, "declarant", nestedClaimPathBody(t, "FR-SIREN-000000190", 3))
		if code == http.StatusBadRequest && strings.Contains(body, "nested") {
			t.Errorf("a declaration nested %d levels deep is refused for its depth: %.200s", 3+9, body)
		}
	})
}

// The same bound holds for the declaration of the test API.
func TestTestAPICreateEntityRefusesADeclarationNestedTooDeeply(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "deep", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	// Deep, but within what the decoder itself accepts: only the bound of the route refuses it.
	deep := `[` + strings.Repeat("[", 9900) + `"x"` + strings.Repeat("]", 9900) + `]`
	body := `{"wrp":{"identifier":"` + id + `","legalName":"Deep Example","country":"FR","services":[{"serviceIdentifier":"s","intendedUses":[{"credentials":[{"format":"dc+sd-jwt","type":"urn:test:1","claims":[{"path":` + deep + `}]}]}]}]}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/test/entities", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nested") {
		t.Errorf("HTTP %d %.160q, want 400 that says it is nested too deeply", rec.Code, rec.Body.String())
	}
	all, _, err := env.repo.ListRequests(repository.RequestFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if r.WRPIdentifier == id {
			t.Errorf("request %s was stored", r.RequestID)
		}
	}
}

// With PostgreSQL the same declaration is refused and leaves nothing that a listing of the
// account's requests would trip on.
func TestJSONCreationRouteRefusesADeclarationNestedTooDeeply_PostgreSQL(t *testing.T) {
	repos := publicListRepos(t)
	repo, ok := repos["postgres"]
	if !ok {
		t.Skip("PostgreSQL is not reachable")
	}
	const account = "deep-filer@example.org"
	_, signer, _ := setupTestServer(t)
	h := api.NewAPIHandler(repo, signer, "http://localhost:8080")
	post := func(raw []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(auth.WithSession(req.Context(), &model.User{Username: account, Role: model.RoleDeclarant}, ""))
		rec := httptest.NewRecorder()
		h.HandleCreateWRP(rec, req)
		return rec
	}
	rec := post(nestedClaimPathBody(t, "FR-SIREN-000000182", 9990))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("HTTP %d %.160q, want 400", rec.Code, rec.Body.String())
	}
	if _, _, err := repo.ListRequests(repository.RequestFilter{SubmittedBy: account}); err != nil {
		t.Errorf("the account's requests cannot be listed after the refusal: %v", err)
	}
	if n, err := repository.CountOpenIdentityRequests(repo, account); err != nil || n != 0 {
		t.Errorf("open requests after the refusal: %d, %v; want 0", n, err)
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestGoogleOIDC_Scenarios(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("creating file repository: %v", err)
	}

	accountSvc := auth.NewAccountService(repo)
	ctx := context.Background()

	// Setup fake Google OIDC server
	mockGoogle := newMockOIDCServer(t, "")
	defer mockGoogle.server.Close()

	cfg := config.DefaultConfig()
	cfg.Server.PublicURL = "https://registrar.example.org"
	cfg.AuthMode = "oidc"
	cfg.Session.TTL = 480
	cfg.Session.IdleTimeout = 30

	googleClientID := "000000000000-example.apps.googleusercontent.com"
	cfg.OIDC.Providers = map[string]*config.OIDCProviderConfig{
		"google": {
			Enabled:      true,
			Name:         "Google",
			Issuer:       mockGoogle.issuer,
			ClientID:     googleClientID,
			ClientSecret: "mock-google-client-secret-test",
			RedirectURI:  "https://registrar.example.org/oidc/google/callback",
			AllowedHd:    []string{}, // No restriction by default (all domains allowed)
		},
	}

	svc := NewService(repo, cfg, nil)

	// Helper to simulate callback request
	executeGoogleCallback := func(t *testing.T, idToken string, state, nonce string) *httptest.ResponseRecorder {
		t.Helper()
		mockGoogle.tokenResp = &TokenResponse{
			IDToken:     idToken,
			AccessToken: "mock-access-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		}

		flow := FlowState{
			ProviderID:   "google",
			State:        state,
			Nonce:        nonce,
			CodeVerifier: "mock-code-verifier-google-12345",
			TargetURL:    "/declarant",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  flowCookieName("google", true), // the public URL of this test is https
			Value: testSignedFlow(t, svc, flowBytes),
		}

		req := httptest.NewRequest(http.MethodGet, "/oidc/google/callback?code=mock-auth-code&state="+state, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		return rec
	}

	// -------------------------------------------------------------------------
	// Scenario 1: janedoe@example.org, email_verified=true, admin invited with Google
	//             -> (iss, sub) link then login OK (303 See Other, active, session)
	// -------------------------------------------------------------------------
	t.Run("1. janedoe@example.org, email_verified=true, admin invited with Google -> link then login OK", func(t *testing.T) {
		// Bootstrap the first admin, invited with the Google provider
		adminUser, err := accountSvc.BootstrapAdmin(ctx, "janedoe@example.org", "janedoe", "Jane Doe", "google")
		if err != nil {
			t.Fatalf("BootstrapAdmin failed: %v", err)
		}
		if adminUser.Status != model.UserStatusInvited {
			t.Fatalf("expected status 'invited', got: %s", adminUser.Status)
		}
		if len(adminUser.AllowedProviders) != 1 || adminUser.AllowedProviders[0] != "google" {
			t.Fatalf("expected AllowedProviders ['google'], got: %v", adminUser.AllowedProviders)
		}
		if adminUser.Role != model.RoleAdmin {
			t.Fatalf("expected role 'admin', got: %s", adminUser.Role)
		}

		now := time.Now().Unix()
		emailVerified := true
		state := "state-google-scen-1"
		nonce := "nonce-google-scen-1"
		subGoogle := "google-sub-janedoe-001"

		idToken := mockGoogle.signClaims(t, map[string]any{
			"iss":            mockGoogle.issuer,
			"sub":            subGoogle,
			"aud":            googleClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          nonce,
			"email":          "janedoe@example.org",
			"email_verified": &emailVerified,
			"name":           "Jane Doe",
		})

		rec := executeGoogleCallback(t, idToken, state, nonce)

		if rec.Code != http.StatusSeeOther {
			t.Fatalf("expected HTTP 303 (See Other), got %d: %s", rec.Code, rec.Body.String())
		}

		// Check the session cookie
		cookies := rec.Result().Cookies()
		var sessionFound bool
		for _, c := range cookies {
			if c.Name == SessionCookieName && c.Value != "" {
				sessionFound = true
				break
			}
		}
		if !sessionFound {
			t.Fatalf("session cookie '%s' missing from the response", SessionCookieName)
		}

		// Check the state transition and the link in the database
		updatedUser, err := repo.GetUser("janedoe")
		if err != nil || updatedUser == nil {
			t.Fatalf("user janedoe not found in the database after login: %v", err)
		}
		if updatedUser.Status != model.UserStatusActive {
			t.Fatalf("user status after first login: expected 'active', got: %s", updatedUser.Status)
		}
		if updatedUser.LastLoginAt == nil {
			t.Fatal("LastLoginAt not set after successful login")
		}

		// Check the (iss, sub) link in the account identities
		linkedUser, err := repo.GetUserByIdentity("google", mockGoogle.issuer, subGoogle)
		if err != nil || linkedUser == nil {
			t.Fatalf("Google identity link (iss=%s, sub=%s) not found in the database: %v", mockGoogle.issuer, subGoogle, err)
		}
		if linkedUser.ID != adminUser.ID {
			t.Fatalf("identity linked to the wrong user: expected %s, got %s", adminUser.ID, linkedUser.ID)
		}
		t.Logf("✓ Admin account '%s' activated and linked to Google (sub=%s, iss=%s)", updatedUser.Email, subGoogle, mockGoogle.issuer)
	})

	// The documented command without --provider creates an invited account, which the first
	// sign-in links and activates.
	t.Run("1b. bootstrap without a provider -> first sign-in links the identity", func(t *testing.T) {
		adminUser, err := accountSvc.BootstrapAdmin(ctx, "first.admin@example.org", "first.admin", "First Admin")
		if err != nil {
			t.Fatalf("BootstrapAdmin failed: %v", err)
		}
		if adminUser.Status != model.UserStatusInvited {
			t.Fatalf("status after bootstrap without a provider = %q, want invited", adminUser.Status)
		}
		now := time.Now().Unix()
		emailVerified := true
		idToken := mockGoogle.signClaims(t, map[string]any{
			"iss": mockGoogle.issuer, "sub": "google-sub-first-admin", "aud": googleClientID,
			"exp": now + 3600, "iat": now, "nonce": "nonce-google-1b",
			"email": "first.admin@example.org", "email_verified": &emailVerified, "name": "First Admin",
		})
		rec := executeGoogleCallback(t, idToken, "state-google-1b", "nonce-google-1b")
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("first sign-in: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
		}
		got, err := repo.GetUser(adminUser.ID)
		if err != nil || got.Status != model.UserStatusActive {
			t.Fatalf("account after the first sign-in: %+v (%v), want active", got, err)
		}
		if linked, err := repo.GetUserByIdentity("google", mockGoogle.issuer, "google-sub-first-admin"); err != nil || linked == nil || linked.ID != adminUser.ID {
			t.Fatalf("the identity is not linked to the account: %v", err)
		}
	})

	// -------------------------------------------------------------------------
	// Scenario 2: email_verified=false -> refused (403 Forbidden)
	// -------------------------------------------------------------------------
	t.Run("2. email_verified=false -> refused", func(t *testing.T) {
		now := time.Now().Unix()
		emailVerified := false
		state := "state-google-scen-2"
		nonce := "nonce-google-scen-2"

		idToken := mockGoogle.signClaims(t, map[string]any{
			"iss":            mockGoogle.issuer,
			"sub":            "google-sub-unverified",
			"aud":            googleClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          nonce,
			"email":          "janedoe@example.org",
			"email_verified": &emailVerified,
		})

		rec := executeGoogleCallback(t, idToken, state, nonce)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 (Forbidden) for email_verified=false, got %d: %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "verified") {
			t.Fatalf("the browser must get a generic message, got: %s", rec.Body.String())
		}
		t.Logf("✓ Correctly rejected email_verified=false (HTTP %d: %s)", rec.Code, strings.TrimSpace(rec.Body.String()))
	})

	// -------------------------------------------------------------------------
	// Scenario 3: valid Google account but no registrar account -> refused
	// -------------------------------------------------------------------------
	t.Run("3. Valid Google account but no registrar account -> refused", func(t *testing.T) {
		now := time.Now().Unix()
		emailVerified := true
		state := "state-google-scen-3"
		nonce := "nonce-google-scen-3"

		idToken := mockGoogle.signClaims(t, map[string]any{
			"iss":            mockGoogle.issuer,
			"sub":            "google-sub-unknown-999",
			"aud":            googleClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          nonce,
			"email":          "unknown.user@example.org",
			"email_verified": &emailVerified,
		})

		rec := executeGoogleCallback(t, idToken, state, nonce)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 (Forbidden) for an uninvited account, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "no account is registered for the address unknown.user@example.org") {
			t.Fatalf("Message de rejet inattendu: %s", rec.Body.String())
		}
		t.Logf("✓ Correctly rejected account without prior invitation (HTTP %d: %s)", rec.Code, strings.TrimSpace(rec.Body.String()))
	})

	// -------------------------------------------------------------------------
	// Scenario 4: invited account without Google as an allowed provider -> refused
	// -------------------------------------------------------------------------
	t.Run("4. Invited account without Google as an allowed provider -> refused", func(t *testing.T) {
		// Create an invited user whose only allowed provider is Entra ID
		userEntraOnly := &model.User{
			ID:               "usr-invited-entraid-only",
			Username:         "user.entraid@domain.example",
			Email:            "user.entraid@domain.example",
			DisplayName:      "Utilisateur Entra Seul",
			Role:             model.RoleDeclarant,
			Status:           model.UserStatusInvited,
			AllowedProviders: []string{"entraid"},
			CreatedAt:        time.Now().UTC(),
			UpdatedAt:        time.Now().UTC(),
		}
		if err := repo.SaveUser(userEntraOnly); err != nil {
			t.Fatalf("SaveUser failed: %v", err)
		}

		now := time.Now().Unix()
		emailVerified := true
		state := "state-google-scen-4"
		nonce := "nonce-google-scen-4"

		idToken := mockGoogle.signClaims(t, map[string]any{
			"iss":            mockGoogle.issuer,
			"sub":            "google-sub-entraid-attempt",
			"aud":            googleClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          nonce,
			"email":          "user.entraid@domain.example",
			"email_verified": &emailVerified,
		})

		rec := executeGoogleCallback(t, idToken, state, nonce)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 (Forbidden) for a disallowed Google provider, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "provider google is not allowed for this account") {
			t.Fatalf("Message de rejet inattendu: %s", rec.Body.String())
		}
		t.Logf("✓ Correctly rejected disallowed provider (HTTP %d: %s)", rec.Code, strings.TrimSpace(rec.Body.String()))
	})
}

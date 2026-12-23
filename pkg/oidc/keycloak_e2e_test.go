// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

//go:build keycloak_e2e

package oidc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// loadKeycloakEnv loads the local generated secrets from .secrets/keycloak-test.env or OS environment.
// The file is not in a fresh clone: scripts/setup-keycloak.sh creates it and starts Keycloak.
func loadKeycloakEnv(t *testing.T) map[string]string {
	t.Helper()
	env := make(map[string]string)

	// Try finding .secrets/keycloak-test.env by walking up
	dir, err := os.Getwd()
	if err == nil {
		for {
			envPath := filepath.Join(dir, ".secrets", "keycloak-test.env")
			if f, err := os.Open(envPath); err == nil {
				defer f.Close()
				scanner := bufio.NewScanner(f)
				for scanner.Scan() {
					line := strings.TrimSpace(scanner.Text())
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					parts := strings.SplitN(line, "=", 2)
					if len(parts) == 2 {
						env[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
					}
				}
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	// Fallback to os.Getenv
	for _, key := range []string{
		"KEYCLOAK_CLIENT_SECRET",
		"KEYCLOAK_ADMIN_PASSWORD",
		"KEYCLOAK_OPERATOR_PASSWORD",
		"KEYCLOAK_DECLARANT_PASSWORD",
		"KEYCLOAK_UNVERIFIED_PASSWORD",
	} {
		if val := os.Getenv(key); val != "" {
			env[key] = val
		}
	}

	if env["KEYCLOAK_CLIENT_SECRET"] == "" {
		t.Fatalf("KEYCLOAK_CLIENT_SECRET not found in .secrets/keycloak-test.env or in the environment variables: run scripts/setup-keycloak.sh (make test-keycloak-e2e does) to create the file and start Keycloak")
	}

	return env
}

// performDirectGrantRequest executes a Resource Owner Password Credentials grant to Keycloak's token endpoint.
func performDirectGrantRequest(tokenEndpoint, clientID, clientSecret, username, password string) (*TokenResponse, int, error) {
	data := url.Values{}
	data.Set("grant_type", "password")
	data.Set("client_id", clientID)
	data.Set("client_secret", clientSecret)
	data.Set("username", username)
	data.Set("password", password)
	data.Set("scope", "openid profile email")

	req, err := http.NewRequest(http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("token endpoint HTTP %d: %s", resp.StatusCode, string(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decoding token response: %w", err)
	}

	return &tok, resp.StatusCode, nil
}

func TestKeycloakE2E(t *testing.T) {
	env := loadKeycloakEnv(t)

	keycloakBase := os.Getenv("KEYCLOAK_BASE_URL")
	if keycloakBase == "" {
		keycloakBase = "http://localhost:8081"
	}
	issuer := keycloakBase + "/realms/eudi"
	clientID := "eudi-registrar"
	clientSecret := env["KEYCLOAK_CLIENT_SECRET"]

	// 1. Verify Keycloak connectivity & OpenID discovery
	discoveryURL := issuer + "/.well-known/openid-configuration"
	discoResp, err := http.Get(discoveryURL)
	if err != nil {
		t.Fatalf("cannot reach Keycloak at %s: %v. Make sure docker-compose up -d keycloak is running.", discoveryURL, err)
	}
	discoResp.Body.Close()
	if discoResp.StatusCode != http.StatusOK {
		t.Fatalf("Keycloak discovery HTTP code: %d", discoResp.StatusCode)
	}

	// 2. Setup Registrar OIDC Provider & Service
	cfg := &config.Config{
		Server: config.ServerConfig{
			PublicURL: "http://localhost:8080",
		},
		OIDC: config.OIDCConfig{
			Providers: map[string]*config.OIDCProviderConfig{
				ProviderKeycloak: {
					Enabled:      true,
					Issuer:       issuer,
					ClientID:     clientID,
					ClientSecret: clientSecret,
					RedirectURI:  "http://localhost:8080/oidc/callback/keycloak",
				},
			},
		},
	}

	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("creating file repository: %v", err)
	}

	// Provision pre-existing accounts in registrar internal DB (source of truth)
	_ = repo.SaveUser(&model.User{
		ID:               "usr-admin",
		Username:         "admin@example.org",
		DisplayName:      "Admin EUDI",
		Email:            "admin@example.org",
		Role:             model.RoleAdmin,
		Status:           model.UserStatusActive,
		AllowedProviders: []string{ProviderKeycloak},
	})
	_ = repo.SaveUser(&model.User{
		ID:               "usr-operator",
		Username:         "operator@example.org",
		DisplayName:      "EUDI Operator",
		Email:            "operator@example.org",
		Role:             model.RoleOperator,
		Status:           model.UserStatusActive,
		AllowedProviders: []string{ProviderKeycloak},
	})
	_ = repo.SaveUser(&model.User{
		ID:               "usr-declarant",
		Username:         "declarant@acme-bank.example",
		DisplayName:      "ACME Declarant",
		Email:            "declarant@acme-bank.example",
		Role:             model.RoleDeclarant,
		Status:           model.UserStatusActive,
		AllowedProviders: []string{ProviderKeycloak},
	})

	svc := NewService(repo, cfg, nil)
	provider := svc.GetProvider(ProviderKeycloak)
	if provider == nil {
		t.Fatalf("Keycloak provider not instantiated")
	}

	tokenEndpoint := issuer + "/protocol/openid-connect/token"
	ctx := context.Background()

	// -------------------------------------------------------------
	// Case 1: real admin login via Keycloak
	// -------------------------------------------------------------
	t.Run("1_Admin_Login_Real_Keycloak_Success", func(t *testing.T) {
		tok, status, err := performDirectGrantRequest(
			tokenEndpoint, clientID, clientSecret,
			"admin@example.org", env["KEYCLOAK_ADMIN_PASSWORD"],
		)
		if err != nil {
			t.Fatalf("admin login failed on Keycloak (status %d): %v", status, err)
		}
		if tok.IDToken == "" {
			t.Fatalf("Keycloak returned no id_token for admin")
		}

		claims, err := provider.VerifyIDToken(ctx, tok.IDToken, "")
		if err != nil {
			t.Fatalf("VerifyIDToken validation of admin id_token: %v", err)
		}

		if claims.Email != "admin@example.org" {
			t.Errorf("expected email admin@example.org, got %s", claims.Email)
		}
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			t.Errorf("expected email_verified true for admin")
		}

		// Reconcile user with registrar repository
		dummyReq, _ := http.NewRequest(http.MethodGet, "/oidc/callback/keycloak", nil)
		user, err := svc.reconcileUser(dummyReq, ProviderKeycloak, claims)
		if err != nil {
			t.Fatalf("Reconciliation utilisateur admin: %v", err)
		}
		if user.Role != model.RoleAdmin {
			t.Errorf("expected role %s, got %s", model.RoleAdmin, user.Role)
		}
		t.Logf("✓ Admin authenticated through real Keycloak (user_id=%s, role=%s)", user.ID, user.Role)
	})

	// -------------------------------------------------------------
	// Case 2: real operator login via Keycloak
	// -------------------------------------------------------------
	t.Run("2_Operator_Login_Real_Keycloak_Success", func(t *testing.T) {
		tok, status, err := performDirectGrantRequest(
			tokenEndpoint, clientID, clientSecret,
			"operator@example.org", env["KEYCLOAK_OPERATOR_PASSWORD"],
		)
		if err != nil {
			t.Fatalf("operator login failed on Keycloak (status %d): %v", status, err)
		}

		claims, err := provider.VerifyIDToken(ctx, tok.IDToken, "")
		if err != nil {
			t.Fatalf("VerifyIDToken validation of operator id_token: %v", err)
		}

		if claims.Email != "operator@example.org" {
			t.Errorf("expected email operator@example.org, got %s", claims.Email)
		}
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			t.Errorf("expected email_verified true for operator")
		}

		dummyReq, _ := http.NewRequest(http.MethodGet, "/oidc/callback/keycloak", nil)
		user, err := svc.reconcileUser(dummyReq, ProviderKeycloak, claims)
		if err != nil {
			t.Fatalf("operator user reconciliation: %v", err)
		}
		if user.Role != model.RoleOperator {
			t.Errorf("expected role %s, got %s", model.RoleOperator, user.Role)
		}
		t.Logf("✓ Operator authenticated through real Keycloak (user_id=%s, role=%s)", user.ID, user.Role)
	})

	// -------------------------------------------------------------
	// Case 3: real declarant login via Keycloak
	// -------------------------------------------------------------
	t.Run("3_Declarant_Login_Real_Keycloak_Success", func(t *testing.T) {
		tok, status, err := performDirectGrantRequest(
			tokenEndpoint, clientID, clientSecret,
			"declarant@acme-bank.example", env["KEYCLOAK_DECLARANT_PASSWORD"],
		)
		if err != nil {
			t.Fatalf("declarant login failed on Keycloak (status %d): %v", status, err)
		}

		claims, err := provider.VerifyIDToken(ctx, tok.IDToken, "")
		if err != nil {
			t.Fatalf("VerifyIDToken validation of declarant id_token: %v", err)
		}

		if claims.Email != "declarant@acme-bank.example" {
			t.Errorf("expected email declarant@acme-bank.example, got %s", claims.Email)
		}
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			t.Errorf("expected email_verified true for declarant")
		}

		dummyReq, _ := http.NewRequest(http.MethodGet, "/oidc/callback/keycloak", nil)
		user, err := svc.reconcileUser(dummyReq, ProviderKeycloak, claims)
		if err != nil {
			t.Fatalf("declarant user reconciliation: %v", err)
		}
		if user.Role != model.RoleDeclarant {
			t.Errorf("expected role %s, got %s", model.RoleDeclarant, user.Role)
		}
		t.Logf("✓ Declarant authenticated through real Keycloak (user_id=%s, role=%s)", user.ID, user.Role)
	})

	// -------------------------------------------------------------
	// Case 4: nonexistent account refused
	// -------------------------------------------------------------
	t.Run("4_NonExistent_Account_Rejected", func(t *testing.T) {
		// Sub-case A: does not exist in Keycloak
		_, status, err := performDirectGrantRequest(
			tokenEndpoint, clientID, clientSecret,
			"nonexistent@example.org", "BadPassword123!",
		)
		if err == nil {
			t.Fatalf("an account that does not exist in Keycloak should have failed")
		}
		if status != http.StatusUnauthorized && status != http.StatusBadRequest {
			t.Errorf("unexpected HTTP status for an account that does not exist in Keycloak: %d", status)
		}
		t.Logf("✓ Account missing from Keycloak refused (HTTP %d, %v)", status, err)

		// Sub-case B: exists in Keycloak but not in the registrar (not provisioned)
		// Simulate a valid identity received from the IdP for an e-mail unknown to the registrar
		unprovisionedClaims := &IDTokenClaims{
			Issuer:   issuer,
			Subject:  "sub-unprovisioned-999",
			Audience: clientID,
			Email:    "unprovisioned-person@unknown.example",
		}
		dummyReq, _ := http.NewRequest(http.MethodGet, "/oidc/callback/keycloak", nil)
		_, errReconcile := svc.reconcileUser(dummyReq, ProviderKeycloak, unprovisionedClaims)
		if errReconcile == nil {
			t.Fatalf("access should have been refused for an account not registered in the registrar")
		}
		if !strings.Contains(errReconcile.Error(), "no account is registered") {
			t.Errorf("unexpected error message for an unprovisioned account: %v", errReconcile)
		}
		t.Logf("✓ Account not provisioned in the registrar refused: %v", errReconcile)
	})

	// -------------------------------------------------------------
	// Case 5: email_verified=false refused
	// -------------------------------------------------------------
	t.Run("5_Email_Not_Verified_Rejected", func(t *testing.T) {
		tok, status, err := performDirectGrantRequest(
			tokenEndpoint, clientID, clientSecret,
			"unverified@example.org", env["KEYCLOAK_UNVERIFIED_PASSWORD"],
		)
		if err != nil {
			t.Fatalf("Keycloak token request failed for unverified (status %d): %v", status, err)
		}
		if tok.IDToken == "" {
			t.Fatalf("no id_token received for unverified")
		}

		// Strict validation through VerifyIDToken
		_, verifyErr := provider.VerifyIDToken(ctx, tok.IDToken, "")
		if verifyErr == nil {
			t.Fatalf("VerifyIDToken should have rejected the token with email_verified=false")
		}

		if !errors.Is(verifyErr, ErrEmailNotVerified) {
			t.Errorf("expected error %v, got: %v", ErrEmailNotVerified, verifyErr)
		}
		t.Logf("✓ Token with email_verified=false rejected by VerifyIDToken: %v", verifyErr)
	})
}

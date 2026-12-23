// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// APIKeyPrefix marks registrar API keys so the middleware can recognise them
// without querying the database for every bearer token.
const APIKeyPrefix = "rk_"

// MaxAPIKeyDays bounds the lifetime of an API key.
const MaxAPIKeyDays = 365

// APIKeyContextKey is set in the request context when the caller authenticated with an API key.
const APIKeyContextKey contextKey = "auth_api_key"

// HashAPIKey returns the hex SHA-256 of a clear API key.
func HashAPIKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CreateAPIKey creates a key for the account identified by idOrEmail and returns
// the clear secret, which is never stored and cannot be retrieved again.
func CreateAPIKey(repo repository.Repository, idOrEmail, name, createdBy string, days int) (string, *model.APIKey, error) {
	if repo == nil {
		return "", nil, errors.New("repository is required")
	}
	if days <= 0 {
		days = 30
	}
	if days > MaxAPIKeyDays {
		return "", nil, fmt.Errorf("api key lifetime is limited to %d days", MaxAPIKeyDays)
	}
	user, err := repo.GetUser(idOrEmail)
	if err != nil || user == nil {
		user, err = repo.GetUserByEmail(idOrEmail)
	}
	if err != nil || user == nil {
		return "", nil, fmt.Errorf("account %q not found", idOrEmail)
	}
	if user.Status == model.UserStatusDisabled {
		return "", nil, fmt.Errorf("account %q is disabled", idOrEmail)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generating api key: %w", err)
	}
	secret := APIKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)

	idRaw := make([]byte, 8)
	if _, err := rand.Read(idRaw); err != nil {
		return "", nil, fmt.Errorf("generating api key id: %w", err)
	}
	if strings.TrimSpace(name) == "" {
		name = "api"
	}
	now := time.Now().UTC()
	userRef := user.ID
	if userRef == "" { // file-mode seed accounts have no id; GetUser accepts usernames too
		userRef = user.Username
	}
	key := &model.APIKey{
		ID:        "ak-" + hex.EncodeToString(idRaw),
		UserID:    userRef,
		Name:      strings.TrimSpace(name),
		TokenHash: HashAPIKey(secret),
		Prefix:    secret[:len(APIKeyPrefix)+6],
		CreatedAt: now,
		CreatedBy: createdBy,
		ExpiresAt: now.AddDate(0, 0, days),
	}
	if err := repo.SaveAPIKey(key); err != nil {
		return "", nil, fmt.Errorf("saving api key: %w", err)
	}
	// A key is delivered only with its audit row: without it the key is revoked and not returned.
	if err := repository.RecordAudit(repo, &model.AuditEntry{
		Timestamp:  now,
		Actor:      createdBy,
		Role:       model.RoleAdmin,
		Action:     "API_KEY_CREATED",
		TargetType: "USER",
		TargetID:   userRef,
		Details: map[string]string{
			"keyId":     key.ID,
			"name":      key.Name,
			"expiresAt": key.ExpiresAt.Format(time.RFC3339),
		},
	}); err != nil {
		if rerr := repo.RevokeAPIKey(key.ID, now); rerr != nil {
			return "", nil, fmt.Errorf("api key %s could not be revoked after its audit row failed: %w", key.ID, rerr)
		}
		return "", nil, ErrAuditUnavailable
	}
	return secret, key, nil
}

// ResolveAPIKey checks a clear API key and returns its account.
func ResolveAPIKey(repo repository.Repository, secret string, now time.Time) (*model.User, *model.APIKey, error) {
	if !strings.HasPrefix(secret, APIKeyPrefix) {
		return nil, nil, ErrUnauthorized
	}
	key, err := repo.GetAPIKeyByHash(HashAPIKey(secret))
	if err != nil || key == nil {
		return nil, nil, ErrUnauthorized
	}
	if key.RevokedAt != nil || !now.Before(key.ExpiresAt) {
		return nil, nil, ErrUnauthorized
	}
	if key.UserID == "" {
		return nil, nil, ErrUnauthorized
	}
	user, err := repo.GetUser(key.UserID)
	if err != nil || user == nil || user.EffectiveStatus() != model.UserStatusActive {
		// Only an active account holds working keys: a disabled one, or one put back to the
		// invited state (re-invitation), does not.
		return nil, nil, ErrUnauthorized
	}
	return user, key, nil
}

// APIKeyMiddleware authenticates "Authorization: Bearer rk_..." requests.
// A presented but invalid API key is rejected with 401 instead of falling back
// to an anonymous request, so that a script never silently runs unauthenticated.
func APIKeyMiddleware(repo repository.Repository, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		parts := strings.SplitN(hdr, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(strings.TrimSpace(parts[1]), APIKeyPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		now := time.Now().UTC()
		user, key, err := ResolveAPIKey(repo, strings.TrimSpace(parts[1]), now)
		if err != nil {
			NoteCredentialRefused(r.Context()) // the key was looked up and refused
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid, expired or revoked API key"}`))
			return
		}
		_ = repo.TouchAPIKey(key.ID, now)
		// An API key is not a browser session: nothing binds a CSRF token to it.
		ctx := WithSession(r.Context(), user, "")
		ctx = context.WithValue(ctx, APIKeyContextKey, key)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// APIKeyFromContext returns the API key used for the request, or nil for a browser session.
func APIKeyFromContext(ctx context.Context) *model.APIKey {
	if k, ok := ctx.Value(APIKeyContextKey).(*model.APIKey); ok {
		return k
	}
	return nil
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

type contextKey string

const (
	UserContextKey contextKey = "auth_user"
	// cookieSessionContextKey holds the value of the session cookie that authenticated the request.
	cookieSessionContextKey contextKey = "auth_cookie_session"
	// bearerContextKey marks a request authenticated by a bearer credential, not by a cookie.
	bearerContextKey contextKey = "auth_bearer"
)

// WithSession returns a context carrying the authenticated user. cookieValue is the value of the
// session cookie that authenticated the request, or "" when the request was authenticated some
// other way (bearer token, API key): the CSRF token and the CSRF rules of the JSON endpoints
// depend on it, so every middleware that puts a user in the context goes through here.
func WithSession(ctx context.Context, user *model.User, cookieValue string) context.Context {
	ctx = context.WithValue(ctx, UserContextKey, user)
	ctx = context.WithValue(ctx, bearerContextKey, cookieValue == "")
	return context.WithValue(ctx, cookieSessionContextKey, cookieValue)
}

// CookieSessionFromContext returns the value of the session cookie that authenticated the
// request, or "" when the request is anonymous or was not authenticated by a cookie.
func CookieSessionFromContext(ctx context.Context) string {
	v, _ := ctx.Value(cookieSessionContextKey).(string)
	return v
}

// AuthenticatedByBearer reports whether the request is authenticated by a bearer credential (an
// API key or the bearer token of the mock sign-in) and not by a session cookie. Such a request has
// no browser session, so no CSRF token is bound to it.
func AuthenticatedByBearer(ctx context.Context) bool {
	b, _ := ctx.Value(bearerContextKey).(bool)
	return b && UserFromContext(ctx) != nil
}

// MarkSessionResolved records, on a request that goes through a session middleware, that the
// middleware has decided what authenticates it. When it authenticated nobody by cookie the
// binding is "": from then on no session cookie of the request decides a CSRF token.
func MarkSessionResolved(ctx context.Context) context.Context {
	if _, ok := ctx.Value(cookieSessionContextKey).(string); ok {
		return ctx
	}
	return context.WithValue(ctx, cookieSessionContextKey, "")
}

type sessionLookupRefusedKey struct{}

// RefuseSessionLookup marks a request whose session cookie must not be looked up in the storage:
// its client address is over the public rate limit.
func RefuseSessionLookup(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionLookupRefusedKey{}, true)
}

// SessionLookupRefused reports whether RefuseSessionLookup was called on the context.
func SessionLookupRefused(ctx context.Context) bool {
	b, _ := ctx.Value(sessionLookupRefusedKey{}).(bool)
	return b
}

type credentialLookupKey struct{}

// CredentialLookup is filled in by the authentication middlewares of a request that the limit on
// refused credentials watches: it records that a session cookie or token was actually looked up
// and rejected. A request whose cookie was never looked up (a static file) is not a refused one.
type CredentialLookup struct{ refused atomic.Bool }

// Refused reports whether a credential of the request was looked up and rejected.
func (c *CredentialLookup) Refused() bool { return c.refused.Load() }

// WithCredentialLookup returns a context in which the middlewares report their rejections.
func WithCredentialLookup(ctx context.Context) (context.Context, *CredentialLookup) {
	c := &CredentialLookup{}
	return context.WithValue(ctx, credentialLookupKey{}, c), c
}

// NoteCredentialRefused is called by a middleware that looked a session credential up and
// rejected it.
func NoteCredentialRefused(ctx context.Context) {
	if c, _ := ctx.Value(credentialLookupKey{}).(*CredentialLookup); c != nil {
		c.refused.Store(true)
	}
}

// sessionResolved reports whether a session middleware handled the request.
func sessionResolved(ctx context.Context) (cookieValue string, ok bool) {
	cookieValue, ok = ctx.Value(cookieSessionContextKey).(string)
	return cookieValue, ok
}

var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
)

// Service provides mock authentication and access control.
type Service struct {
	repo      repository.Repository
	secretKey []byte
}

// SessionToken represents a signed mock session token.
type SessionToken struct {
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
}

// NewService creates an auth Service.
func NewService(repo repository.Repository, secretKey string) *Service {
	var key []byte
	if secretKey == "" {
		// No configured secret: use a random per-process key (tokens do not survive a restart).
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			panic(fmt.Sprintf("auth: cannot generate a random HMAC key: %v", err))
		}
	} else {
		key = DeriveKey(secretKey, authHMACLabel)
	}
	return &Service{
		repo:      repo,
		secretKey: key,
	}
}

// authHMACLabel separates the HMAC key of mock session tokens and CSRF tokens from the
// key-encryption key it is derived from.
const authHMACLabel = "eudi-registrar/auth-hmac/v1"

// DeriveKey derives a 32-byte key from a secret and a purpose label with HKDF-SHA256 (RFC 5869,
// empty salt, one output block), so that distinct uses of the same secret get unrelated keys.
func DeriveKey(secret, label string) []byte {
	ext := hmac.New(sha256.New, make([]byte, sha256.Size))
	ext.Write([]byte(secret))
	prk := ext.Sum(nil)

	exp := hmac.New(sha256.New, prk)
	exp.Write([]byte(label))
	exp.Write([]byte{0x01})
	return exp.Sum(nil)
}

// Authenticate verifies that the username exists and issues a session token.
func (s *Service) Authenticate(username string) (string, *model.User, error) {
	u, err := s.repo.GetUser(username)
	if err != nil {
		return "", nil, fmt.Errorf("user %s not found: %w", username, ErrUnauthorized)
	}
	if u.EffectiveStatus() != model.UserStatusActive {
		return "", nil, fmt.Errorf("user %s is not active: %w", username, ErrUnauthorized)
	}

	token := SessionToken{
		Username:  u.Username,
		Role:      u.Role,
		IssuedAt:  time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}

	raw, err := json.Marshal(token)
	if err != nil {
		return "", nil, err
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	sig := s.sign(payloadB64)
	tokenStr := fmt.Sprintf("%s.%s", payloadB64, sig)

	return tokenStr, u, nil
}

// VerifyToken validates a session token string and returns the associated User.
func (s *Service) VerifyToken(tokenStr string) (*model.User, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 2 {
		return nil, ErrUnauthorized
	}

	payloadB64, sig := parts[0], parts[1]
	expectedSig := s.sign(payloadB64)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return nil, ErrUnauthorized
	}

	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, ErrUnauthorized
	}

	var token SessionToken
	if err := json.Unmarshal(raw, &token); err != nil {
		return nil, ErrUnauthorized
	}

	if time.Now().UTC().After(token.ExpiresAt) {
		return nil, errors.New("token expired")
	}

	u, err := s.repo.GetUser(token.Username)
	if err != nil {
		return nil, ErrUnauthorized
	}
	// A token issued before the account was disabled, or put back to the invited state, stops
	// working at once.
	if u.EffectiveStatus() != model.UserStatusActive {
		return nil, ErrUnauthorized
	}

	return u, nil
}

func (s *Service) sign(msg string) string {
	mac := hmac.New(sha256.New, s.secretKey)
	mac.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Middleware extracts the session token from Authorization header or cookie.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tokenStr string
		fromCookie := false

		// 1. Authorization: Bearer <token>
		if authHdr := r.Header.Get("Authorization"); authHdr != "" {
			parts := strings.SplitN(authHdr, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
				tokenStr = parts[1]
			}
		}

		// 2. Cookie fallback
		if tokenStr == "" {
			if cookie, err := r.Cookie("session_token"); err == nil {
				tokenStr = cookie.Value
				fromCookie = true
			}
		}

		if tokenStr != "" {
			if u, err := s.VerifyToken(tokenStr); err == nil {
				binding := ""
				if fromCookie {
					binding = tokenStr
				}
				r = r.WithContext(WithSession(r.Context(), u, binding))
			} else {
				NoteCredentialRefused(r.Context())
			}
		}
		r = r.WithContext(MarkSessionResolved(r.Context()))

		next.ServeHTTP(w, r)
	})
}

// UserFromContext retrieves the authenticated User from context, or nil.
func UserFromContext(ctx context.Context) *model.User {
	if val := ctx.Value(UserContextKey); val != nil {
		if u, ok := val.(*model.User); ok {
			return u
		}
	}
	return nil
}

// RequireRole checks that the caller has one of the required roles.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	roleSet := make(map[string]bool)
	for _, r := range roles {
		roleSet[r] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := UserFromContext(r.Context())
			if u == nil {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			if !roleSet[u.Role] {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IsStaff reports whether the user is a registrar operator or administrator.
func IsStaff(user *model.User) bool {
	if user == nil {
		return false
	}
	return strings.EqualFold(user.Role, model.RoleOperator) || strings.EqualFold(user.Role, model.RoleAdmin)
}

// IsDeclarant reports whether the user holds the declarant role.
func IsDeclarant(user *model.User) bool {
	return user != nil && strings.EqualFold(user.Role, model.RoleDeclarant)
}

// CanAccessRequest verifies that the user can read a registration request:
//   - Admin and Operator read every request;
//   - a Declarant reads the requests of the WRPs their account is linked to (same rule as
//     the request list of /declarant), and the registration request they filed while its
//     organisation is not registered yet (they are linked when it is applied). An account
//     unlinked from an organisation loses the requests it filed for it.
//
// Callers answer 404 when it returns false, as for an unknown request, so that
// the existence of another organisation's request is not revealed.
func CanAccessRequest(user *model.User, req *model.Request) bool {
	if user == nil || req == nil {
		return false
	}
	if IsStaff(user) {
		return true
	}
	if !IsDeclarant(user) {
		return false
	}
	if req.SubmittedBy != "" && req.SubmittedBy == user.Username && req.Type == model.ReqTypeCreate &&
		req.Status != model.ReqStatusApplied && req.Status != model.ReqStatusAccepted {
		return true
	}
	return CanAccessWRP(user, req.WRPIdentifier)
}

// CanAccessWRP verifies that the user can view or edit the specified WRP.
// - Admin and Operator have full access to all WRPs.
// - Declarant has access only to WRPs in their WRPIdentifiers list.
func CanAccessWRP(user *model.User, wrpIdentifier string) bool {
	if user == nil {
		return false
	}
	if strings.EqualFold(user.Role, model.RoleAdmin) || strings.EqualFold(user.Role, model.RoleOperator) {
		return true
	}
	if strings.EqualFold(user.Role, model.RoleDeclarant) {
		for _, id := range user.WRPIdentifiers {
			if id == wrpIdentifier {
				return true
			}
		}
	}
	return false
}

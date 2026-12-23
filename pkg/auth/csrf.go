// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// GenerateRandomHex generates n bytes of cryptographically secure random hex.
func GenerateRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// GenerateCSRFToken generates a HMAC-SHA256 token derived from a session token.
func (s *Service) GenerateCSRFToken(sessionToken string) string {
	h := hmac.New(sha256.New, s.secretKey)
	h.Write([]byte("csrf:" + sessionToken))
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyCSRFToken verifies that token matches the HMAC of sessionToken.
func (s *Service) VerifyCSRFToken(sessionToken string, token string) bool {
	if sessionToken == "" || token == "" {
		return false
	}
	expected := s.GenerateCSRFToken(sessionToken)
	return hmac.Equal([]byte(expected), []byte(token))
}

// sessionCookieNames are the session cookies of the two sign-in modes (the OIDC cookie is defined in
// pkg/oidc, which imports this package).
var sessionCookieNames = []string{"session_token", "eudi_registrar_session"}

// sessionCookieValue returns the value of the session cookie that authenticated the request (the
// mock sign-in cookie or the OIDC cookie, whichever the session middleware accepted), or "" when
// the request is anonymous or authenticated otherwise. A session cookie the middleware did not
// accept (for example a "session_token" planted next to an OIDC session) never decides a CSRF token.
//
// Only a handler called without any session middleware (nothing is authenticated then) falls back
// to the first session cookie present in the request.
func sessionCookieValue(r *http.Request) string {
	if v, ok := sessionResolved(r.Context()); ok {
		return v
	}
	for _, name := range sessionCookieNames {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			return cookie.Value
		}
	}
	return ""
}

// GetOrSetCSRFToken retrieves or sets a CSRF token for the current HTTP request/response.
// If a session cookie exists (mock or OIDC), it derives a token from the session.
// Only when there is no session at all (login page) it uses or sets a dedicated csrf_token cookie.
func (s *Service) GetOrSetCSRFToken(w http.ResponseWriter, r *http.Request) string {
	if sess := sessionCookieValue(r); sess != "" {
		return s.GenerateCSRFToken(sess)
	}

	if cookie, err := r.Cookie("csrf_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}

	token := GenerateRandomHex(16)
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    token,
		Path:     "/",
		MaxAge:   3600,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	return token
}

// ValidateRequestCSRF validates the CSRF token of an incoming POST: the X-CSRF-Token header when it
// is present, otherwise the csrf_token field of the form (never the query string). The form is read
// only when the request could carry a valid token at all, that is when it has a session or the
// double-submit cookie: a request with neither is refused without its body being read. The size of
// the body read is bounded by the body limit of the route (small, except for the registration form
// that carries a file).
func (s *Service) ValidateRequestCSRF(r *http.Request) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		if !s.canCarryCSRFToken(r) {
			return false
		}
		token = r.PostFormValue("csrf_token")
	}
	return s.verifyRequestCSRFToken(r, token)
}

// canCarryCSRFToken reports whether a token could be valid for the request: there is a session
// whose token it would be, or, without session and without bearer credential, the double-submit
// cookie.
func (s *Service) canCarryCSRFToken(r *http.Request) bool {
	if sessionCookieValue(r) != "" {
		return true
	}
	if AuthenticatedByBearer(r.Context()) {
		return false
	}
	c, err := r.Cookie("csrf_token")
	return err == nil && c.Value != ""
}

// ValidateCSRFHeader validates the CSRF token of a JSON request: only the
// X-CSRF-Token header is read (never a form field nor the query string), and it
// is checked against the same session-derived token as the IHM forms.
func (s *Service) ValidateCSRFHeader(r *http.Request) bool {
	return s.verifyRequestCSRFToken(r, r.Header.Get("X-CSRF-Token"))
}

// ValidateCSRFToken checks a token the caller has already extracted from the request (from a
// form field, say), with the rules of ValidateRequestCSRF.
func (s *Service) ValidateCSRFToken(r *http.Request, token string) bool {
	return s.verifyRequestCSRFToken(r, token)
}

func (s *Service) verifyRequestCSRFToken(r *http.Request, token string) bool {
	if token == "" {
		return false
	}

	// 1. With a session cookie, only the token derived from that session is accepted.
	if sess := sessionCookieValue(r); sess != "" {
		return s.VerifyCSRFToken(sess, token)
	}

	// A request authenticated without a session cookie (bearer credential) never falls back to a
	// token the caller chooses.
	if AuthenticatedByBearer(r.Context()) {
		return false
	}

	// 2. Without any session (e.g. /login), fall back to the double-submit csrf_token cookie.
	if cookie, err := r.Cookie("csrf_token"); err == nil && cookie.Value != "" {
		return hmac.Equal([]byte(cookie.Value), []byte(token))
	}

	return false
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

func signOutTokenOf(h *UIHandler, req *http.Request) string {
	view, _ := h.withSignOutToken(req, map[string]any{}).(map[string]any)
	tok, _ := view["CSRFToken"].(string)
	return tok
}

// With OIDC sign-in, the token of the layout comes from the cookie that authenticated the
// request. A "session_token" cookie planted next to it decides nothing.
func TestSignOutToken_IgnoresAPlantedSessionCookie(t *testing.T) {
	authSvc := auth.NewService(nil, "a-secret-for-the-test")
	h := &UIHandler{authSvc: authSvc}
	user := &model.User{Username: "alice", Role: model.RoleDeclarant}

	req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "planted-by-another-site"})
	req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "the-oidc-session"})
	// The session middleware accepted the OIDC cookie.
	req = req.WithContext(auth.WithSession(req.Context(), user, "the-oidc-session"))

	if got, want := signOutTokenOf(h, req), authSvc.GenerateCSRFToken("the-oidc-session"); got != want {
		t.Errorf("sign-out token %q is not the one of the OIDC session %q", got, want)
	}
	if auth.SessionCookieValue(req) != "the-oidc-session" {
		t.Errorf("SessionCookieValue must return the cookie that authenticated the request")
	}
}

// A request that no cookie authenticated (an API key) gets no sign-out token from a stray cookie.
func TestSignOutToken_NoneWithoutACookieSession(t *testing.T) {
	authSvc := auth.NewService(nil, "a-secret-for-the-test")
	h := &UIHandler{authSvc: authSvc}
	user := &model.User{Username: "alice", Role: model.RoleDeclarant}
	req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "planted"})
	req = req.WithContext(auth.WithSession(req.Context(), user, ""))
	if got := signOutTokenOf(h, req); got != "" {
		t.Errorf("a request not authenticated by a cookie got the token %q", got)
	}
}

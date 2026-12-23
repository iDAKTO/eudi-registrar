// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// The session is read from its cookie only; it is not looked up for a request over the public
// limit, nor for a static file. A session that does not qualify is not an error: the request goes
// on as an anonymous one.
func TestSessionMiddleware_LooksTheSessionUpOnlyWhereItShould(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	const sessionID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	now := time.Now().UTC()
	if err := repo.SaveSession(&model.Session{ID: sessionID, UserID: "usr-admin-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now}); err != nil {
		t.Fatal(err)
	}
	signedIn := func(req *http.Request) bool {
		var user *model.User
		svc.SessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user = auth.UserFromContext(r.Context())
		})).ServeHTTP(httptest.NewRecorder(), req)
		return user != nil
	}
	cookie := func(path string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionID})
		return req
	}

	if !signedIn(cookie("/declarant")) {
		t.Fatal("the session cookie must authenticate")
	}
	bearer := httptest.NewRequest(http.MethodGet, "/declarant", nil)
	bearer.Header.Set("Authorization", "Bearer "+sessionID)
	if signedIn(bearer) {
		t.Error("the session identifier must not be accepted as a bearer token")
	}
	for _, path := range []string{"/static/css/app.css", "/logo-idakto.png", "/favicon.ico"} {
		if signedIn(cookie(path)) {
			t.Errorf("%s: a static file must not look the session up", path)
		}
	}
	over := cookie("/wrp")
	over = over.WithContext(auth.RefuseSessionLookup(over.Context()))
	if signedIn(over) {
		t.Error("a request over the limit must not look the session up")
	}
}

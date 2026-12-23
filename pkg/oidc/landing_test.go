// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// A sign-in that asks for no page lands on the portal of the role: staff on their own, a
// declarant on the declarant portal. A page that was asked for is kept, and an unsafe one is not.
func TestCallback_LandsOnThePortalOfTheRole(t *testing.T) {
	for _, c := range []struct{ name, email, target, want string }{
		{"administrator", "admin@example.org", "", "/admin/accounts"},
		{"operator", "op@example.org", "", "/operator"},
		{"declarant", "declarant@partner.example", "", "/declarant"},
		{"page asked for", "admin@example.org", "/operator/wrp/FR-SIREN-000000018", "/operator/wrp/FR-SIREN-000000018"},
		{"unsafe page", "op@example.org", "https://evil.example/", "/operator"},
	} {
		t.Run(c.name, func(t *testing.T) {
			svc, repo, cfg, servers := setupTestOIDCEnv(t)
			defer func() {
				for _, s := range servers {
					s.server.Close()
				}
			}()
			// First sign-in of the account through this provider.
			u, err := repo.GetUserByEmail(c.email)
			if err != nil || u == nil {
				t.Fatalf("no account %s: %v", c.email, err)
			}
			u.Status, u.AllowedProviders = model.UserStatusInvited, []string{"keycloak"}
			if err := repo.SaveUser(u); err != nil {
				t.Fatal(err)
			}
			kc := servers["keycloak"]
			now := time.Now().Unix()
			verified := true
			kc.tokenResp = &TokenResponse{IDToken: kc.signClaims(t, map[string]any{
				"iss": kc.issuer, "sub": "kc-sub-landing", "aud": cfg.OIDC.Providers["keycloak"].ClientID,
				"exp": now + 3600, "iat": now, "nonce": "n", "email": c.email, "email_verified": &verified,
			})}
			flow := FlowState{ProviderID: "keycloak", State: "s", Nonce: "n", CodeVerifier: "v", TargetURL: c.target, CreatedAt: time.Now().UTC()}
			v, _ := svc.encodeFlowCookie(flow)
			req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=c&state=s", nil)
			req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
			rec := httptest.NewRecorder()
			svc.HandleCallback(rec, req)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != c.want {
				t.Errorf("HTTP %d, Location %q, want %q (%.200s)", rec.Code, rec.Header().Get("Location"), c.want, rec.Body.String())
			}
		})
	}
}

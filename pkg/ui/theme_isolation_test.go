// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func setupThemedRouter(t *testing.T, theme string) (http.Handler, *ui.UIHandler, string, string, string) {
	t.Helper()
	repo, loader, issSvc, cfg, _ := seedTempDataDir(t)

	uiHandler, err := ui.NewUIHandler(repo, cfg.Server.PublicURL, theme)
	if err != nil {
		t.Fatalf("initializing UI handler for theme %s: %v", theme, err)
	}
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)

	authSvc := auth.NewService(repo, "test-secret-key-32b-at-least-!")
	uiHandler.SetAuthService(authSvc)

	// Authenticate declarant and operator users from seed data
	declarantToken, _, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("authenticating declarant: %v", err)
	}
	operatorToken, _, err := authSvc.Authenticate("claire")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}

	// Find an existing request ID
	reqs, _, err := repo.ListRequests(repository.RequestFilter{Limit: 1})
	var testReqID string
	if err == nil && len(reqs) > 0 {
		testReqID = reqs[0].RequestID
	}

	apiHandler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(apiHandler, authSvc, uiHandler)

	return router, uiHandler, declarantToken, operatorToken, testReqID
}

// shippedThemes returns the themes embedded in the binary, so that a theme added
// under templates/themes/ is tested without editing each test.
func shippedThemes() []string { return ui.Themes() }

func TestThemeIsolation(t *testing.T) {
	themes := shippedThemes()
	if len(themes) == 0 {
		t.Fatal("no theme is shipped")
	}

	type testRoute struct {
		name       string
		path       string
		authCookie string
	}

	for _, theme := range themes {
		t.Run("Theme_"+theme+"_Isolation", func(t *testing.T) {
			router, uiHandler, declarantToken, operatorToken, reqID := setupThemedRouter(t, theme)
			if uiHandler.BrandMode() != theme {
				t.Fatalf("expected brandMode %s, got %s", theme, uiHandler.BrandMode())
			}

			routes := []testRoute{
				{name: "Home", path: "/"},
				{name: "Services Directory", path: "/services"},
				{name: "Service Detail", path: "/services/FR-SIREN-000000018/srv-acme-onboarding"},
				{name: "WRP Detail", path: "/wrp/FR-SIREN-000000018"},
				{name: "Trust & Keys", path: "/trust"},
				{name: "Policy", path: "/registration-policy"},
				{name: "General Access", path: "/policies/general-access"},
				{name: "Login", path: "/login"},
				{name: "Accessibility", path: "/accessibility"},
				{name: "Legal Notice", path: "/legal-notice"},
				{name: "Personal Data", path: "/personal-data"},
				{name: "Cookies", path: "/cookies"},
				{name: "Declarant Portal", path: "/declarant", authCookie: declarantToken},
				{name: "New Request", path: "/declarant/new-request", authCookie: declarantToken},
				{name: "Certificates", path: "/declarant/certificates", authCookie: declarantToken},
				{name: "Operator queue", path: "/operator", authCookie: operatorToken},
				{name: "Operator Monitoring", path: "/operator/surveillance", authCookie: operatorToken},
				{name: "Operator WRP Detail", path: "/operator/wrp/FR-SIREN-000000018", authCookie: operatorToken},
			}
			if reqID != "" {
				routes = append(routes,
					testRoute{name: "Request Detail (Declarant)", path: "/declarant/requests/" + reqID, authCookie: declarantToken},
					testRoute{name: "Request Review (Operator)", path: "/operator/requests/" + reqID, authCookie: operatorToken},
				)
			}

			for _, r := range routes {
				req := httptest.NewRequest(http.MethodGet, r.path, nil)
				req.Header.Set("Accept", "text/html")
				if r.authCookie != "" {
					req.AddCookie(&http.Cookie{Name: "session_token", Value: r.authCookie})
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Errorf("[%s] %s (%s) returned status %d, expected 200", theme, r.name, r.path, rec.Code)
					continue
				}

				// No page references the assets of a theme that is not active.
				page := rec.Body.String()
				for _, other := range themes {
					if other != theme && strings.Contains(page, "/static/"+other+"/") {
						t.Errorf("[%s] %s (%s) references an asset of the theme %s", theme, r.name, r.path, other)
					}
				}
			}

			// The assets of the active theme are served.
			if theme == "idakto" {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/idakto/idakto.css", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("[%s] GET /static/idakto/idakto.css returned %d, expected 200", theme, rec.Code)
				}
			}

			// Nothing is served under the path of a theme that is not shipped (such as
			// a theme that was removed), nor under the path of a shipped theme that is
			// not the active one.
			unserved := []string{
				"/static/other/other.css",
				"/static/other/",
				"/static/not-shipped/anything.css",
			}
			for _, other := range themes {
				if other != theme {
					unserved = append(unserved, "/static/"+other+"/"+other+".css")
				}
			}
			for _, p := range unserved {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("[%s] GET %s returned %d, expected 404 (strict isolation)", theme, p, rec.Code)
				}
			}
		})
	}
}

// A theme that is set and is not shipped stops the start-up with a message that
// names the setting and the accepted values; an empty value means the default.
func TestNewUIHandler_RefusesUnknownTheme(t *testing.T) {
	repo, _, _, cfg, _ := seedTempDataDir(t)

	for _, bad := range []string{"other", "unknown", "../idakto", "idakto/../x", "id akto"} {
		t.Run("argument_"+bad, func(t *testing.T) {
			h, err := ui.NewUIHandler(repo, cfg.Server.PublicURL, bad)
			if err == nil || h != nil {
				t.Fatalf("theme %q accepted (handler %v, error %v)", bad, h, err)
			}
			for _, want := range []string{"REGISTRAR_BRAND_MODE", "idakto", bad} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}

	t.Run("environment", func(t *testing.T) {
		t.Setenv("REGISTRAR_BRAND_MODE", "other")
		if _, err := ui.NewUIHandler(repo, cfg.Server.PublicURL); err == nil {
			t.Fatal("REGISTRAR_BRAND_MODE=other accepted")
		}
	})

	for name, value := range map[string]string{"empty": "", "spaces": "  ", "upper case": "IDAKTO", "exact": "idakto"} {
		t.Run("accepted_"+name, func(t *testing.T) {
			h, err := ui.NewUIHandler(repo, cfg.Server.PublicURL, value)
			if err != nil {
				t.Fatalf("theme %q refused: %v", value, err)
			}
			if h.BrandMode() != "idakto" {
				t.Errorf("theme %q gave %q, want idakto", value, h.BrandMode())
			}
		})
	}

	t.Run("environment_unset", func(t *testing.T) {
		t.Setenv("REGISTRAR_BRAND_MODE", "")
		h, err := ui.NewUIHandler(repo, cfg.Server.PublicURL)
		if err != nil || h.BrandMode() != "idakto" {
			t.Fatalf("default theme: %v, %v", h, err)
		}
	})

	t.Run("SetBrandMode", func(t *testing.T) {
		h, err := ui.NewUIHandler(repo, cfg.Server.PublicURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.SetBrandMode("other"); err == nil {
			t.Error("SetBrandMode accepted an unknown theme")
		}
		if h.BrandMode() != "idakto" {
			t.Errorf("a refused theme changed the active theme to %q", h.BrandMode())
		}
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/oidc"
	"eudi-registrar/pkg/ui"
)

// Router builds the standard HTTP handler for the TS5 Registrar Public API & Web UI.
func NewRouter(handler *APIHandler, authSvc *auth.Service, optional ...any) http.Handler {
	var uiHandler *ui.UIHandler
	var oidcService *oidc.Service

	for _, opt := range optional {
		switch v := opt.(type) {
		case *ui.UIHandler:
			uiHandler = v
		case *oidc.Service:
			oidcService = v
		}
	}

	if uiHandler != nil {
		uiHandler.SetRegisterSource(handler)
	}

	mux := http.NewServeMux()

	// 1. TS5 Core Endpoints
	// Note: /wrp/check-intended-use is exact and takes precedence over /wrp/{identifier} in Go 1.22+
	mux.HandleFunc("GET /wrp/check-intended-use", handler.HandleCheckIntendedUse)
	mux.HandleFunc("GET /wrp/{identifier}/services/{serviceidentifier}", handler.HandleGetWRPService)
	mux.HandleFunc("GET /wrp/{identifier}", func(w http.ResponseWriter, r *http.Request) {
		// The answer depends on Accept: a shared cache must key on it.
		w.Header().Add("Vary", "Accept")
		accept := r.Header.Get("Accept")
		if uiHandler != nil && strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/jwt") {
			uiHandler.HandleWRPDetail(w, r)
			return
		}
		handler.HandleGetWRPByIdentifier(w, r)
	})
	mux.HandleFunc("GET /wrp", handler.HandleGetWRPList)
	filings := newFilingLimiter(filingsPerMinute)
	// The filing is counted once the request has passed the checks of the guard (content type and
	// CSRF header), so that a request that is refused there does not use up the quota.
	mux.HandleFunc("POST /wrp", requireJSON(authSvc, filings.wrap(handler.HandleCreateWRP)))

	// Operator Request Decision & Mandate Access API
	mux.HandleFunc("POST /api/requests/{id}/decision", requireJSON(authSvc, handler.HandleDecideRequest))
	mux.HandleFunc("GET /api/requests/{id}/mandate", handler.HandleGetRequestMandate)

	// 2. Public UI portal and declarant area
	if uiHandler != nil {
		mux.HandleFunc("GET /{$}", uiHandler.HandleHome)
		mux.HandleFunc("GET /services", uiHandler.HandleServices)
		mux.HandleFunc("GET /services/{wrp}/{service}", uiHandler.HandleServiceDetail)
		mux.HandleFunc("GET /trust", uiHandler.HandleTrust)
		mux.HandleFunc("GET /registration-policy", uiHandler.HandleRegistrationPolicy)
		mux.HandleFunc("GET /accessibility", uiHandler.HandleAccessibility)
		mux.HandleFunc("GET /legal-notice", uiHandler.HandleLegalNotice)
		mux.HandleFunc("GET /personal-data", uiHandler.HandlePersonalData)
		mux.HandleFunc("GET /cookies", uiHandler.HandleCookies)
		// One text for every client (a browser, a crawler, a wallet): the themed page.
		mux.HandleFunc("GET /policies/general-access", uiHandler.HandleGeneralAccessPolicy)

		// Auth
		mux.HandleFunc("GET /login", uiHandler.HandleLogin)
		if uiHandler.AuthMode() == "mock" {
			mux.HandleFunc("POST /login", uiHandler.HandleLogin)
		} else {
			mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			})
		}
		// Signing out changes state: it is a POST that carries the CSRF token of
		// the session. A GET only sends the browser back to the home page, so a
		// link, an image or a redirect from another site cannot sign anyone out.
		signOut := uiHandler.HandleLogout
		if oidcService != nil {
			signOut = oidcService.HandleLogout
			mux.HandleFunc("GET /oidc/{provider}/login", oidcService.HandleLogin)
			mux.HandleFunc("GET /oidc/{provider}/callback", oidcService.HandleCallback)
			mux.HandleFunc("POST /oidc/{provider}/callback", oidcService.HandleCallback)
		}
		mux.HandleFunc("POST /logout", uiHandler.RequireCSRF(signOut))
		mux.HandleFunc("GET /logout", uiHandler.HandleLogoutPage)

		// Catalog proxy routes for dynamic UI form
		mux.HandleFunc("GET /api/catalog/attestations", uiHandler.HandleCatalogAttestations)
		mux.HandleFunc("GET /api/catalog/attestations/{doctype}/claims", uiHandler.HandleCatalogClaims)
		mux.HandleFunc("POST /api/catalog/validate", uiHandler.HandleCatalogValidate)
		mux.HandleFunc("GET /api/v1/ui/identifier-check", uiHandler.HandleIdentifierCheck)

		// Declarant area
		mux.HandleFunc("GET /declarant", uiHandler.HandleDeclarantHome)
		mux.HandleFunc("GET /declarant/new-request", uiHandler.HandleNewRequest)
		// A request that fails the CSRF check is refused by the handler and is not counted.
		var csrfValid func(*http.Request) bool
		if authSvc != nil {
			csrfValid = authSvc.ValidateRequestCSRF
		}
		mux.HandleFunc("POST /declarant/new-request", filings.wrapIfValid(csrfValid, uiHandler.HandleNewRequest))
		mux.HandleFunc("GET /declarant/domains", uiHandler.HandleDeclarantDomains)
		mux.HandleFunc("POST /declarant/domains", uiHandler.HandleDeclarantDomains)
		mux.HandleFunc("GET /declarant/requests/{id}", uiHandler.HandleRequestDetail)
		mux.HandleFunc("POST /declarant/requests/{id}/delete", uiHandler.HandleRequestDelete)
		mux.HandleFunc("POST /declarant/requests/{id}/respond", uiHandler.HandleRequestRespond)
		mux.HandleFunc("GET /declarant/certificates", uiHandler.HandleCertificates)
		mux.HandleFunc("POST /declarant/certificates/download-key", uiHandler.HandleDownloadKey)
		mux.HandleFunc("GET /declarant/certificates/download-wrprc/{id}", uiHandler.HandleDownloadWRPRC)
		mux.HandleFunc("GET /declarant/certificates/download-wrpac/{serial}", uiHandler.HandleDownloadWRPAC)
		mux.HandleFunc("GET /declarant/certificates/download-wrpac-chain/{serial}", uiHandler.HandleDownloadWRPACChain)
		mux.HandleFunc("POST /declarant/wrp/{id}/suspend", uiHandler.HandleSuspendWRP)
		mux.HandleFunc("POST /declarant/wrp/{id}/cancel", uiHandler.HandleCancelWRP)

		// Operator area
		mux.HandleFunc("GET /operator", uiHandler.HandleOperatorFile)
		mux.HandleFunc("POST /operator/requests/{id}/assign", uiHandler.NotOwnRequest(uiHandler.HandleOperatorAssign))
		mux.HandleFunc("GET /operator/requests/{id}", uiHandler.HandleOperatorInstruction)
		mux.HandleFunc("POST /operator/requests/{id}/decision", uiHandler.HandleOperatorDecision)
		mux.HandleFunc("POST /operator/requests/{id}/domains/verify", uiHandler.NotOwnRequest(uiHandler.HandleOperatorDomainsVerify))
		mux.HandleFunc("POST /operator/requests/{id}/domains/override", uiHandler.NotOwnRequest(uiHandler.HandleOperatorDomainsOverride))
		mux.HandleFunc("POST /operator/requests/{id}/domains", uiHandler.NotOwnRequest(uiHandler.HandleOperatorRequestDomainsEdit))
		mux.HandleFunc("POST /operator/requests/{id}/comment", uiHandler.NotOwnRequest(uiHandler.HandleOperatorComment))
		mux.HandleFunc("POST /operator/requests/{id}/sync-version", uiHandler.NotOwnRequest(uiHandler.HandleOperatorRequestSyncVersion))
		mux.HandleFunc("POST /operator/requests/{id}/delete", uiHandler.NotOwnRequest(uiHandler.HandleOperatorRequestDelete))
		mux.HandleFunc("GET /operator/requests/{id}/mandate", uiHandler.HandleOperatorMandate)
		mux.HandleFunc("GET /operator/wrp/{id}", uiHandler.HandleOperatorWRP)
		mux.HandleFunc("POST /operator/wrp/{id}/domains", uiHandler.HandleOperatorWRPDomainsEdit)
		mux.HandleFunc("POST /operator/wrp/{id}/revoke-cert", uiHandler.HandleOperatorRevokeCert)
		mux.HandleFunc("POST /operator/wrp/{id}/lift-hold", uiHandler.HandleOperatorLiftHold)
		mux.HandleFunc("POST /operator/wrp/{id}/lifecycle", uiHandler.HandleOperatorLifecycle)
		mux.HandleFunc("POST /operator/notices/{id}/resend", uiHandler.HandleNoticeResend)
		mux.HandleFunc("POST /operator/notices/{id}/acknowledge", uiHandler.HandleNoticeAcknowledge)
		mux.HandleFunc("GET /operator/surveillance", uiHandler.HandleOperatorSurveillance)

		// Account and security administration
		mux.HandleFunc("GET /admin/accounts", uiHandler.HandleAdminAccounts)
		mux.HandleFunc("POST /admin/accounts/invite", uiHandler.HandleAdminInviteAccount)
		mux.HandleFunc("POST /admin/accounts/{id}/reinvite", uiHandler.HandleAdminReinviteAccount)
		mux.HandleFunc("POST /admin/accounts/{id}/deactivate", uiHandler.HandleAdminDeactivateAccount)
		mux.HandleFunc("POST /admin/accounts/{id}/reactivate", uiHandler.HandleAdminReactivateAccount)
		mux.HandleFunc("GET /admin/oidc", uiHandler.HandleAdminOIDC)
		mux.HandleFunc("GET /admin/audit", uiHandler.HandleAdminAudit)
		mux.HandleFunc("POST /admin/audit/verify", uiHandler.HandleAdminAuditVerify)
		mux.HandleFunc("POST /admin/audit/export", uiHandler.HandleAdminAuditExport)

		// Debug and demo tools (flag-gated: REGISTRAR_DEBUG_TOOLS=true, strictly forbidden in production)
		if uiHandler.DebugEnabled() {
			mux.HandleFunc("GET /admin/debug", uiHandler.HandleAdminDebug)
			mux.HandleFunc("GET /admin/debug/entities/{id}/delete/preview", uiHandler.HandleAdminDebugEntityDeletePreview)
			mux.HandleFunc("POST /admin/debug/entities/{id}/delete", uiHandler.HandleAdminDebugDeleteEntity)
			mux.HandleFunc("POST /admin/debug/entities/{id}/status", uiHandler.HandleAdminDebugEntityStatus)
			mux.HandleFunc("POST /admin/debug/certificates/{type}/{serial}/delete", uiHandler.HandleAdminDebugDeleteCertificate)
			mux.HandleFunc("POST /admin/debug/requests/{id}/delete", uiHandler.HandleAdminDebugDeleteRequest)
		}

		mux.Handle("GET /static/", uiHandler.StaticHandler())
		mux.HandleFunc("GET /logo-idakto.png", uiHandler.HandleLogo)
		mux.HandleFunc("GET /favicon.ico", uiHandler.HandleLogo)
	}

	// 3. JWKS Key Distribution
	mux.HandleFunc("GET /.well-known/jwks.json", handler.HandleJWKS)

	// 4. PKI Distribution: CRL, Status List, and AIA CA certificate
	mux.HandleFunc("GET /crl/ca-wrpac.crl", handler.HandleCRL)
	mux.HandleFunc("GET /status/wrprc.jwt", handler.HandleStatusList)
	mux.HandleFunc("GET /status/wrprc", handler.HandleStatusList)
	mux.HandleFunc("GET /certs/ca-wrpac.crt", handler.HandleCACert)

	// 5. Kubernetes Probes
	mux.HandleFunc("GET /healthz", handler.HandleHealthz)
	mux.HandleFunc("GET /readyz", handler.HandleReadyz)

	// 6. OpenAPI 3.1 & Interactive Documentation
	mux.HandleFunc("GET /api/openapi.json", handler.HandleOpenAPIJSON)
	mux.HandleFunc("GET /api", handler.HandleOpenAPIDocs)
	mux.HandleFunc("GET /api/", handler.HandleOpenAPIDocs)

	// 7. Test API (debug tools only, never in production; API keys only)
	if handler.TestAPIEnabled() {
		registerTestAPI(mux, handler)
	}

	// The public rate limit has two halves: the inner one sits next to the routes, after the
	// authentication middlewares, so that it knows whether a credential was validated.
	limitOuter, limitInner := publicLimiter(handler.publicRateLimit)
	// A browser that asked for HTML gets the themed error page instead of a plain-text error.
	var appHandler http.Handler = portalSessionOnly(bodyGate(authSvc, limitInner(refuseNULInput(mux))))
	if uiHandler != nil {
		appHandler = portalSessionOnly(uiHandler.ThemedErrors(bodyGate(authSvc, limitInner(refuseNULInput(mux)))))
	}
	// API keys (Bearer rk_...) are resolved innermost, so they take precedence
	// over the session middlewares that also read the Authorization header.
	if handler.repo != nil {
		appHandler = auth.APIKeyMiddleware(handler.repo, appHandler)
	}
	// The tokens of the mock sign-in are not accepted by a registrar that signs users in
	// with OIDC: sessions then come from the identity provider and API clients use API keys.
	oidcSignIn := oidcService != nil && uiHandler != nil && uiHandler.AuthMode() != "mock"
	if authSvc != nil && !oidcSignIn {
		appHandler = authSvc.Middleware(appHandler)
	}
	if oidcService != nil {
		appHandler = oidcService.SessionMiddleware(appHandler)
	}

	hsts := strings.HasPrefix(strings.ToLower(handler.publicURL), "https://")
	var limited http.Handler = withBodyLimit(limitOuter(credentialLimiter(handler.publicRateLimit)(appHandler)))
	if uiHandler != nil {
		// The refusals of the limits and of the body size are themed for a browser too.
		limited = uiHandler.ThemedErrors(limited)
	}
	return withSecurityHeaders(hsts, withCORS(withLogging(limited)))
}

// Request body limits. The registration form of the declarant accepts a mandate file of up to
// 10 MB in a multipart form (the rest of the form fits in the margin), from a signed-in declarant
// only (see bodyGate); every other request body, whatever its content type, is small.
const (
	maxMultipartBodyBytes int64 = 12 << 20
	maxDefaultBodyBytes   int64 = 1 << 20
)

// withBodyLimit caps the request body so that a handler cannot be made to read
// an unbounded amount of data. A read past the limit fails with
// *http.MaxBytesError.
func withBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			limit := maxDefaultBodyBytes
			if isUploadRoute(r) {
				// The large limit of the registration form with a file is applied by bodyGate,
				// once the caller is known; until then the body is not read at all.
				if r.ContentLength > maxMultipartBodyBytes {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > limit {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// portalAreas are the paths of the browser portal (HTML pages and forms). They need a session
// cookie and its CSRF token: a bearer credential (API key, mock bearer token) opens the JSON API
// and the test API only. The helper routes that only the pages of the portal call
// (/api/catalog, /api/v1/ui) belong to the portal.
var portalAreas = []string{"/declarant", "/operator", "/admin", "/logout", "/api/catalog", "/api/v1/ui"}

func inPortalArea(path string) bool {
	for _, area := range portalAreas {
		if path == area || strings.HasPrefix(path, area+"/") {
			return true
		}
	}
	return false
}

// portalSessionOnly refuses, on the portal routes, a request authenticated by a bearer
// credential instead of a session cookie. It sits next to the routes, after the authentication
// middlewares, so the rule holds for every portal handler. It also records the client address in
// the context, for the audit rows of the account administration.
func portalSessionOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noteCredentialOutcome(r)
		r = r.WithContext(auth.WithClientAddress(r.Context(), auth.ClientIP(r)))
		if inPortalArea(r.URL.Path) && auth.AuthenticatedByBearer(r.Context()) {
			http.Error(w, "A browser session is required: API keys and bearer tokens do not open the portal", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionCookieNames are the cookies that carry a signed-in session.
var sessionCookieNames = []string{"eudi_registrar_session", "session_token"}

func hasSessionCookie(r *http.Request) bool {
	for _, name := range sessionCookieNames {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return true
		}
	}
	return false
}

// authenticatedAreas are the paths whose pages and answers belong to a signed-in
// user, whatever credential the request carries.
var authenticatedAreas = []string{"/declarant", "/operator", "/admin", "/api/requests", "/api/catalog", "/api/v1/ui", "/logout"}

func inAuthenticatedArea(path string) bool {
	for _, area := range authenticatedAreas {
		if path == area || strings.HasPrefix(path, area+"/") {
			return true
		}
	}
	return false
}

// carriesCredentials reports whether the request is made on behalf of a user: a
// session cookie (either of them), a bearer token or API key, or a request to
// one of the areas that only signed-in users use.
func carriesCredentials(r *http.Request) bool {
	return hasSessionCookie(r) || r.Header.Get("Authorization") != "" || inAuthenticatedArea(r.URL.Path)
}

// requestIsHTTPS reports whether the request reached the registrar over HTTPS:
// directly (TLS), or through a reverse proxy that says so. As for the address of
// the client, the forwarding header is believed only when the connection comes
// from a trusted proxy network (loopback and private addresses by default), and then only its
// last value (the one the proxy appended).
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}
	ip := net.ParseIP(peer)
	if ip == nil || !auth.FromTrustedProxy(ip) {
		return false
	}
	values := strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(values[len(values)-1]), "https")
}

// noStoreWriter adds "Cache-Control: no-store" when the handler has not chosen
// a Cache-Control value itself. With htmlOnly it does so for an HTML answer only: the signed
// answers and the files keep what their handler (or their specification) says.
type noStoreWriter struct {
	http.ResponseWriter
	htmlOnly bool
	done     bool
}

// apply is called before the header is sent; first is the start of the body when it is known, so
// that an answer without a Content-Type is judged by what the server would sniff.
func (w *noStoreWriter) apply(first []byte) {
	if w.done {
		return
	}
	w.done = true
	if w.Header().Get("Cache-Control") != "" {
		return
	}
	if w.htmlOnly {
		ct := w.Header().Get("Content-Type")
		if ct == "" && len(first) > 0 {
			ct = http.DetectContentType(first)
		}
		if !strings.HasPrefix(strings.ToLower(ct), "text/html") {
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
}

func (w *noStoreWriter) WriteHeader(code int) {
	w.apply(nil)
	w.ResponseWriter.WriteHeader(code)
}

func (w *noStoreWriter) Write(b []byte) (int, error) {
	w.apply(b)
	return w.ResponseWriter.Write(b)
}

func (w *noStoreWriter) Flush() {
	w.apply(nil)
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *noStoreWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withSecurityHeaders sets the security response headers. Strict-Transport-Security
// is sent when the public URL is https (publicHTTPS) and whenever the request itself
// arrived over HTTPS. Responses to requests made on behalf of a user are not
// cacheable unless the handler says otherwise. So is every HTML page, for an anonymous caller
// too: its language follows the query, a cookie and Accept-Language, so a shared cache that kept
// it would serve one language to everybody (no-store, rather than Vary on those headers, since
// the pages are cheap to render and a cache gains nothing from them).
func withSecurityHeaders(publicHTTPS bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if publicHTTPS || requestIsHTTPS(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		w = &noStoreWriter{ResponseWriter: w, htmlOnly: !carriesCredentials(r)}
		// CSP: scripts only from this origin (no inline script and no inline event handler, so the
		// pages carry their code in static files); inline styles stay allowed.
		csp := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self';"
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		// CORS * is strictly limited to public read endpoints:
		// GET /wrp*, /.well-known/*, /crl/*, /status/*, /certs/*, /policies/*
		// No CORS headers are emitted on /declarant, /operator, /api/requests*, /login, etc.
		isPublicRead := strings.HasPrefix(path, "/wrp") ||
			strings.HasPrefix(path, "/.well-known/") ||
			strings.HasPrefix(path, "/crl/") ||
			strings.HasPrefix(path, "/status/") ||
			strings.HasPrefix(path, "/certs/") ||
			strings.HasPrefix(path, "/policies/")

		if isPublicRead && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS, HEAD")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, x-jku-url")
			w.Header().Set("Access-Control-Expose-Headers", "x-jku-url, Content-Type")

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		duration := time.Since(start)
		// The query string is never logged: it can carry an authorisation code or a
		// password. Probes and the favicon are kept out of the log by path.
		switch r.URL.Path {
		case "/favicon.ico", "/healthz", "/readyz":
			return
		}
		log.Printf("[API] %s %q (%v)", r.Method, r.URL.Path, duration)
	})
}

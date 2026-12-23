// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/oidc"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// ---------------------------------------------------------------------------------------------
// Harness "both sign-in modes".
//
// newSignInRegister(t, mode) builds the COMPLETE router (api.NewRouter with the real portal
// handler, the real middlewares and the OIDC service) over a file repository seeded with a small
// register, in one of the two sign-in modes:
//
//	"mock"  the portal handler is in mock mode; a signed-in caller carries the signed mock token
//	        as the cookie "session_token" (or as a bearer token).
//	"oidc"  the portal handler is in OIDC mode (the only mode a production registrar accepts); a
//	        signed-in caller carries a stored model.Session as the cookie "eudi_registrar_session",
//	        resolved by oidc.Service.SessionMiddleware. The mock token is not accepted.
//
// Callers (roles) of the register, by name:
//
//	"anonymous"         no credential
//	"declarant"         alice: declarant of the registered organisation FR-SIREN-000000018 (and
//	                    FR-SIREN-000000042), which holds valid access and registration certificates
//	                    and has a request under review
//	"other-declarant"   bob: declarant of two other organisations (FR-SIREN-000000034, ...091)
//	"operator"          claire
//	"admin"             admin
//	"junk-cookie"       a session cookie that no session matches (the cookie of the mode)
//	"api-key"           a valid API key of the operator, sent as "Authorization: Bearer rk_..."
//	"mock-bearer"       the signed mock token of the operator, sent as a bearer token
//	"mock-cookie"       the signed mock token of the operator, sent as the cookie "session_token"
//	"oidc-cookie"       a stored session of the operator, sent as the cookie "eudi_registrar_session"
//	                    (in OIDC mode this is the same as "operator")
//
// Use:
//
//	reg := newSignInRegister(t, mode)
//	rec := reg.Do("declarant", http.MethodGet, "/declarant", nil)            // GET
//	rec := reg.Do("operator", http.MethodPost, reg.IDs.PathOwnRequestAssign, url.Values{...}) // POST
//
// For a POST of a signed-in role, Do adds the CSRF token of that role's session as the form field
// "csrf_token" (derived as the pages do: auth.Service.GenerateCSRFToken of the session cookie value:
// the mock token, or the OIDC session identifier). Pass reg.NewRequest(...) and reg.Serve(...) to
// control the request (headers, body, remote address) yourself. Each request gets its own client
// address unless it already has one (RemoteAddr set), so that the per-address limits do not
// interfere between rows.
// ---------------------------------------------------------------------------------------------

// signInModes are the two sign-in modes every test of the HTTP surface runs in.
var signInModes = []string{"mock", "oidc"}

// registerIDs are the identifiers of the seeded register.
type registerIDs struct {
	OwnWRP, OtherWRP     string // organisation of "declarant" and of "other-declarant"
	OwnRequest           string // request under review of the organisation of "declarant"
	OtherRequest         string // request under review of the organisation of "other-declarant"
	WRPACSerial, WRPRCID string // valid certificates of OwnWRP
	OtherWRPACSerial     string // valid access certificate of OtherWRP
	// CancelledWRP is a cancelled organisation (terminal status) of "declarant": a state change
	// requested on it by its declarant is answered 409 and changes nothing.
	CancelledWRP string
}

// signInRole is one caller.
type signInRole struct {
	name   string
	cookie *http.Cookie // session cookie, nil when none
	csrf   string       // CSRF token of the session, "" when the caller has none
	bearer string       // Authorization header value, "" when none
}

type signInRegister struct {
	T       *testing.T
	Mode    string
	Router  http.Handler
	Repo    *repository.FileRepository
	AuthSvc *auth.Service
	IDs     registerIDs
	// Notifier records the notices that the portal queues.
	Notifier *notifytest.Mock
	roles    map[string]*signInRole
	// sessions are the stored sessions of the OIDC cookies; a sign-out deletes one, and Serve puts
	// back any that went, so that a row of a table never depends on the rows before it.
	sessions []*model.Session
	// baseline is the state of the register as seeded: organisation status and revoked certificates.
	baseline map[string]string
}

// signInRoleNames lists the roles in a stable order.
var signInRoleNames = []string{"anonymous", "declarant", "other-declarant", "operator", "admin", "junk-cookie", "api-key", "mock-bearer", "mock-cookie", "oidc-cookie"}

const oidcCookieName = "eudi_registrar_session"
const mockCookieName = "session_token"

var nextRemote atomic.Int64

// freshRemote returns a client address that no other request of the test run has used.
func freshRemote() string {
	n := nextRemote.Add(1)
	return fmt.Sprintf("10.%d.%d.%d:4000", (n>>16)&255, (n>>8)&255, n&255)
}

func newSignInRegister(t *testing.T, mode string) *signInRegister {
	t.Helper()
	return newSignInRegisterWith(t, mode, signInRegisterOptions{})
}

// signInRegisterOptions are the variations of newSignInRegister that a test may ask for.
type signInRegisterOptions struct {
	// wrapIssuance wraps the repository of the issuance service, to make a storage step of an
	// issuance fail.
	wrapIssuance func(repository.Repository) repository.Repository
	// wrapServed wraps the repository that the portal and the JSON API use, to make a storage step
	// of a page or of a route fail.
	wrapServed func(repository.Repository) repository.Repository
	// configure changes the settings of the portal, after the sign-in mode is set.
	configure func(*ui.UIHandler)
}

// newSignInRegisterWithUI is newSignInRegister with changes to the settings of the portal, made
// after the sign-in mode is set.
func newSignInRegisterWithUI(t *testing.T, mode string, configure func(*ui.UIHandler)) *signInRegister {
	t.Helper()
	return newSignInRegisterWith(t, mode, signInRegisterOptions{configure: configure})
}

// newSignInRegisterWrapped is newSignInRegister with a wrapper around the repository of the
// issuance service, to make a storage step fail.
func newSignInRegisterWrapped(t *testing.T, mode string, wrapIssuance func(repository.Repository) repository.Repository) *signInRegister {
	t.Helper()
	return newSignInRegisterWith(t, mode, signInRegisterOptions{wrapIssuance: wrapIssuance})
}

// newSignInRegisterServedBy is newSignInRegister with a wrapper around the repository that the
// portal and the JSON API use, to make a storage step fail.
func newSignInRegisterServedBy(t *testing.T, mode string, wrapServed func(repository.Repository) repository.Repository) *signInRegister {
	t.Helper()
	return newSignInRegisterWith(t, mode, signInRegisterOptions{wrapServed: wrapServed})
}

func newSignInRegisterWith(t *testing.T, mode string, opts signInRegisterOptions) *signInRegister {
	t.Helper()
	if mode != "mock" && mode != "oidc" {
		t.Fatalf("unknown sign-in mode %q", mode)
	}
	t.Setenv("REGISTRAR_ENV", "test")
	repo, baseDir := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir, _ = filepath.Abs(testpki.Dir(t))
	cfg.Security.KEKSecret = "super-secret-kek-key-for-test-32b"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}
	signer, err := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	var issuanceRepo repository.Repository = repo
	if opts.wrapIssuance != nil {
		issuanceRepo = opts.wrapIssuance(repo)
	}
	issuanceSvc, err := issuance.NewService(issuanceRepo, loader, cfg, baseDir)
	if err != nil {
		t.Fatalf("issuance service: %v", err)
	}
	if err := issuance.SeedRealCertificates(issuanceSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}

	ids := registerIDs{OwnWRP: "FR-SIREN-000000018", OtherWRP: "FR-SIREN-000000034", OwnRequest: "req-net-own", OtherRequest: "req-net-other", CancelledWRP: "FR-SIREN-000000100"}
	own, err := repo.GetWRP(ids.OwnWRP)
	if err != nil {
		t.Fatalf("seed organisation: %v", err)
	}
	for _, c := range own.Certificates {
		if c.Status != "VALID" && c.Status != "EXPIRING" {
			continue
		}
		if c.Type == "WRPAC" && ids.WRPACSerial == "" {
			ids.WRPACSerial = c.SerialHex
		}
		if c.Type == "WRPRC" && ids.WRPRCID == "" {
			ids.WRPRCID = c.ID
		}
	}
	if ids.WRPACSerial == "" || ids.WRPRCID == "" {
		t.Fatalf("the seeded organisation has no access certificate (%q) or registration certificate (%q): %+v", ids.WRPACSerial, ids.WRPRCID, own.Certificates)
	}
	otherOrg, err := repo.GetWRP(ids.OtherWRP)
	if err != nil {
		t.Fatalf("seed organisation: %v", err)
	}
	for _, c := range otherOrg.Certificates {
		if c.Type == "WRPAC" && ids.OtherWRPACSerial == "" && (c.Status == "VALID" || c.Status == "EXPIRING") {
			ids.OtherWRPACSerial = c.SerialHex
		}
	}
	if ids.OtherWRPACSerial == "" {
		t.Fatalf("the other organisation has no access certificate: %+v", otherOrg.Certificates)
	}
	cancelled := *own
	cancelled.Identifier = ids.CancelledWRP
	cancelled.Status = model.WRPStatusCancelled
	cancelled.Identifiers, cancelled.Certificates = nil, nil
	cancelled.LegalName = "Cancelled Example SAS"
	if err := repo.SaveWRP(&cancelled); err != nil {
		t.Fatalf("seed cancelled organisation: %v", err)
	}
	alice, err := repo.GetUser("alice")
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	alice.WRPIdentifiers = append(alice.WRPIdentifiers, ids.CancelledWRP)
	if err := repo.SaveUser(alice); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	now := time.Now().UTC()
	for _, r := range []struct{ id, wrp, by string }{
		{ids.OwnRequest, ids.OwnWRP, "alice"},
		{ids.OtherRequest, ids.OtherWRP, "bob"},
	} {
		w, err := repo.GetWRP(r.wrp)
		if err != nil {
			t.Fatalf("seed organisation %s: %v", r.wrp, err)
		}
		submitted := now.Add(-time.Hour)
		// The request of the first organisation carries a mandate file, so that the routes that
		// serve it answer 200 to a caller who may read it and 401/403 to the others.
		var evidence []model.EvidenceEntry
		if r.id == ids.OwnRequest {
			dir := filepath.Join(baseDir, "mandates", r.id)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("mandate dir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "mandate.pdf"), []byte("%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"), 0o644); err != nil {
				t.Fatalf("mandate file: %v", err)
			}
			evidence = []model.EvidenceEntry{{Kind: "power_of_attorney", File: "mandate.pdf"}}
		}
		if err := repo.SaveRequest(&model.Request{Evidence: evidence,
			RequestID: r.id, Type: model.ReqTypeUpdateTransparency, WRPIdentifier: r.wrp, Status: model.ReqStatusUnderReview,
			SubmittedBy: r.by, SubmittedAt: &submitted, BaseVersion: w.Version, Proposed: *w,
			CreatedAt: submitted, UpdatedAt: now, InitiatorRole: "DECLARANT",
		}); err != nil {
			t.Fatalf("seed request: %v", err)
		}
	}

	var served repository.Repository = repo
	if opts.wrapServed != nil {
		served = opts.wrapServed(repo)
	}
	uiHandler, err := ui.NewUIHandler(served, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthMode(mode)
	if opts.configure != nil {
		opts.configure(uiHandler)
	}
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issuanceSvc)
	uiHandler.SetKEKSecret(cfg.Security.KEKSecret)
	notifier := notifytest.New()
	uiHandler.SetNotifier(notifier)
	apiHandler := api.NewAPIHandler(served, signer, cfg.Server.PublicURL)
	apiHandler.SetCALoader(loader)
	apiHandler.SetIssuanceService(issuanceSvc)
	oidcSvc := oidc.NewService(repo, cfg, nil)

	reg := &signInRegister{T: t, Mode: mode, Repo: repo, AuthSvc: authSvc, IDs: ids, Notifier: notifier, roles: map[string]*signInRole{}}
	reg.Router = api.NewRouter(apiHandler, authSvc, uiHandler, oidcSvc)

	cookieName := mockCookieName
	if mode == "oidc" {
		cookieName = oidcCookieName
	}
	storeSession := func(r *signInRole, username string) {
		id := auth.GenerateRandomHex(32)
		sess := &model.Session{ID: id, UserID: username, CreatedAt: now, ExpiresAt: now.Add(8 * time.Hour), LastActivityAt: now}
		if err := repo.SaveSession(sess); err != nil {
			t.Fatalf("SaveSession: %v", err)
		}
		reg.sessions = append(reg.sessions, sess)
		r.cookie = &http.Cookie{Name: oidcCookieName, Value: id}
		r.csrf = authSvc.GenerateCSRFToken(id)
	}
	signedIn := func(role, username string) *signInRole {
		r := &signInRole{name: role}
		if mode == "mock" {
			tok, _, err := authSvc.Authenticate(username)
			if err != nil {
				t.Fatalf("authenticate %s: %v", username, err)
			}
			r.cookie = &http.Cookie{Name: mockCookieName, Value: tok}
		} else {
			storeSession(r, username)
		}
		// The pages derive the CSRF token of a request from its session cookie in both modes.
		r.csrf = authSvc.GenerateCSRFToken(r.cookie.Value)
		return r
	}
	reg.roles["anonymous"] = &signInRole{name: "anonymous"}
	reg.roles["declarant"] = signedIn("declarant", "alice")
	reg.roles["other-declarant"] = signedIn("other-declarant", "bob")
	reg.roles["operator"] = signedIn("operator", "claire")
	reg.roles["admin"] = signedIn("admin", "admin")
	reg.roles["junk-cookie"] = &signInRole{name: "junk-cookie", cookie: &http.Cookie{Name: cookieName, Value: strings.Repeat("ab", 32)}, csrf: authSvc.GenerateCSRFToken(strings.Repeat("ab", 32))}
	secret, _, err := auth.CreateAPIKey(repo, "claire", "net", "admin", 30)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	reg.roles["api-key"] = &signInRole{name: "api-key", bearer: "Bearer " + secret}
	tok, _, err := authSvc.Authenticate("claire")
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	reg.roles["mock-bearer"] = &signInRole{name: "mock-bearer", bearer: "Bearer " + tok}
	reg.roles["mock-cookie"] = &signInRole{name: "mock-cookie", cookie: &http.Cookie{Name: mockCookieName, Value: tok}, csrf: authSvc.GenerateCSRFToken(tok)}
	oc := &signInRole{name: "oidc-cookie"}
	storeSession(oc, "claire")
	reg.roles["oidc-cookie"] = oc
	reg.baseline = reg.snapshot()
	return reg
}

// snapshot describes the organisations of the register (status, and the certificates with their
// status) as one line each, to see whether a test changed anything.
func (g *signInRegister) snapshot() map[string]string {
	out := map[string]string{}
	wrps, _, err := g.Repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		g.T.Fatalf("listing organisations: %v", err)
	}
	for _, w := range wrps {
		line := w.Status
		for _, c := range w.Certificates {
			line += fmt.Sprintf("|%s:%s:%v", c.ID, c.Status, c.RevokedAt != nil)
		}
		out[w.Identifier] = line
	}
	return out
}

// Role returns the caller of that name.
func (g *signInRegister) Role(name string) *signInRole {
	r := g.roles[name]
	if r == nil {
		g.T.Fatalf("unknown role %q", name)
	}
	return r
}

// CookieValue is the value of the session cookie of the role ("" for none).
func (g *signInRegister) CookieValue(role string) string {
	if c := g.Role(role).cookie; c != nil {
		return c.Value
	}
	return ""
}

// NewRequest builds a request as the role: its credential, a fresh client address, and, for a
// request with a form, the form body with the CSRF token of the role's session (when it has one).
func (g *signInRegister) NewRequest(role, method, target string, form url.Values) *http.Request {
	g.T.Helper()
	r := g.Role(role)
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
		f := url.Values{}
		for k, v := range form {
			f[k] = v
		}
		if f.Get("csrf_token") == "" && r.csrf != "" {
			f.Set("csrf_token", r.csrf)
		}
		body = strings.NewReader(f.Encode())
	}
	req := httptest.NewRequest(method, target, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.RemoteAddr = freshRemote()
	if r.cookie != nil {
		req.AddCookie(r.cookie)
	}
	if r.bearer != "" {
		req.Header.Set("Authorization", r.bearer)
	}
	return req
}

// Serve sends the request through the router.
func (g *signInRegister) Serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	g.Router.ServeHTTP(rec, req)
	for _, sess := range g.sessions {
		if _, err := g.Repo.GetSession(sess.ID); err != nil {
			_ = g.Repo.SaveSession(sess)
		}
	}
	return rec
}

// Do builds the request as the role and sends it.
func (g *signInRegister) Do(role, method, target string, form url.Values) *httptest.ResponseRecorder {
	g.T.Helper()
	return g.Serve(g.NewRequest(role, method, target, form))
}

// forEachMode runs fn as a subtest in each sign-in mode.
func forEachMode(t *testing.T, fn func(t *testing.T, reg *signInRegister)) {
	t.Helper()
	for _, mode := range signInModes {
		t.Run(mode, func(t *testing.T) { fn(t, newSignInRegister(t, mode)) })
	}
}

// withJSONBody turns the request into a JSON one: an empty object, with the CSRF header of the
// role's session cookie (the JSON endpoints read the header only).
func (g *signInRegister) withJSONBody(req *http.Request, role string) *http.Request {
	req.Body = io.NopCloser(strings.NewReader("{}"))
	req.ContentLength = 2
	req.Header.Set("Content-Type", "application/json")
	if csrf := g.Role(role).csrf; csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	return req
}

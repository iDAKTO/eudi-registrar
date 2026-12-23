// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Guards of the declarant area: separation between organisations, abandonment
// instead of deletion, WRP status, linking of the account, suspension and
// cancellation by the WRP, commitments, CSRF and session.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"

	"software.sslmate.com/src/go-pkcs12"
)

const (
	guardKEK  = "test-kek-secret-must-be-32-bytes!"
	guardWRPA = "FR-SIREN-000000018" // alice
	guardWRPB = "FR-SIREN-000000042" // bob and bea
)

// serialOnlyRepo reproduces the behaviour of PostgresRepository, the deployed
// repository: certificate, chain, encrypted key and WRPRC are looked up by their
// number alone, without a filter on the organisation (postgres_repo.go, queries
// "WHERE serial_number = $1", "WHERE key_id = $1", "WHERE id = $1").
type serialOnlyRepo struct {
	repository.Repository
}

func (r serialOnlyRepo) ownerOf(certType, ref string) string {
	wrps, _, _ := r.Repository.ListWRPs(repository.WRPFilter{})
	for _, w := range wrps {
		for _, c := range w.Certificates {
			if c.Type == certType && (c.SerialHex == ref || c.ID == ref) {
				return w.Identifier
			}
		}
	}
	return ""
}

func (r serialOnlyRepo) GetWRPACCert(_, serial string) ([]byte, error) {
	return r.Repository.GetWRPACCert(r.ownerOf("WRPAC", serial), serial)
}

func (r serialOnlyRepo) GetWRPACChain(_, serial string) ([]byte, error) {
	return r.Repository.GetWRPACChain(r.ownerOf("WRPAC", serial), serial)
}

func (r serialOnlyRepo) GetWRPACKeyEnc(_, serial string) ([]byte, error) {
	return r.Repository.GetWRPACKeyEnc(r.ownerOf("WRPAC", serial), serial)
}

func (r serialOnlyRepo) DeleteWRPACKeyEnc(_, serial string) error {
	return r.Repository.DeleteWRPACKeyEnc(r.ownerOf("WRPAC", serial), serial)
}

func (r serialOnlyRepo) GetWRPRCJWS(_, id string) ([]byte, error) {
	return r.Repository.GetWRPRCJWS(r.ownerOf("WRPRC", id), id)
}

type guardEnv struct {
	t        *testing.T
	router   http.Handler
	repo     repository.Repository
	fileRepo *repository.FileRepository
	authSvc  *auth.Service
	issSvc   *issuance.Service
	tokens   map[string]string
}

// setupGuardEnv builds the full registrar (router, UI, API, issuance) on a file
// repository and a disposable PKI. Two organisations are registered with their
// certificates: A (alice) and B (bob, bea). carol and dave are not linked to any
// organisation; oscar is an operator and ada an administrator. The options
// configure the UI before the router is built.
func setupGuardEnv(t *testing.T, serialOnly bool, options ...func(*ui.UIHandler)) *guardEnv {
	t.Helper()
	return setupGuardEnvWrapped(t, serialOnly, nil, nil, nil, options...)
}

// setupGuardEnvWrapped is setupGuardEnv with a wrapper around the repository of the portal and one
// around the repository of the issuance service (either may be nil), to make a storage step fail, and
// a function that adjusts the configuration (may be nil).
func setupGuardEnvWrapped(t *testing.T, serialOnly bool, wrapPortal, wrapIssuance func(repository.Repository) repository.Repository, adjustConfig func(*config.Config), options ...func(*ui.UIHandler)) *guardEnv {
	t.Helper()
	dir := t.TempDir()

	fileRepo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	var repo repository.Repository = fileRepo
	if serialOnly {
		repo = serialOnlyRepo{fileRepo}
	}
	if wrapPortal != nil {
		repo = wrapPortal(repo)
	}
	for _, u := range []*model.User{
		{ID: "usr-alice", Username: "alice", Email: "alice@acme.example", Role: model.RoleDeclarant, Status: model.UserStatusActive, WRPIdentifiers: []string{guardWRPA}},
		{ID: "usr-bob", Username: "bob", Email: "bob@passerelle.example", Role: model.RoleDeclarant, Status: model.UserStatusActive, WRPIdentifiers: []string{guardWRPB}},
		{ID: "usr-bea", Username: "bea", Email: "bea@passerelle.example", Role: model.RoleDeclarant, Status: model.UserStatusActive, WRPIdentifiers: []string{guardWRPB}},
		{ID: "usr-carol", Username: "carol", Email: "carol@nouvelle.example", Role: model.RoleDeclarant, Status: model.UserStatusActive},
		{ID: "usr-dave", Username: "dave", Email: "dave@autre.example", Role: model.RoleDeclarant, Status: model.UserStatusActive},
		{ID: "usr-oscar", Username: "oscar", Email: "oscar@registre.example", Role: model.RoleOperator, Status: model.UserStatusActive},
		{ID: "usr-ada", Username: "ada", Email: "ada@registre.example", Role: model.RoleAdmin, Status: model.UserStatusActive},
	} {
		if err := fileRepo.SaveUser(u); err != nil {
			t.Fatalf("SaveUser: %v", err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = dir
	cfg.Paths.CADir = testpki.Dir(t)
	cfg.Security.KEKSecret = guardKEK
	if adjustConfig != nil {
		adjustConfig(cfg)
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("NewCALoader: %v", err)
	}
	signer, err := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	var issRepo repository.Repository = fileRepo
	if wrapIssuance != nil {
		issRepo = wrapIssuance(issRepo)
	}
	issSvc, err := issuance.NewService(issRepo, loader, cfg, dir)
	if err != nil {
		t.Fatalf("issuance.NewService: %v", err)
	}

	authSvc := auth.NewService(repo, guardKEK)
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthMode("mock")
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetKEKSecret(guardKEK)
	for _, opt := range options {
		opt(uiHandler)
	}

	apiHandler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
	apiHandler.SetCALoader(loader)
	apiHandler.SetIssuanceService(issSvc)

	e := &guardEnv{
		t:        t,
		router:   api.NewRouter(apiHandler, authSvc, uiHandler),
		repo:     repo,
		fileRepo: fileRepo,
		authSvc:  authSvc,
		issSvc:   issSvc,
		tokens:   map[string]string{},
	}
	e.registerWRP(guardWRPA, "000000018", "Acme Bank", "acme", "alice")
	e.registerWRP(guardWRPB, "000000042", "Passerelle EUDI", "passerelle", "bob")
	return e
}

func guardFixture(id, siren, name, slug string) model.WalletRelyingParty {
	return model.WalletRelyingParty{
		Identifier:  id,
		Identifiers: []model.Identifier{{Type: "SIREN", Value: siren}},
		LegalName:   name,
		TradeName:   name,
		Country:     "FR",
		URL:         "https://www." + slug + ".example",
		Contact:     &model.ElectronicAddress{Email: "contact@" + slug + ".example", Phone: "+33199000000"},
		RegistryURI: "http://localhost:8080/wrp/" + id,
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-" + slug,
			ServiceTradeName:  name + " Onboarding",
			Entitlements:      []string{"Service_Provider"},
			IntendedUses: []model.IntendedUse{{
				IntendedUseID: "iuse-" + slug + "-01",
				Purpose:       []model.LanguageString{{Lang: "fr", Value: "Ouverture de compte"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://www." + slug + ".example/privacy"},
				Credentials: []model.Credential{{
					Format: "dc+sd-jwt",
					Type:   "urn:eudi:pid:1",
					Claims: []model.Claim{{Path: []any{"family_name"}}},
				}},
			}},
		}},
	}
}

func (e *guardEnv) registerWRP(id, siren, name, slug, submitter string) {
	e.t.Helper()
	now := time.Now().UTC()
	req := &model.Request{
		RequestID:     "req-seed-" + slug,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: id,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   submitter,
		SubmittedAt:   &now,
		Proposed:      guardFixture(id, siren, name, slug),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		e.t.Fatalf("SaveRequest: %v", err)
	}
	if err := e.issSvc.ApplyAcceptedRequest(req, "oscar"); err != nil {
		e.t.Fatalf("ApplyAcceptedRequest %s: %v", id, err)
	}
}

// seedRequest stores a request without going through the form.
func (e *guardEnv) seedRequest(id, wrpID, reqType, status, submitter string) *model.Request {
	e.t.Helper()
	now := time.Now().UTC()
	req := &model.Request{
		RequestID:     id,
		Type:          reqType,
		WRPIdentifier: wrpID,
		Status:        status,
		SubmittedBy:   submitter,
		SubmittedAt:   &now,
		Proposed:      model.WalletRelyingParty{Identifier: wrpID, LegalName: "Request " + id},
		History:       []model.RequestHistoryEntry{{At: now, By: submitter, From: model.ReqStatusDraft, To: status}},
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		e.t.Fatalf("SaveRequest: %v", err)
	}
	return req
}

func (e *guardEnv) token(username string) string {
	e.t.Helper()
	if username == "" {
		return ""
	}
	if tok, ok := e.tokens[username]; ok {
		return tok
	}
	tok, _, err := e.authSvc.Authenticate(username)
	if err != nil {
		e.t.Fatalf("Authenticate %s: %v", username, err)
	}
	e.tokens[username] = tok
	return tok
}

// do sends a request to the router. For a POST, the valid CSRF token of the
// session is added to the form, unless it is already there (even empty).
func (e *guardEnv) do(method, path, username string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	tok := e.token(username)
	var req *http.Request
	if method == http.MethodPost {
		if form == nil {
			form = url.Values{}
		}
		if _, set := form["csrf_token"]; !set && tok != "" {
			form.Set("csrf_token", e.authSvc.GenerateCSRFToken(tok))
		}
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if tok != "" {
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

// decide records an operator decision through the API (/api/requests/{id}/decision).
func (e *guardEnv) decide(reqID, decision string) *httptest.ResponseRecorder {
	e.t.Helper()
	// The API requires the same review grid as the portal.
	body, _ := json.Marshal(map[string]any{"decision": decision, "reason": "Test decision", "checks": map[string]bool{
		"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
		"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true,
		"check_annex3_status": true,
	}})
	req := httptest.NewRequest(http.MethodPost, "/api/requests/"+reqID+"/decision", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token("oscar"))
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *guardEnv) wrp(id string) *model.WalletRelyingParty {
	e.t.Helper()
	w, err := e.fileRepo.GetWRP(id)
	if err != nil || w == nil {
		e.t.Fatalf("GetWRP %s: %v", id, err)
	}
	return w
}

func (e *guardEnv) user(username string) *model.User {
	e.t.Helper()
	u, err := e.fileRepo.GetUser(username)
	if err != nil || u == nil {
		e.t.Fatalf("GetUser %s: %v", username, err)
	}
	return u
}

func (e *guardEnv) activeCert(wrpID, certType string) model.CertificateHistoryEntry {
	e.t.Helper()
	for _, c := range e.wrp(wrpID).Certificates {
		if c.Type == certType && c.Status == "VALID" {
			return c
		}
	}
	e.t.Fatalf("no valid %s for %s", certType, wrpID)
	return model.CertificateHistoryEntry{}
}

func (e *guardEnv) audit(action, targetID string) []*model.AuditEntry {
	e.t.Helper()
	entries, err := e.fileRepo.ListAudit(repository.AuditFilter{Action: action, TargetID: targetID})
	if err != nil {
		e.t.Fatalf("ListAudit: %v", err)
	}
	return entries
}

func requestIDFromLocation(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/declarant/requests/") {
		t.Fatalf("unexpected redirect %q (HTTP %d): %s", loc, rec.Code, rec.Body.String())
	}
	return strings.Split(strings.TrimPrefix(loc, "/declarant/requests/"), "?")[0]
}

// createForm is the complete form for a new WRP, with both commitments ticked.
func createForm(siren, name string) url.Values {
	slug := strings.ToLower(strings.ReplaceAll(name, " ", ""))
	return url.Values{
		"identifier_type":       {"SIREN"},
		"identifier_val":        {siren},
		"legal_name":            {name},
		"trade_name":            {name},
		"country":               {"FR"},
		"site_url":              {"https://www." + slug + ".example"},
		"contact_email":         {"contact@" + slug + ".example"},
		"rep_name":              {"Representative " + name},
		"rep_role":              {"Managing director"},
		"rep_email":             {"rep@" + slug + ".example"},
		"rep_phone":             {"+33 1 99 00 00 00"},
		"mandate_ref":           {"Mandat 2026-12"},
		"no_other_registration": {"on"},
		"service_id":            {"srv-" + slug},
		"service_name":          {name + " Onboarding"},
		"entitlements":          {"Service_Provider"},
		"purpose":               {"Online account opening"},
		"policy_url":            {"https://www." + slug + ".example/privacy"},
		"claims":                {"family_name,given_name"},
		"cred_format":           {"dc+sd-jwt"},
		"cred_type":             {"urn:eudi:pid:1"},
		"confirm_accuracy":      {"true"},
	}
}

// usageForm adds an intended use to the existing service of a WRP.
func usageForm(e *guardEnv, wrpID, iuseID string) url.Values {
	w := e.wrp(wrpID)
	return url.Values{
		"from_wrp":         {wrpID},
		"service_id":       {w.Services[0].ServiceIdentifier},
		"service_name":     {w.Services[0].ServiceTradeName},
		"intended_use_id":  {iuseID},
		"entitlements":     {"Service_Provider"},
		"purpose":          {"Age verification"},
		"policy_url":       {w.URL + "/privacy"},
		"claims":           {"family_name,given_name"},
		"cred_format":      {"dc+sd-jwt"},
		"cred_type":        {"urn:eudi:pid:1"},
		"confirm_accuracy": {"true"},
	}
}

// ---------------------------------------------------------------------------
// Reading a request of another organisation
// ---------------------------------------------------------------------------

func TestGuard_RequestDetail_RefusedOutsideOrganisation(t *testing.T) {
	e := setupGuardEnv(t, false)
	bobReq := e.seedRequest("req-guard-bob", guardWRPB, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "bob")
	carolReq := e.seedRequest("req-guard-carol", "FR-SIREN-000000109", model.ReqTypeCreate, model.ReqStatusUnderReview, "carol")

	unknown := e.do(http.MethodGet, "/declarant/requests/req-inexistante", "alice", nil)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("missing request: HTTP %d, want 404", unknown.Code)
	}

	cases := []struct {
		user, reqID string
		want        int
	}{
		{"alice", bobReq.RequestID, http.StatusNotFound},   // other organisation
		{"alice", carolReq.RequestID, http.StatusNotFound}, // CREATE request of another account
		{"dave", bobReq.RequestID, http.StatusNotFound},    // account not linked to an organisation
		{"bob", bobReq.RequestID, http.StatusOK},           // author
		{"bea", bobReq.RequestID, http.StatusOK},           // same organisation
		{"carol", carolReq.RequestID, http.StatusOK},       // author of a creation, not linked to an organisation
		{"oscar", bobReq.RequestID, http.StatusOK},         // operator
		{"ada", bobReq.RequestID, http.StatusOK},           // administrator
	}
	for _, c := range cases {
		rec := e.do(http.MethodGet, "/declarant/requests/"+c.reqID, c.user, nil)
		if rec.Code != c.want {
			t.Errorf("%s reads %s: HTTP %d, want %d", c.user, c.reqID, rec.Code, c.want)
			continue
		}
		if c.want == http.StatusNotFound {
			if rec.Body.String() != unknown.Body.String() {
				t.Errorf("%s reads %s: the 404 response differs from that of a missing request", c.user, c.reqID)
			}
			if strings.Contains(rec.Body.String(), "Request "+c.reqID) {
				t.Errorf("%s reads %s: the content of the request is disclosed", c.user, c.reqID)
			}
		}
	}
}

// TestGuard_Downloads_ByReferenceOfAnotherOrganisation covers the
// downloads of the declarant area when the organisation given is the user's own
// but the serial number (or the WRPRC identifier) belongs to another
// organisation.
func TestGuard_Downloads_ByReferenceOfAnotherOrganisation(t *testing.T) {
	t.Run("postgres_repository_lookup_by_number", func(t *testing.T) {
		e := setupGuardEnv(t, true)
		bWRPAC := e.activeCert(guardWRPB, "WRPAC")
		bWRPRC := e.activeCert(guardWRPB, "WRPRC")

		gets := []string{
			fmt.Sprintf("/declarant/certificates/download-wrpac/%s?wrp=%s", bWRPAC.SerialHex, guardWRPA),
			fmt.Sprintf("/declarant/certificates/download-wrpac-chain/%s?wrp=%s", bWRPAC.SerialHex, guardWRPA),
			fmt.Sprintf("/declarant/certificates/download-wrprc/%s?wrp=%s", bWRPRC.ID, guardWRPA),
		}
		for _, p := range gets {
			if rec := e.do(http.MethodGet, p, "alice", nil); rec.Code != http.StatusNotFound {
				t.Errorf("GET %s by alice: HTTP %d, want 404", p, rec.Code)
			}
		}

		form := url.Values{"wrp_id": {guardWRPA}, "serial_hex": {bWRPAC.SerialHex}, "format": {"pem"}}
		if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form); rec.Code != http.StatusNotFound {
			t.Errorf("private key of B requested by alice: HTTP %d, want 404", rec.Code)
		}
		if k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPB, bWRPAC.SerialHex); err != nil || len(k) == 0 {
			t.Errorf("the pending private key of B was purged by alice's request")
		}

		// The legitimate holder can still download their own files.
		own := e.activeCert(guardWRPA, "WRPAC")
		ownRC := e.activeCert(guardWRPA, "WRPRC")
		for _, p := range []string{
			fmt.Sprintf("/declarant/certificates/download-wrpac/%s?wrp=%s", own.SerialHex, guardWRPA),
			fmt.Sprintf("/declarant/certificates/download-wrpac-chain/%s?wrp=%s", own.SerialHex, guardWRPA),
			fmt.Sprintf("/declarant/certificates/download-wrprc/%s?wrp=%s", ownRC.ID, guardWRPA),
		} {
			if rec := e.do(http.MethodGet, p, "alice", nil); rec.Code != http.StatusOK {
				t.Errorf("GET %s by alice: HTTP %d, want 200", p, rec.Code)
			}
		}
		ownForm := url.Values{"wrp_id": {guardWRPA}, "serial_hex": {own.SerialHex}, "format": {"pem"}}
		if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", ownForm); rec.Code != http.StatusOK {
			t.Errorf("private key of A by alice: HTTP %d, want 200", rec.Code)
		}
	})

	t.Run("file_repository_path_traversal", func(t *testing.T) {
		e := setupGuardEnv(t, false)
		bWRPAC := e.activeCert(guardWRPB, "WRPAC")
		traversal := "../../" + guardWRPB + "/wrpac/" + bWRPAC.SerialHex
		form := url.Values{"wrp_id": {guardWRPA}, "serial_hex": {traversal}, "format": {"pem"}}
		if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form); rec.Code != http.StatusNotFound {
			t.Errorf("private key of B through path traversal: HTTP %d, want 404", rec.Code)
		}
		if k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPB, bWRPAC.SerialHex); err != nil || len(k) == 0 {
			t.Errorf("the pending private key of B was purged")
		}
	})
}

// TestGuard_DeclarantRoutes_ObjectsOfAnotherOrganisation goes through the routes
// of the declarant area that designate an object by identifier.
func TestGuard_DeclarantRoutes_ObjectsOfAnotherOrganisation(t *testing.T) {
	e := setupGuardEnv(t, false)
	bobReq := e.seedRequest("req-guard-bob-rejected", guardWRPB, model.ReqTypeUpdateTransparency, model.ReqStatusAutoRejected, "bob")
	bWRPAC := e.activeCert(guardWRPB, "WRPAC")
	bLegalName := e.wrp(guardWRPB).LegalName

	type check struct {
		name   string
		method string
		path   string
		form   url.Values
		want   int
	}
	checks := []check{
		{"request detail", http.MethodGet, "/declarant/requests/" + bobReq.RequestID, nil, http.StatusNotFound},
		{"abandoning a request", http.MethodPost, "/declarant/requests/" + bobReq.RequestID + "/delete", nil, http.StatusNotFound},
		{"filing on behalf of another WRP", http.MethodPost, "/declarant/new-request", usageForm(e, guardWRPB, "iuse-intruder"), http.StatusForbidden},
		{"domains (read)", http.MethodGet, "/declarant/domains?wrp=" + guardWRPB, nil, http.StatusForbidden},
		{"domains (write)", http.MethodPost, "/declarant/domains", url.Values{"wrp": {guardWRPB}, "dns_names": {"intruder.example"}}, http.StatusForbidden},
		{"private key of another WRP", http.MethodPost, "/declarant/certificates/download-key", url.Values{"wrp_id": {guardWRPB}, "serial_hex": {bWRPAC.SerialHex}, "format": {"pem"}}, http.StatusForbidden},
		{"certificate of another WRP", http.MethodGet, "/declarant/certificates/download-wrpac/" + bWRPAC.SerialHex + "?wrp=" + guardWRPB, nil, http.StatusForbidden},
		{"suspension of another WRP", http.MethodPost, "/declarant/wrp/" + guardWRPB + "/suspend", nil, http.StatusForbidden},
		{"cancellation of another WRP", http.MethodPost, "/declarant/wrp/" + guardWRPB + "/cancel", nil, http.StatusForbidden},
	}
	for _, c := range checks {
		rec := e.do(c.method, c.path, "alice", c.form)
		if rec.Code != c.want {
			t.Errorf("%s (%s %s): HTTP %d, want %d", c.name, c.method, c.path, rec.Code, c.want)
		}
	}

	// Filtered read pages: nothing of B appears for alice.
	for _, p := range []string{"/declarant", "/declarant/certificates?wrp=" + guardWRPB, "/declarant/new-request?from_wrp=" + guardWRPB} {
		rec := e.do(http.MethodGet, p, "alice", nil)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s: HTTP %d, want 200", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), bLegalName) || strings.Contains(rec.Body.String(), bobReq.RequestID) {
			t.Errorf("GET %s: data of B is shown to alice", p)
		}
	}

	if r, err := e.fileRepo.GetRequest(bobReq.RequestID); err != nil || r.Status != model.ReqStatusAutoRejected {
		t.Errorf("bob's request was modified or deleted by alice")
	}
	if w := e.wrp(guardWRPB); w.Status != model.WRPStatusRegistered {
		t.Errorf("the status of B changed: %s", w.Status)
	}
}

// ---------------------------------------------------------------------------
// Abandoning a request instead of deleting it
// ---------------------------------------------------------------------------

func TestGuard_AbandonInsteadOfDeletion(t *testing.T) {
	e := setupGuardEnv(t, false)
	rejected := e.seedRequest("req-guard-rejected", "FR-SIREN-000000117", model.ReqTypeCreate, model.ReqStatusAutoRejected, "carol")
	inReview := e.seedRequest("req-guard-review", "FR-SIREN-000000125", model.ReqTypeCreate, model.ReqStatusUnderReview, "carol")
	rejected2 := e.seedRequest("req-guard-rejected-2", "FR-SIREN-000000133", model.ReqTypeCreate, model.ReqStatusAutoRejected, "carol")
	conflict := e.seedRequest("req-guard-conflict", "FR-SIREN-000000141", model.ReqTypeCreate, model.ReqStatusUnderReview, "dave")

	t.Run("button_depends_on_status", func(t *testing.T) {
		body := e.do(http.MethodGet, "/declarant/requests/"+inReview.RequestID, "carol", nil).Body.String()
		if strings.Contains(body, "/declarant/requests/"+inReview.RequestID+"/delete") {
			t.Errorf("a request under review still offers deletion")
		}
		body = e.do(http.MethodGet, "/declarant/requests/"+rejected.RequestID, "carol", nil).Body.String()
		if !strings.Contains(body, "/declarant/requests/"+rejected.RequestID+"/delete") {
			t.Errorf("an automatically rejected request does not offer abandonment")
		}
	})

	t.Run("other_declarant", func(t *testing.T) {
		if rec := e.do(http.MethodPost, "/declarant/requests/"+rejected.RequestID+"/delete", "alice", nil); rec.Code != http.StatusNotFound {
			t.Errorf("alice abandons carol's request: HTTP %d, want 404", rec.Code)
		}
	})

	t.Run("status_not_abandonable", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/declarant/requests/"+inReview.RequestID+"/delete", "carol", nil)
		if rec.Code != http.StatusConflict {
			t.Errorf("abandoning a request under review: HTTP %d, want 409", rec.Code)
		}
		r, err := e.fileRepo.GetRequest(inReview.RequestID)
		if err != nil || r.Status != model.ReqStatusUnderReview {
			t.Errorf("the request under review was deleted or modified")
		}
	})

	t.Run("abandonment_by_the_author", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/declarant/requests/"+rejected.RequestID+"/delete", "carol", nil)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("abandonment by the author: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
		}
		r, err := e.fileRepo.GetRequest(rejected.RequestID)
		if err != nil || r == nil {
			t.Fatalf("the request was physically deleted")
		}
		if r.Status != model.ReqStatusAbandoned {
			t.Errorf("status %s, want %s", r.Status, model.ReqStatusAbandoned)
		}
		last := r.History[len(r.History)-1]
		if last.From != model.ReqStatusAutoRejected || last.To != model.ReqStatusAbandoned || last.By != "carol" {
			t.Errorf("history: %+v", last)
		}
		if a := e.audit("REQUEST_ABANDON", rejected.RequestID); len(a) != 1 || a[0].Actor != "carol" {
			t.Errorf("REQUEST_ABANDON audit entry expected, got %d", len(a))
		}
		// A second abandonment is refused.
		if rec := e.do(http.MethodPost, "/declarant/requests/"+rejected.RequestID+"/delete", "carol", nil); rec.Code != http.StatusConflict {
			t.Errorf("second abandonment: HTTP %d, want 409", rec.Code)
		}
	})

	// Staff close a request from the operator area (reason, notice, separation of
	// duties); the author's route does not take them.
	t.Run("operator_model_role", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/declarant/requests/"+rejected2.RequestID+"/delete", "oscar", nil)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Fatalf("abandonment by the operator through the author's route: HTTP %d, want 403", rec.Code)
		}
		r, err := e.fileRepo.GetRequest(rejected2.RequestID)
		if err != nil || r.Status == model.ReqStatusAbandoned {
			t.Errorf("the request was abandoned by staff without a reason")
		}
	})

	t.Run("operator_area", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/operator/requests/"+conflict.RequestID+"/delete", "oscar", url.Values{"reason": {"Duplicate of another application"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("abandonment from the operator area: HTTP %d, want 303", rec.Code)
		}
		r, err := e.fileRepo.GetRequest(conflict.RequestID)
		if err != nil || r == nil {
			t.Fatalf("the request was physically deleted from the operator area")
		}
		if r.Status != model.ReqStatusAbandoned {
			t.Errorf("status %s, want %s", r.Status, model.ReqStatusAbandoned)
		}
		if a := e.audit("REQUEST_ABANDON", conflict.RequestID); len(a) != 1 || a[0].Actor != "oscar" {
			t.Errorf("REQUEST_ABANDON audit entry expected for the operator")
		}
	})
}

// ---------------------------------------------------------------------------
// An intended use filed on a suspended or cancelled WRP
// ---------------------------------------------------------------------------

func TestGuard_UsageOnSuspendedOrCancelledWRP(t *testing.T) {
	for _, status := range []string{model.WRPStatusSuspended, model.WRPStatusCancelled} {
		t.Run(status, func(t *testing.T) {
			e := setupGuardEnv(t, false)
			action := "suspend"
			if status == model.WRPStatusCancelled {
				action = "cancel"
			}
			if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/"+action, "alice", nil); rec.Code != http.StatusSeeOther {
				t.Fatalf("%s: HTTP %d", action, rec.Code)
			}
			before := e.wrp(guardWRPA)
			if before.Status != status {
				t.Fatalf("status after %s: %s", action, before.Status)
			}
			reqsBefore, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})

			rec := e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, "iuse-after-"+action))
			if rec.Code != http.StatusConflict {
				t.Errorf("intended use on WRP %s: HTTP %d, want 409", status, rec.Code)
			}
			after := e.wrp(guardWRPA)
			if after.Status != status {
				t.Errorf("filing an intended use moved the WRP from %s to %s", status, after.Status)
			}
			valid := 0
			for _, c := range after.Certificates {
				if c.Status == "VALID" {
					valid++
				}
			}
			if valid != 0 {
				t.Errorf("%d valid certificate(s) issued on a %s WRP", valid, status)
			}
			reqsAfter, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})
			if len(reqsAfter) != len(reqsBefore) {
				t.Errorf("a request was created: %d -> %d", len(reqsBefore), len(reqsAfter))
			}

			if rec := e.do(http.MethodPost, "/declarant/domains", "alice", url.Values{"wrp": {guardWRPA}, "dns_names": {"api.acme.example"}}); rec.Code != http.StatusConflict {
				t.Errorf("domains on WRP %s: HTTP %d, want 409", status, rec.Code)
			}
		})
	}

	t.Run("single_open_identity_request", func(t *testing.T) {
		e := setupGuardEnv(t, false)
		e.seedRequest("req-guard-identity", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
		// A pure intended use remains allowed ...
		if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, "iuse-transparency")); rec.Code != http.StatusSeeOther {
			t.Errorf("pure intended use with an open identity request: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
		}
		// ... but not a second identity request (DNS names of the service).
		form := usageForm(e, guardWRPA, "iuse-domains")
		form.Set("dns_names", "api.acme.example")
		reqsBefore, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})
		if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form); rec.Code != http.StatusConflict {
			t.Errorf("second identity request: HTTP %d, want 409", rec.Code)
		}
		reqsAfter, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})
		if len(reqsAfter) != len(reqsBefore) {
			t.Errorf("a request was created: %d -> %d", len(reqsBefore), len(reqsAfter))
		}
	})
}

// ---------------------------------------------------------------------------
// Linking the account when the CREATE request is applied
// ---------------------------------------------------------------------------

func linked(u *model.User, wrpID string) bool {
	for _, id := range u.WRPIdentifiers {
		if id == wrpID {
			return true
		}
	}
	return false
}

func TestGuard_AttachmentOnApplication(t *testing.T) {
	e := setupGuardEnv(t, false)

	// carol files a creation, which is accepted.
	idC := "FR-SIREN-000000109"
	recC := e.do(http.MethodPost, "/declarant/new-request", "carol", createForm("000000109", "Nouvelle Banque"))
	if recC.Code != http.StatusSeeOther {
		t.Fatalf("filing by carol: HTTP %d: %s", recC.Code, recC.Body.String())
	}
	reqC := requestIDFromLocation(t, recC)
	if linked(e.user("carol"), idC) {
		t.Errorf("carol is linked to %s as soon as the request is filed, before any check", idC)
	}
	if rec := e.do(http.MethodGet, "/declarant/requests/"+reqC, "carol", nil); rec.Code != http.StatusOK {
		t.Errorf("carol can no longer see her request: HTTP %d", rec.Code)
	}
	if rec := e.decide(reqC, "ACCEPTED"); rec.Code != http.StatusOK {
		t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !linked(e.user("carol"), idC) {
		t.Errorf("carol is not linked to %s after her request is applied", idC)
	}
	if a := e.audit("USER_ASSIGN_WRP", "carol"); len(a) != 1 || a[0].Details["wrp"] != idC {
		t.Errorf("USER_ASSIGN_WRP audit entry expected: %d", len(a))
	}
	if rec := e.do(http.MethodGet, "/declarant/certificates?wrp="+idC, "carol", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), idC) {
		t.Errorf("carol cannot access the certificates of her WRP: HTTP %d", rec.Code)
	}

	// dave files a creation, which is refused: no link.
	idD := "FR-SIREN-000000158"
	recD := e.do(http.MethodPost, "/declarant/new-request", "dave", createForm("000000158", "Societe Refusee"))
	if recD.Code != http.StatusSeeOther {
		t.Fatalf("filing by dave: HTTP %d: %s", recD.Code, recD.Body.String())
	}
	reqD := requestIDFromLocation(t, recD)
	if rec := e.decide(reqD, "REFUSED"); rec.Code != http.StatusOK {
		t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if linked(e.user("dave"), idD) {
		t.Errorf("dave remains linked to %s after his request is refused", idD)
	}
	if rec := e.do(http.MethodGet, "/declarant/requests/"+reqD, "dave", nil); rec.Code != http.StatusOK {
		t.Errorf("dave can no longer see his refused request: HTTP %d", rec.Code)
	}

	// A creation rejected by the automatic checks does not link the account either.
	bad := createForm("000000159", "Rejected Company") // invalid Luhn key
	recBad := e.do(http.MethodPost, "/declarant/new-request", "dave", bad)
	if recBad.Code != http.StatusSeeOther {
		t.Fatalf("rejected filing: HTTP %d: %s", recBad.Code, recBad.Body.String())
	}
	if linked(e.user("dave"), "FR-SIREN-000000159") {
		t.Errorf("dave is linked to an organisation whose request is automatically rejected")
	}
}

// ---------------------------------------------------------------------------
// Suspension and cancellation by the WRP (art. 9(3))
// ---------------------------------------------------------------------------

func TestDeclarant_SelfServiceSuspensionAndCancellation(t *testing.T) {
	e := setupGuardEnv(t, false)
	cancelAction := `action="/declarant/wrp/` + guardWRPA + `/cancel"`
	suspendAction := `action="/declarant/wrp/` + guardWRPA + `/suspend"`

	page := e.do(http.MethodGet, "/declarant/certificates?wrp="+guardWRPA, "alice", nil).Body.String()
	if !strings.Contains(page, suspendAction) || !strings.Contains(page, cancelAction) {
		t.Errorf("the certificates page of a registered WRP must offer suspension and cancellation")
	}
	staffPage := e.do(http.MethodGet, "/declarant/certificates?wrp="+guardWRPA, "oscar", nil).Body.String()
	if strings.Contains(staffPage, suspendAction) || strings.Contains(staffPage, cancelAction) {
		t.Errorf("the declarant area must not offer suspension to an operator (who uses /operator)")
	}
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "oscar", nil); rec.Code != http.StatusForbidden {
		t.Errorf("suspension by an operator through the declarant area: HTTP %d, want 403", rec.Code)
	}

	// 1. Suspension from REGISTERED.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}
	w := e.wrp(guardWRPA)
	if w.Status != model.WRPStatusSuspended {
		t.Fatalf("status %s, want %s", w.Status, model.WRPStatusSuspended)
	}
	for _, c := range w.Certificates {
		if c.Status == "VALID" {
			t.Errorf("certificate %s %s%s still valid after the suspension", c.Type, c.SerialHex, c.ID)
		}
	}
	if n := len(w.StatusHistory); n == 0 || w.StatusHistory[n-1].Origin != "WRP_SELF" || w.StatusHistory[n-1].ToStatus != model.WRPStatusSuspended {
		t.Errorf("status history of the WRP not recorded (origin WRP_SELF)")
	}
	if a := e.audit("WRP_SUSPENDED", guardWRPA); len(a) != 1 || a[0].Actor != "alice" {
		t.Errorf("WRP_SUSPENDED audit entry expected in alice's name: %d", len(a))
	}
	page = e.do(http.MethodGet, "/declarant/certificates?wrp="+guardWRPA, "alice", nil).Body.String()
	if strings.Contains(page, suspendAction) || !strings.Contains(page, cancelAction) {
		t.Errorf("suspended WRP: only cancellation must be offered")
	}

	// 2. Second suspension refused.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil); rec.Code != http.StatusConflict {
		t.Errorf("suspending an already suspended WRP: HTTP %d, want 409", rec.Code)
	}

	// 3. Cancellation from SUSPENDED.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation: HTTP %d", rec.Code)
	}
	if w := e.wrp(guardWRPA); w.Status != model.WRPStatusCancelled {
		t.Fatalf("status %s, want %s", w.Status, model.WRPStatusCancelled)
	}
	if a := e.audit("WRP_CANCELLED", guardWRPA); len(a) != 1 || a[0].Actor != "alice" {
		t.Errorf("WRP_CANCELLED audit entry expected in alice's name: %d", len(a))
	}

	// 4. CANCELLED is terminal: neither a new cancellation nor a suspension.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil); rec.Code != http.StatusConflict {
		t.Errorf("cancelling a cancelled WRP: HTTP %d, want 409", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil); rec.Code != http.StatusConflict {
		t.Errorf("suspending a cancelled WRP: HTTP %d, want 409", rec.Code)
	}
	if w := e.wrp(guardWRPA); w.Status != model.WRPStatusCancelled {
		t.Errorf("a cancelled WRP changed status: %s", w.Status)
	}
	page = e.do(http.MethodGet, "/declarant/certificates?wrp="+guardWRPA, "alice", nil).Body.String()
	if strings.Contains(page, suspendAction) || strings.Contains(page, cancelAction) {
		t.Errorf("cancelled WRP: no action must be offered")
	}

	// 5. Direct cancellation from REGISTERED (B, by bea); retention (art. 10):
	// versions and requests are kept.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPB+"/cancel", "bea", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation of B: HTTP %d", rec.Code)
	}
	if w := e.wrp(guardWRPB); w.Status != model.WRPStatusCancelled {
		t.Errorf("status of B %s, want %s", w.Status, model.WRPStatusCancelled)
	}
	if versions, err := e.fileRepo.ListWRPVersions(guardWRPB); err != nil || len(versions) == 0 {
		t.Errorf("versions of B not kept after cancellation: %v %v", versions, err)
	}
	if r, err := e.fileRepo.GetRequest("req-seed-passerelle"); err != nil || r == nil {
		t.Errorf("registration request of B not kept after cancellation")
	}
}

// ---------------------------------------------------------------------------
// Commitments are never pre-ticked, and are sent and checked on the server
// ---------------------------------------------------------------------------

var checkboxTag = regexp.MustCompile(`<input[^>]*type="checkbox"[^>]*>`)

func findCheckbox(body, id string) string {
	for _, tag := range checkboxTag.FindAllString(body, -1) {
		if strings.Contains(tag, `id="`+id+`"`) {
			return tag
		}
	}
	return ""
}

func isChecked(tag string) bool {
	return regexp.MustCompile(`\schecked(\s|>|=|/)`).MatchString(tag)
}

func TestGuard_CommitmentsNotPreTickedAndChecked(t *testing.T) {
	e := setupGuardEnv(t, false)

	t.Run("full_form", func(t *testing.T) {
		body := e.do(http.MethodGet, "/declarant/new-request", "carol", nil).Body.String()
		acc := findCheckbox(body, "chk-accuracy")
		if acc == "" || isChecked(acc) || !strings.Contains(acc, `name="confirm_accuracy"`) {
			t.Errorf("accuracy checkbox: %q (want: named confirm_accuracy, not ticked)", acc)
		}
		other := findCheckbox(body, "chk-no-other")
		if other == "" || isChecked(other) {
			t.Errorf("declaration of no registration elsewhere: %q (want: not ticked)", other)
		}
	})

	t.Run("shortcut_form", func(t *testing.T) {
		body := e.do(http.MethodGet, "/declarant/new-request?from_wrp="+guardWRPA, "alice", nil).Body.String()
		acc := findCheckbox(body, "chk-accuracy")
		if acc == "" || isChecked(acc) || !strings.Contains(acc, `name="confirm_accuracy"`) {
			t.Errorf("accuracy checkbox: %q (want: named confirm_accuracy, not ticked)", acc)
		}
		for _, f := range []string{`name="confirm_true"`, `name="mandate_confirm"`} {
			if strings.Contains(body, f) {
				t.Errorf("hidden field %s: commitment simulated", f)
			}
		}
	})

	count := func() int {
		reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{})
		return len(reqs)
	}

	t.Run("creation_refused_without_commitments", func(t *testing.T) {
		for _, missing := range []string{"confirm_accuracy", "no_other_registration"} {
			n := count()
			form := createForm("000000182", "Without Commitment")
			form.Del(missing)
			if rec := e.do(http.MethodPost, "/declarant/new-request", "carol", form); rec.Code != http.StatusBadRequest {
				t.Errorf("creation without %s: HTTP %d, want 400", missing, rec.Code)
			}
			if count() != n {
				t.Errorf("creation without %s: a request was stored", missing)
			}
		}
	})

	t.Run("intended_use_refused_without_commitment", func(t *testing.T) {
		n := count()
		form := usageForm(e, guardWRPA, "iuse-without-commitment")
		form.Del("confirm_accuracy")
		if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form); rec.Code != http.StatusBadRequest {
			t.Errorf("intended use without confirm_accuracy: HTTP %d, want 400", rec.Code)
		}
		if count() != n {
			t.Errorf("intended use without commitment: a request was stored")
		}
	})

	t.Run("commitments_stored", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/declarant/new-request", "carol", createForm("000000190", "With Commitments"))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("creation: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		r, err := e.fileRepo.GetRequest(requestIDFromLocation(t, rec))
		if err != nil {
			t.Fatalf("GetRequest: %v", err)
		}
		got := map[string]string{}
		for _, en := range r.Commitments {
			got[en.Code] = en.By
		}
		if got[model.CommitmentAccuracy] != "carol" || got[model.CommitmentNoOtherRegistration] != "carol" {
			t.Errorf("stored commitments: %+v", r.Commitments)
		}

		rec = e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, "iuse-with-commitment"))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("intended use: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		r, err = e.fileRepo.GetRequest(requestIDFromLocation(t, rec))
		if err != nil {
			t.Fatalf("GetRequest: %v", err)
		}
		if len(r.Commitments) != 1 || r.Commitments[0].Code != model.CommitmentAccuracy || r.Commitments[0].By != "alice" {
			t.Errorf("commitments of the intended use: %+v", r.Commitments)
		}
	})
}

// ---------------------------------------------------------------------------
// CSRF and session checks
// ---------------------------------------------------------------------------

func TestDeclarant_CSRF_Protection(t *testing.T) {
	e := setupGuardEnv(t, false)
	rejected := e.seedRequest("req-guard-csrf", guardWRPA, model.ReqTypeUpdateTransparency, model.ReqStatusAutoRejected, "alice")
	aWRPAC := e.activeCert(guardWRPA, "WRPAC")

	routes := []struct {
		path string
		form url.Values
	}{
		{"/declarant/new-request", usageForm(e, guardWRPA, "iuse-csrf")},
		{"/declarant/domains", url.Values{"wrp": {guardWRPA}, "dns_names": {"csrf.acme.example"}}},
		{"/declarant/requests/" + rejected.RequestID + "/delete", url.Values{}},
		{"/declarant/certificates/download-key", url.Values{"wrp_id": {guardWRPA}, "serial_hex": {aWRPAC.SerialHex}, "format": {"pem"}}},
		{"/declarant/wrp/" + guardWRPA + "/suspend", url.Values{}},
		{"/declarant/wrp/" + guardWRPA + "/cancel", url.Values{}},
	}
	reqsBefore, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{})
	for _, rt := range routes {
		for name, token := range map[string]string{"missing": "", "forged": "forged-invalid-csrf-token", "from another session": e.authSvc.GenerateCSRFToken(e.token("bob"))} {
			form := url.Values{}
			for k, v := range rt.form {
				form[k] = v
			}
			form["csrf_token"] = []string{token}
			if rec := e.do(http.MethodPost, rt.path, "alice", form); rec.Code != http.StatusForbidden {
				t.Errorf("POST %s, %s token: HTTP %d, want 403", rt.path, name, rec.Code)
			}
		}
	}
	reqsAfter, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{})
	if len(reqsAfter) != len(reqsBefore) {
		t.Errorf("a request was created without a valid CSRF token")
	}
	if r, _ := e.fileRepo.GetRequest(rejected.RequestID); r == nil || r.Status != model.ReqStatusAutoRejected {
		t.Errorf("the request changed without a valid CSRF token")
	}
	if w := e.wrp(guardWRPA); w.Status != model.WRPStatusRegistered {
		t.Errorf("the WRP changed status without a valid CSRF token: %s", w.Status)
	}
	if k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, aWRPAC.SerialHex); err != nil || len(k) == 0 {
		t.Errorf("the private key was handed over without a valid CSRF token")
	}
}

func TestDeclarant_AuthGuard_Session(t *testing.T) {
	e := setupGuardEnv(t, false)
	aWRPAC := e.activeCert(guardWRPA, "WRPAC")
	gets := []string{
		"/declarant",
		"/declarant/new-request",
		"/declarant/requests/req-seed-acme",
		"/declarant/certificates",
		"/declarant/domains?wrp=" + guardWRPA,
		"/declarant/certificates/download-wrpac/" + aWRPAC.SerialHex + "?wrp=" + guardWRPA,
	}
	posts := []string{
		"/declarant/new-request",
		"/declarant/requests/req-seed-acme/delete",
		"/declarant/certificates/download-key",
		"/declarant/wrp/" + guardWRPA + "/suspend",
		"/declarant/wrp/" + guardWRPA + "/cancel",
	}
	sessions := map[string]string{"no session": "", "forged session": "Zm9yZ2Vk.c2lnbmF0dXJl"}
	for name, cookie := range sessions {
		for _, p := range gets {
			req := httptest.NewRequest(http.MethodGet, p, nil)
			if cookie != "" {
				req.AddCookie(&http.Cookie{Name: "session_token", Value: cookie})
			}
			rec := httptest.NewRecorder()
			e.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
				t.Errorf("GET %s %s: HTTP %d to %q, want 303 to /login", p, name, rec.Code, rec.Header().Get("Location"))
			}
		}
		for _, p := range posts {
			req := httptest.NewRequest(http.MethodPost, p, strings.NewReader("csrf_token=x"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if cookie != "" {
				req.AddCookie(&http.Cookie{Name: "session_token", Value: cookie})
			}
			rec := httptest.NewRecorder()
			e.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusSeeOther && rec.Code != http.StatusForbidden {
				t.Errorf("POST %s %s: HTTP %d, want 303 to /login or 403", p, name, rec.Code)
			}
		}
	}
	if w := e.wrp(guardWRPA); w.Status != model.WRPStatusRegistered {
		t.Errorf("the WRP changed status without a session: %s", w.Status)
	}
	if r, _ := e.fileRepo.GetRequest("req-seed-acme"); r == nil {
		t.Errorf("the request disappeared without a session")
	}
	if k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, aWRPAC.SerialHex); err != nil || len(k) == 0 {
		t.Errorf("the private key was handed over without a session")
	}
}

// The private key of a WRPAC is handed to a declarant of the organisation only: staff can
// read a WRP but must not obtain its key, which a download also deletes from the server.
func TestGuard_DownloadKey_DeclarantOfTheOrganisationOnly(t *testing.T) {
	e := setupGuardEnv(t, false)
	aWRPAC := e.activeCert(guardWRPA, "WRPAC")
	form := func(format, password string) url.Values {
		v := url.Values{"wrp_id": {guardWRPA}, "serial_hex": {aWRPAC.SerialHex}, "format": {format}}
		if password != "" {
			v.Set("password", password)
		}
		return v
	}
	stored := func() bool {
		k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, aWRPAC.SerialHex)
		return err == nil && len(k) > 0
	}

	for _, staff := range []string{"oscar", "ada"} {
		if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", staff, form("pem", "")); rec.Code != http.StatusForbidden {
			t.Errorf("private key requested by %s: HTTP %d, want 403", staff, rec.Code)
		}
		if !stored() {
			t.Fatalf("the private key was consumed by %s", staff)
		}
	}

	// PKCS#12 needs a password chosen by the declarant: no default one.
	for _, pw := range []string{"", "short", "changeit"} {
		if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form("p12", pw)); rec.Code != http.StatusBadRequest {
			t.Errorf("PKCS#12 with password %q: HTTP %d, want 400", pw, rec.Code)
		}
		if !stored() {
			t.Fatalf("the private key was consumed by a refused PKCS#12 request (password %q)", pw)
		}
	}
	if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form("der", "")); rec.Code != http.StatusBadRequest {
		t.Errorf("unsupported format: HTTP %d, want 400", rec.Code)
	}
	if !stored() {
		t.Fatalf("the private key was consumed by a request with an unsupported format")
	}

	rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form("p12", "a-long-passphrase-1"))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-pkcs12" {
		t.Fatalf("PKCS#12 by alice: HTTP %d (%s)", rec.Code, rec.Header().Get("Content-Type"))
	}
	if stored() {
		t.Errorf("the private key is still stored after its delivery")
	}
	assertModernPKCS12(t, rec.Body.Bytes(), "a-long-passphrase-1")
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("the PKCS#12 download is cacheable: Cache-Control %q", cc)
	}
	if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", form("pem", "")); rec.Code != http.StatusGone {
		t.Errorf("second download: HTTP %d, want 410", rec.Code)
	}
}

// Separation of duties: the person who submitted a request takes no part in its review,
// on any of the review actions, while another member of staff can.
func TestGuard_OperatorCannotActOnTheirOwnRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	own := e.seedRequest("req-guard-oscar-own", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "oscar")

	actions := []string{"assign", "domains/verify", "domains/override", "domains", "comment", "sync-version", "decision"}
	for _, action := range actions {
		path := "/operator/requests/" + own.RequestID + "/" + action
		if rec := e.do(http.MethodPost, path, "oscar", url.Values{"comment": {"mine"}, "decision": {"ACCEPTED"}}); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s by its submitter: HTTP %d, want 403", path, rec.Code)
		}
	}
	stored, err := e.fileRepo.GetRequest(own.RequestID)
	if err != nil || stored == nil {
		t.Fatalf("GetRequest: %v", err)
	}
	if stored.Status != model.ReqStatusUnderReview || stored.AssignedTo != "" || len(stored.History) != len(own.History) {
		t.Errorf("the request was modified by its submitter: status %q, assigned to %q, %d history entries", stored.Status, stored.AssignedTo, len(stored.History))
	}

	// Another member of staff is not refused for this reason.
	for _, action := range []string{"assign", "comment"} {
		path := "/operator/requests/" + own.RequestID + "/" + action
		if rec := e.do(http.MethodPost, path, "ada", url.Values{"comment": {"a comment"}}); rec.Code == http.StatusForbidden {
			t.Errorf("POST %s by another member of staff: HTTP 403", path)
		}
	}
}

// assertModernPKCS12 checks that a PKCS#12 file is protected with PBES2 (PBKDF2
// and AES) and an HMAC-SHA-256 MAC, not with the RC2 / triple-DES profile, and
// that it opens with its password.
func assertModernPKCS12(t *testing.T, pfx []byte, password string) {
	t.Helper()
	oid := func(der ...byte) []byte { return der }
	if !bytes.Contains(pfx, oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d)) {
		t.Errorf("the PKCS#12 file does not use PBES2")
	}
	if !bytes.Contains(pfx, oid(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01)) {
		t.Errorf("the PKCS#12 MAC is not HMAC-SHA-256")
	}
	for name, legacy := range map[string][]byte{
		"pbeWithSHAAnd3-KeyTripleDES-CBC": oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03),
		"pbeWithSHAAnd40BitRC2-CBC":       oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06),
		"SHA-1 MAC":                       oid(0x2b, 0x0e, 0x03, 0x02, 0x1a),
	} {
		if bytes.Contains(pfx, legacy) {
			t.Errorf("the PKCS#12 file uses the legacy %s", name)
		}
	}
	if _, cert, _, err := pkcs12.DecodeChain(pfx, password); err != nil || cert == nil {
		t.Errorf("the PKCS#12 file does not open with its password: %v", err)
	}
}

// A failure on the server side reaches the user as a generic message: the text of
// the underlying error (cipher, parser, library) stays in the log.
func TestGuard_DownloadKey_InternalErrorTextIsNotShown(t *testing.T) {
	e := setupGuardEnv(t, false)
	wrpac := e.activeCert(guardWRPA, "WRPAC")
	// A stored key that cannot be decrypted.
	if err := e.fileRepo.SaveWRPACKeyEnc(guardWRPA, wrpac.SerialHex, []byte("not an encrypted key at all, but long enough to be parsed")); err != nil {
		t.Fatalf("SaveWRPACKeyEnc: %v", err)
	}
	rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice",
		url.Values{"wrp_id": {guardWRPA}, "serial_hex": {wrpac.SerialHex}, "format": {"pem"}})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP %d, want 500: %s", rec.Code, rec.Body.String())
	}
	body := strings.ToLower(rec.Body.String())
	for _, leak := range []string{"cipher", "gcm", "authentication", "nonce", "ciphertext", "too short", "crypto"} {
		if strings.Contains(body, leak) {
			t.Errorf("the answer carries internal error text (%q): %s", leak, rec.Body.String())
		}
	}
	if strings.TrimSpace(rec.Body.String()) != "The stored private key could not be decrypted." {
		t.Errorf("unexpected answer: %q", rec.Body.String())
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

// Test API (/api/v1/test/*): lets scripts register an entity, have it accepted
// automatically and fetch its WRPAC and WRPRC. It is only routed when debug
// tools are enabled outside production (REGISTRAR_DEBUG_TOOLS=true), and only
// answers callers authenticated with an API key (never a browser cookie, so
// these state-changing endpoints are not exposed to CSRF).

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"software.sslmate.com/src/go-pkcs12"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// EnableTestAPI turns the test API on. kekSecret decrypts stored WRPAC keys.
func (h *APIHandler) EnableTestAPI(enabled bool, env, kekSecret string) {
	h.testAPIEnabled = enabled
	h.testAPIEnv = env
	h.kekSecret = kekSecret
}

// TestAPIEnabled reports whether the test API is routed. It needs the debug
// flag and an explicit local, dev or test environment (see config.Environment).
func (h *APIHandler) TestAPIEnabled() bool {
	if h == nil || !h.testAPIEnabled {
		return false
	}
	return !config.IsProductionEnv(h.testAPIEnv)
}

func registerTestAPI(mux *http.ServeMux, h *APIHandler) {
	mux.HandleFunc("GET /api/v1/test/openapi.json", h.HandleTestAPIOpenAPI)
	mux.HandleFunc("POST /api/v1/test/entities", h.testAuth(h.HandleTestCreateEntity))
	mux.HandleFunc("GET /api/v1/test/entities/{id}", h.testAuth(h.HandleTestGetEntity))
	mux.HandleFunc("DELETE /api/v1/test/entities/{id}", h.testAuth(h.HandleTestDeleteEntity))
	mux.HandleFunc("GET /api/v1/test/entities/{id}/wrpac", h.testAuth(h.HandleTestGetWRPAC))
	mux.HandleFunc("POST /api/v1/test/entities/{id}/wrpac/key", h.testAuth(h.HandleTestGetWRPACKey))
	mux.HandleFunc("GET /api/v1/test/entities/{id}/wrprc", h.testAuth(h.HandleTestGetWRPRC))
	mux.HandleFunc("POST /api/v1/test/entities/{id}/revoke", h.testAuth(h.HandleTestRevokeEntity))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// testAuth requires an API key bound to an operator or admin account.
func (h *APIHandler) testAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.TestAPIEnabled() {
			http.NotFound(w, r)
			return
		}
		user := auth.UserFromContext(r.Context())
		if user == nil || auth.APIKeyFromContext(r.Context()) == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="registrar-test-api"`)
			writeJSONError(w, http.StatusUnauthorized, "an API key is required (Authorization: Bearer rk_...)")
			return
		}
		if !strings.EqualFold(user.Role, model.RoleOperator) && !strings.EqualFold(user.Role, model.RoleAdmin) {
			writeJSONError(w, http.StatusForbidden, "the test API is reserved to operator and admin accounts")
			return
		}
		next(w, r)
	}
}

func (h *APIHandler) testAudit(r *http.Request, action, targetID string, details map[string]string) {
	user := auth.UserFromContext(r.Context())
	key := auth.APIKeyFromContext(r.Context())
	if details == nil {
		details = map[string]string{}
	}
	actor, role := "", ""
	if user != nil {
		actor, role = user.Username, user.Role
	}
	if key != nil {
		details["apiKeyId"] = key.ID
	}
	repository.TryAudit(h.repo, &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      actor,
		Role:       role,
		Action:     action,
		TargetType: "ENTITY",
		TargetID:   targetID,
		Details:    details,
	})
}

// TestCreateEntityPayload is the body of POST /api/v1/test/entities.
type TestCreateEntityPayload struct {
	WRP model.WalletRelyingParty `json:"wrp"`
	// CSR is an optional PEM PKCS#10 request (EC P-256). When present the WRPAC
	// certifies its key and the registrar keeps no private key.
	CSR string `json:"csr,omitempty"`
}

// TestEntitySummary describes an entity and its certificates.
type TestEntitySummary struct {
	Identifier   string                          `json:"identifier"`
	Status       string                          `json:"status"`
	RequestID    string                          `json:"requestId,omitempty"`
	WRPACSerial  string                          `json:"wrpacSerial,omitempty"`
	KeyAvailable bool                            `json:"keyAvailable"`
	Certificates []model.CertificateHistoryEntry `json:"certificates"`
	Links        map[string]string               `json:"links"`
	// PublicationPending is set when the certificates are revoked and recorded but the published
	// lists could not be updated at once: the periodic job updates them within RetryWithinSeconds.
	PublicationPending bool `json:"publicationPending,omitempty"`
	RetryWithinSeconds int  `json:"retryWithinSeconds,omitempty"`
}

func (h *APIHandler) entitySummary(wrp *model.WalletRelyingParty, requestID string) TestEntitySummary {
	base := fmt.Sprintf("%s/api/v1/test/entities/%s", h.publicURL, wrp.Identifier)
	sum := TestEntitySummary{
		Identifier:   wrp.Identifier,
		Status:       string(wrp.Status),
		RequestID:    requestID,
		Certificates: wrp.Certificates,
		Links: map[string]string{
			"self":   base,
			"wrpac":  base + "/wrpac",
			"key":    base + "/wrpac/key",
			"wrprc":  base + "/wrprc",
			"public": fmt.Sprintf("%s/wrp/%s", h.publicURL, wrp.Identifier),
		},
	}
	if sum.Certificates == nil {
		sum.Certificates = []model.CertificateHistoryEntry{}
	}
	if serial := activeWRPACSerial(wrp); serial != "" {
		sum.WRPACSerial = serial
		if k, err := h.repo.GetWRPACKeyEnc(wrp.Identifier, serial); err == nil && len(k) > 0 {
			sum.KeyAvailable = true
		}
	}
	return sum
}

func activeWRPACSerial(wrp *model.WalletRelyingParty) string {
	for i := len(wrp.Certificates) - 1; i >= 0; i-- {
		c := wrp.Certificates[i]
		if c.Type == "WRPAC" && c.Status == "VALID" {
			return c.SerialHex
		}
	}
	return ""
}

// requestedWRPACSerial returns the serial asked for with ?serial=, or the active one. A serial that
// is not in the access-certificate history of the organisation of the path is refused: it must
// not reach the storage as it is (another organisation's certificate, a path fragment).
func requestedWRPACSerial(w http.ResponseWriter, r *http.Request, wrp *model.WalletRelyingParty) (string, bool) {
	serial := strings.TrimSpace(r.URL.Query().Get("serial"))
	if serial == "" {
		serial = activeWRPACSerial(wrp)
		if serial == "" {
			writeJSONError(w, http.StatusNotFound, "no valid WRPAC for this entity")
			return "", false
		}
		return serial, true
	}
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && strings.EqualFold(c.SerialHex, serial) {
			return c.SerialHex, true
		}
	}
	writeJSONError(w, http.StatusNotFound, "no such WRPAC for this entity")
	return "", false
}

func (h *APIHandler) loadTestEntity(w http.ResponseWriter, r *http.Request) *model.WalletRelyingParty {
	id := r.PathValue("id")
	wrp, err := h.repo.GetWRP(id)
	if err != nil || wrp == nil {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("entity %q not found", id))
		return nil
	}
	return wrp
}

// HandleTestCreateEntity registers a new entity and accepts it at once.
func (h *APIHandler) HandleTestCreateEntity(w http.ResponseWriter, r *http.Request) {
	if h.issuanceSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "issuance service unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())

	var payload TestCreateEntityPayload
	if status, msg := decodeDeclaration(http.MaxBytesReader(w, r.Body, 1<<20), &payload, false); status != 0 {
		writeJSONError(w, status, msg)
		return
	}
	if bad := declarationControlCharacter(&payload); bad != "" {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("the body contains a control character in %s, which is not accepted", bad))
		return
	}
	wrp := payload.WRP
	// The body has the shape of a registry record, but a caller only declares: histories,
	// statuses, version, dates and registry URI are the registrar's (as for POST /wrp).
	wrp.ClearServerManagedFields(time.Now().UTC())
	wrp.Identifier = strings.TrimSpace(wrp.Identifier)
	if wrp.Identifier == "" {
		writeJSONError(w, http.StatusBadRequest, "wrp.identifier is required")
		return
	}
	if existing, _ := h.repo.GetWRP(wrp.Identifier); existing != nil {
		writeJSONError(w, http.StatusConflict, fmt.Sprintf("entity %s already exists", wrp.Identifier))
		return
	}
	csr := strings.TrimSpace(payload.CSR)
	if csr != "" {
		if _, err := crypto.ParseWRPACCSR(csr); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if strings.TrimSpace(wrp.RegistryURI) == "" {
		wrp.RegistryURI = fmt.Sprintf("%s/wrp/%s", h.publicURL, wrp.Identifier)
	}

	idGen := func() string { return fmt.Sprintf("req-%d", time.Now().UnixNano()) }
	var subOpts []workflow.SubmissionOption
	if h.catalogValidator != nil {
		subOpts = append(subOpts, workflow.WithCatalogValidator(h.catalogValidator))
	}
	subOpts = append(subOpts, workflow.WithRegistry(h.repo), workflow.WithContext(r.Context()))
	appliedReq, pendingReq, _, err := workflow.ProcessSubmission(nil, &wrp, user.Username, nil, idGen, subOpts...)
	if err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, fmt.Sprintf("submission rejected: %v", err))
		return
	}

	// A submission that the blocking checks rejected is refused: the test API
	// accepts what the workflow lets through, it does not bypass the checks.
	if pendingReq != nil && pendingReq.Status == model.ReqStatusAutoRejected {
		reason := "blocking checks failed"
		if pendingReq.Decision != nil && pendingReq.Decision.Reason != "" {
			reason = pendingReq.Decision.Reason
		}
		writeJSONError(w, http.StatusUnprocessableEntity, fmt.Sprintf("submission rejected: %s", reason))
		return
	}

	var reqs []*model.Request
	if appliedReq != nil {
		reqs = append(reqs, appliedReq)
	}
	if pendingReq != nil {
		reqs = append(reqs, pendingReq)
	}
	if len(reqs) == 0 {
		writeJSONError(w, http.StatusBadRequest, "the submission produced no request")
		return
	}

	lastID := ""
	for i, req := range reqs {
		now := time.Now().UTC()
		req.Status = model.ReqStatusUnderReview
		if err := h.repo.SaveRequest(req); err != nil {
			if errors.Is(err, repository.ErrNULCharacter) || errors.Is(err, repository.ErrUnreadableRecord) {
				writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("the declaration cannot be stored: %v", err))
				return
			}
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("saving request: %v", err))
			return
		}
		req.Decision = &model.Decision{
			DecidedAt: now,
			DecidedBy: user.Username,
			Outcome:   "ACCEPTED",
			Reason:    "Automatic acceptance (test API)",
		}
		req.UpdatedAt = now
		req.History = append(req.History, model.RequestHistoryEntry{
			At:      now,
			By:      user.Username,
			From:    model.ReqStatusUnderReview,
			To:      model.ReqStatusApplied,
			Comment: "Request accepted automatically by the test API",
		})
		// The test API accepts on its own, with no domain challenge: it is
		// routed only when the debug tools are on, outside production.
		opts := []issuance.ApplyOption{issuance.WithoutDomainValidation()}
		if csr != "" && i == 0 {
			opts = append(opts, issuance.WithWRPACCSR(csr))
		}
		if err := h.issuanceSvc.ApplyAcceptedRequestWithOptions(req, user.Username, opts...); err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("applying request: %v", err))
			return
		}
		lastID = req.RequestID
	}

	created, err := h.repo.GetWRP(wrp.Identifier)
	if err != nil || created == nil {
		writeJSONError(w, http.StatusInternalServerError, "entity not found after acceptance")
		return
	}
	mode := "server-keygen"
	if csr != "" {
		mode = "csr"
	}
	h.testAudit(r, "TEST_API_ENTITY_CREATED", wrp.Identifier, map[string]string{"requestId": lastID, "wrpacKey": mode})
	writeJSON(w, http.StatusCreated, h.entitySummary(created, lastID))
}

// HandleTestGetEntity returns the entity status and certificate history.
func (h *APIHandler) HandleTestGetEntity(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	writeJSON(w, http.StatusOK, h.entitySummary(wrp, ""))
}

// HandleTestGetWRPAC returns the active WRPAC certificate and chain.
// ?format=pem returns the PEM chain as text instead of JSON.
func (h *APIHandler) HandleTestGetWRPAC(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	serial, ok := requestedWRPACSerial(w, r, wrp)
	if !ok {
		return
	}
	certPEM, err := h.repo.GetWRPACCert(wrp.Identifier, serial)
	if err != nil || len(certPEM) == 0 {
		writeJSONError(w, http.StatusNotFound, "WRPAC certificate not found")
		return
	}
	chainPEM, _ := h.repo.GetWRPACChain(wrp.Identifier, serial)
	if strings.EqualFold(r.URL.Query().Get("format"), "pem") {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-store")
		if len(chainPEM) > 0 {
			_, _ = w.Write(chainPEM)
		} else {
			_, _ = w.Write(certPEM)
		}
		return
	}
	keyAvailable := false
	if k, err := h.repo.GetWRPACKeyEnc(wrp.Identifier, serial); err == nil && len(k) > 0 {
		keyAvailable = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"serial":       serial,
		"certificate":  string(certPEM),
		"chain":        string(chainPEM),
		"keyAvailable": keyAvailable,
	})
}

// HandleTestGetWRPACKey returns the WRPAC private key (?format=pem|p12|jwk, &password= for p12).
// Unlike the portal download, the key is not purged so a test can fetch it again.
func (h *APIHandler) HandleTestGetWRPACKey(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	serial, ok := requestedWRPACSerial(w, r, wrp)
	if !ok {
		return
	}
	encKey, err := h.repo.GetWRPACKeyEnc(wrp.Identifier, serial)
	if err != nil || len(encKey) == 0 {
		writeJSONError(w, http.StatusNotFound, "no stored private key for this WRPAC (issued from a CSR, or purged after a portal download)")
		return
	}
	privKey, err := crypto.DecryptKeyAESGCM(encKey, h.kekSecret, wrp.Identifier, serial)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "unable to decrypt the stored key")
		return
	}
	certPEM, _ := h.repo.GetWRPACCert(wrp.Identifier, serial)
	block, _ := pem.Decode(certPEM)
	if block == nil {
		writeJSONError(w, http.StatusInternalServerError, "WRPAC certificate not found")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "parsing WRPAC certificate")
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "pem"
	}
	var out []byte
	var contentType, filename string
	switch format {
	case "pem":
		der, err := x509.MarshalPKCS8PrivateKey(privKey)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "encoding PKCS#8")
			return
		}
		out = append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), certPEM...)
		contentType, filename = "application/x-pem-file", fmt.Sprintf("wrpac-%s.key.pem", wrp.Identifier)
	case "p12":
		// The password is the caller's, or a random one returned in a header: the
		// API has no fixed password.
		password := r.URL.Query().Get("password")
		if password == "" {
			generated, err := randomPassword()
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "generating the PKCS#12 password failed")
				return
			}
			password = generated
			w.Header().Set("X-Pkcs12-Password", password)
		}
		var caCerts []*x509.Certificate
		if h.caLoader != nil && h.caLoader.WRPACCA != nil {
			caCerts = append(caCerts, h.caLoader.WRPACCA.Certificate)
			if h.caLoader.WRPACCA.RootCert != nil {
				caCerts = append(caCerts, h.caLoader.WRPACCA.RootCert)
			}
		}
		out, err = pkcs12.Modern.Encode(privKey, cert, caCerts, password)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "PKCS#12 generation failed")
			return
		}
		contentType, filename = "application/x-pkcs12", fmt.Sprintf("wrpac-%s.p12", wrp.Identifier)
	case "jwk":
		jwk := jose.JSONWebKey{Key: privKey, KeyID: serial, Algorithm: "ES256", Use: "sig", Certificates: []*x509.Certificate{cert}}
		out, err = jwk.MarshalJSON()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "JWK encoding failed")
			return
		}
		contentType, filename = "application/json", fmt.Sprintf("wrpac-%s-key.json", wrp.Identifier)
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported format (use pem, p12 or jwk)")
		return
	}

	h.testAudit(r, "TEST_API_WRPAC_KEY_DOWNLOADED", wrp.Identifier, map[string]string{"serial": serial, "format": format})
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

// HandleTestGetWRPRC lists the entity WRPRC tokens with their JWS.
func (h *APIHandler) HandleTestGetWRPRC(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	all := r.URL.Query().Get("all") == "true"
	type item struct {
		ID            string     `json:"id"`
		ServiceID     string     `json:"serviceId,omitempty"`
		IntendedUseID string     `json:"intendedUseId,omitempty"`
		Status        string     `json:"status"`
		IssuedAt      time.Time  `json:"issuedAt"`
		ExpiresAt     time.Time  `json:"expiresAt"`
		RevokedAt     *time.Time `json:"revokedAt,omitempty"`
		JWS           string     `json:"jws,omitempty"`
	}
	out := []item{}
	for _, c := range wrp.Certificates {
		if c.Type != "WRPRC" || (!all && c.Status != "VALID") {
			continue
		}
		it := item{ID: c.ID, ServiceID: c.ServiceID, IntendedUseID: c.IUseID, Status: c.Status, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, RevokedAt: c.RevokedAt}
		if jws, err := h.repo.GetWRPRCJWS(wrp.Identifier, c.ID); err == nil {
			it.JWS = strings.TrimSpace(string(jws))
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"identifier": wrp.Identifier, "wrprc": out})
}

// HandleTestRevokeEntity revokes every active WRPAC and WRPRC of the entity.
func (h *APIHandler) HandleTestRevokeEntity(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	if h.issuanceSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "issuance service unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())
	reason := "cessationOfOperation"
	var body struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
			return
		}
		if strings.TrimSpace(body.Reason) != "" {
			reason = strings.TrimSpace(body.Reason)
		}
	}
	err := h.issuanceSvc.RevokeAllForWRP(wrp.Identifier, reason, user.Username)
	pending := errors.Is(err, issuance.ErrPublicationPending)
	if err != nil && !pending {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("revocation failed: %v", err))
		return
	}
	h.testAudit(r, "TEST_API_ENTITY_REVOKED", wrp.Identifier, map[string]string{"reason": reason})
	updated, _ := h.repo.GetWRP(wrp.Identifier)
	if updated == nil {
		updated = wrp
	}
	sum := h.entitySummary(updated, "")
	if pending {
		// The certificates are revoked and recorded: a success, with the pending publication said.
		sum.PublicationPending = true
		sum.RetryWithinSeconds = retryWithinSeconds(err)
	}
	writeJSON(w, http.StatusOK, sum)
}

// HandleTestDeleteEntity revokes then purges the entity and everything attached to it.
func (h *APIHandler) HandleTestDeleteEntity(w http.ResponseWriter, r *http.Request) {
	wrp := h.loadTestEntity(w, r)
	if wrp == nil {
		return
	}
	if h.issuanceSvc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "issuance service unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())
	if activeWRPACSerial(wrp) != "" || hasValidWRPRC(wrp) {
		if err := h.issuanceSvc.RevokeAllForWRP(wrp.Identifier, "cessationOfOperation", user.Username); err != nil {
			if errors.Is(err, issuance.ErrPublicationPending) {
				// Revoked and recorded, not yet published: the purge would take the revoked rows, which
				// the periodic job reads, with it. Nothing is deleted; the call can be made again.
				w.Header().Set("Retry-After", strconv.Itoa(retryWithinSeconds(err)))
				writeJSONError(w, http.StatusServiceUnavailable, "the certificates are revoked but the published lists are not up to date yet: nothing was deleted, delete again once they are")
				return
			}
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("revocation before purge failed: %v", err))
			return
		}
	}
	err := h.repo.WithTx(r.Context(), func(txRepo repository.Repository) error {
		if err := txRepo.PurgeEntityCascade(r.Context(), wrp.Identifier); err != nil {
			return fmt.Errorf("cascade entity purge: %w", err)
		}
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.issuanceSvc.RemoveEntityFromRegistries(wrp.Identifier)
	h.testAudit(r, "TEST_API_ENTITY_PURGED", wrp.Identifier, map[string]string{"cascade": "true"})
	w.WriteHeader(http.StatusNoContent)
}

// retryWithinSeconds is the time within which the periodic job publishes the lists again, as the
// issuance service reports it, rounded up to a whole second.
func retryWithinSeconds(err error) int {
	var pending *issuance.PublicationPendingError
	if errors.As(err, &pending) && pending.RetryWithin > 0 {
		return int((pending.RetryWithin + time.Second - 1) / time.Second)
	}
	return 1
}

func hasValidWRPRC(wrp *model.WalletRelyingParty) bool {
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			return true
		}
	}
	return false
}

// randomPassword returns 24 random characters (144 bits) for a PKCS#12 container.
func randomPassword() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

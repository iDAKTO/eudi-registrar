// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"
	"eudi-registrar/pkg/workflow"
)

// APIHandler handles all public TS5 endpoints of the EUDI Registrar.
type APIHandler struct {
	repo             repository.Repository
	signer           *Signer
	publicURL        string
	caLoader         *crypto.CALoader
	issuanceSvc      *issuance.Service
	catalogValidator validator.CatalogValidator
	testAPIEnabled   bool
	testAPIEnv       string
	kekSecret        string

	// notifier queues the notices that follow a decision (nil: none is sent); appealText and
	// notificationLang give the appeal routes stored with a decision (SetDecisionNotices).
	notifier         workflow.DecisionNotifier
	appealText       string
	notificationLang string

	// wrpList caches the decoded register for the public list (publiclimit.go).
	wrpList wrpListCache
	// publicRateLimit is the number of anonymous requests per minute and client address the
	// public routes accept; 0 disables the limit.
	publicRateLimit int
	// openAPIJSON is the API description served by /api/openapi.json, built once.
	openAPIOnce sync.Once
	openAPIJSON []byte
	openAPIErr  error
}

// NewAPIHandler creates a new APIHandler instance.
func NewAPIHandler(repo repository.Repository, signer *Signer, publicURL string) *APIHandler {
	return &APIHandler{
		repo:            repo,
		signer:          signer,
		publicURL:       strings.TrimRight(publicURL, "/"),
		wrpList:         wrpListCache{ttl: wrpListCacheTTL},
		publicRateLimit: defaultPublicRateLimit,
	}
}

// Register returns the whole register from the short-lived cache of the public list. The list
// is shared: callers must not modify it or what it points to.
func (h *APIHandler) Register(ctx context.Context) ([]*model.WalletRelyingParty, error) {
	return h.wrpList.get(ctx, h.repo, time.Now())
}

// SetPublicRateLimit sets the number of anonymous requests per minute that one client address may
// send to the public routes (REGISTRAR_PUBLIC_RATE_LIMIT). 0 disables the limit. It applies to the
// routers built afterwards.
func (h *APIHandler) SetPublicRateLimit(perMinute int) {
	if perMinute < 0 {
		perMinute = 0
	}
	h.publicRateLimit = perMinute
}

// SetCALoader attaches the CA loader and assets directory.
func (h *APIHandler) SetCALoader(loader *crypto.CALoader) {
	h.caLoader = loader
}

// SetIssuanceService attaches the issuance service.
func (h *APIHandler) SetIssuanceService(svc *issuance.Service) {
	h.issuanceSvc = svc
}

// SetDecisionNotices sets what follows a decision taken through the API, as in the portal: the
// notifier that queues the notices to the declarant (nil: none), the appeal text of the
// deployment's policy (empty: the default text) and the language of the deployment's
// notifications.
func (h *APIHandler) SetDecisionNotices(n workflow.DecisionNotifier, appealText, notificationLang string) {
	h.notifier = n
	h.appealText = appealText
	h.notificationLang = notificationLang
}

// appeals returns the appeal routes and the language of the texts stored with a decision.
func (h *APIHandler) appeals() (text, lang string) {
	lang = workflow.NotificationLang(h.notificationLang)
	return workflow.AppealText(h.appealText, lang), lang
}

// SetCatalogValidator attaches the catalog validator.
func (h *APIHandler) SetCatalogValidator(cv validator.CatalogValidator) {
	h.catalogValidator = cv
}

// HandleHealthz responds to Kubernetes liveness probes. The body also tells operations when the
// CRL is stale and how many organisation rows the last pass of this replica could not read (they
// are left out of the start-up and the periodic jobs, and the public list fails while one exists).
func (h *APIHandler) HandleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	body := `{"status":"ok"`
	if h.issuanceSvc != nil && h.issuanceSvc.IsCRLStale() {
		body += `,"crl_stale":true`
	}
	if n := repository.UnreadableWRPRowsNow(); n > 0 {
		body += fmt.Sprintf(`,"unreadable_organisation_rows":%d`, n)
	}
	_, _ = w.Write([]byte(body + "}"))
}

// HandleReadyz responds to Kubernetes readiness probes (PKI loaded, components ready and storage ping).
func (h *APIHandler) HandleReadyz(w http.ResponseWriter, r *http.Request) {
	if h.repo == nil || h.signer == nil || h.caLoader == nil {
		http.Error(w, `{"status":"not ready","reason":"components not fully initialized"}`, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := h.repo.Ping(ctx); err != nil {
		// The cause goes to the log, not to an unauthenticated caller.
		log.Printf("readyz: storage ping failed: %v", err)
		http.Error(w, `{"status":"not ready","reason":"storage unavailable"}`, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

// HandleCRL serves the WRPAC Certificate Revocation List (RFC 5280).
func (h *APIHandler) HandleCRL(w http.ResponseWriter, r *http.Request) {
	if h.issuanceSvc == nil {
		http.Error(w, "Issuance service not initialized", http.StatusServiceUnavailable)
		return
	}
	crlDER := h.issuanceSvc.GetCRL()
	if len(crlDER) == 0 {
		http.Error(w, "CRL not available", http.StatusNotFound)
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(crlDER))
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(crlDER)
}

// HandleStatusList serves the signed IETF Token Status List (typ: statuslist+jwt).
func (h *APIHandler) HandleStatusList(w http.ResponseWriter, r *http.Request) {
	if h.issuanceSvc == nil {
		http.Error(w, "Issuance service not initialized", http.StatusServiceUnavailable)
		return
	}
	jwtToken := h.issuanceSvc.GetStatusList()
	if jwtToken == "" {
		http.Error(w, "Status list not available", http.StatusNotFound)
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(jwtToken)))
	w.Header().Set("ETag", etag)
	// The media type of the JWT form of a Token Status List.
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("Cache-Control", "public, max-age=60")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(jwtToken))
}

// HandleCACert serves the intermediate CA certificate for AIA caIssuers.
func (h *APIHandler) HandleCACert(w http.ResponseWriter, r *http.Request) {
	if h.caLoader == nil || h.caLoader.WRPACCA == nil || h.caLoader.WRPACCA.Certificate == nil {
		http.Error(w, "CA certificate not loaded", http.StatusNotFound)
		return
	}
	certDER := h.caLoader.WRPACCA.Certificate.Raw
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(certDER))
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certDER)
}

// IntendedUseCheckResponse conforms to TS5 openapi.yml SignedIntendedUseCheckResult schema.
//
// The schema of the payload does not close the object, so the answer also carries the question it
// answers (Query): a signed answer cannot be shown as the answer to another question.
type IntendedUseCheckResponse struct {
	IsRegistered bool             `json:"isRegistered"`
	Valid        bool             `json:"valid"` // Helper alias for clarity
	Details      string           `json:"details"`
	Query        IntendedUseQuery `json:"query"`
}

// IntendedUseQuery is the question of an intended-use check: the query parameters as they were
// received (trimmed), under their parameter names.
type IntendedUseQuery struct {
	Identifier            string `json:"identifier"`
	ServiceIdentifier     string `json:"serviceidentifier"`
	IntendedUseIdentifier string `json:"intendeduseidentifier"`
	CredentialFormat      string `json:"credentialformat"`
	ClaimPath             string `json:"claimpath"`
	CredentialMeta        string `json:"credentialmeta"`
	PolicyURL             string `json:"policyurl"`
}

// writeJWS sends a JWS-signed HTTP response conforming to TS5 and Annex II §2.1.
func (h *APIHandler) writeJWS(w http.ResponseWriter, statusCode int, data any, pagination *PaginationMeta) {
	jws, err := h.signer.SignResponse(data, pagination)
	h.sendJWS(w, statusCode, jws, err)
}

// writeCheckJWS sends the signed answer of the intended-use check, valid for a shorter time.
func (h *APIHandler) writeCheckJWS(w http.ResponseWriter, statusCode int, data any) {
	jws, err := h.signer.SignCheckResponse(data)
	h.sendJWS(w, statusCode, jws, err)
}

func (h *APIHandler) sendJWS(w http.ResponseWriter, statusCode int, jws string, err error) {
	if err != nil {
		log.Printf("api: signing a response failed: %v", err)
		http.Error(w, "The response cannot be signed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("x-jku-url", h.signer.JwksURL())
	w.Header().Set("Cache-Control", signedCacheControl(statusCode, jws, time.Now()))
	w.WriteHeader(statusCode)
	_, _ = w.Write([]byte(jws))
}

// maxSignedAnswerCache is the longest a shared cache may keep a signed answer, whatever its exp.
const maxSignedAnswerCache = 60 * time.Second

// signedCacheControl returns the Cache-Control value of a signed answer: a cache may keep it for
// at most maxSignedAnswerCache and never beyond the exp claim of the answer, so that a statement
// about a moment is not served after it has expired. An answer that is not a success, or whose
// exp cannot be read or has passed, is not stored.
func signedCacheControl(statusCode int, jws string, now time.Time) string {
	if statusCode != http.StatusOK {
		return "no-store"
	}
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return "no-store"
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "no-store"
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp == 0 {
		return "no-store"
	}
	remaining := time.Unix(claims.Exp, 0).Sub(now)
	if remaining > maxSignedAnswerCache {
		remaining = maxSignedAnswerCache
	}
	if remaining < time.Second {
		return "no-store"
	}
	return fmt.Sprintf("public, max-age=%d", int64(remaining/time.Second))
}

// HandleGetWRPList implements GET /wrp with TS5 filters, partial matching and pagination.
func (h *APIHandler) HandleGetWRPList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// The register is read through a cache of a few seconds: an anonymous caller must not make
	// the registrar load and decode every organisation on each call.
	allWRPs, err := h.wrpList.get(r.Context(), h.repo, time.Now())
	if err != nil {
		log.Printf("api: reading the register failed: %v", err)
		http.Error(w, "The register cannot be read", http.StatusInternalServerError)
		return
	}

	filterID := strings.TrimSpace(q.Get("identifier"))
	filterSrvID := strings.TrimSpace(q.Get("serviceidentifier"))
	isolateSrv, _ := strconv.ParseBool(q.Get("isolateService"))
	filterLegalName := strings.ToLower(strings.TrimSpace(q.Get("legalname")))
	filterTradeName := strings.ToLower(strings.TrimSpace(q.Get("tradename")))
	filterCountry := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	filterPolicy := strings.ToLower(strings.TrimSpace(q.Get("policy")))
	filterEntitlement := strings.TrimSpace(q.Get("entitlement"))
	filterSubEntitlement := strings.TrimSpace(q.Get("subentitlement"))
	filterProvidedAtt := strings.TrimSpace(q.Get("providedattestation"))
	filterCredFormat := strings.ToLower(strings.TrimSpace(q.Get("credentialformat")))
	filterCredMeta := strings.TrimSpace(q.Get("credentialmeta"))
	filterUsesInter := strings.TrimSpace(q.Get("usesintermediary"))
	isIntermediaryStr := q.Get("isintermediary")
	filterIUseID := strings.TrimSpace(q.Get("intendeduseidentifier"))

	var matched []*model.WalletRelyingParty

	for _, wrp := range allWRPs {
		// An organisation whose stored status is none of the known ones has no public record.
		if !model.IsKnownWRPStatus(wrp.Status) {
			continue
		}
		// Filter by Identifier (partial matching per Annex II §2.1(b))
		if filterID != "" {
			match := strings.Contains(strings.ToLower(wrp.Identifier), strings.ToLower(filterID))
			if !match {
				for _, id := range wrp.Identifiers {
					if strings.Contains(strings.ToLower(id.Value), strings.ToLower(filterID)) {
						match = true
						break
					}
				}
			}
			if !match {
				continue
			}
		}

		// Filter by Legal Name (partial matching: e.g. "acm" matches "Acme Bank")
		if filterLegalName != "" {
			if !strings.Contains(strings.ToLower(wrp.LegalName), filterLegalName) {
				continue
			}
		}

		// Filter by Trade Name (partial matching)
		if filterTradeName != "" {
			match := strings.Contains(strings.ToLower(wrp.TradeName), filterTradeName)
			if !match {
				for _, s := range wrp.Services {
					if strings.Contains(strings.ToLower(s.ServiceTradeName), filterTradeName) {
						match = true
						break
					}
				}
			}
			if !match {
				continue
			}
		}

		// Filter by Country
		if filterCountry != "" {
			if strings.ToUpper(wrp.Country) != filterCountry {
				continue
			}
		}

		// Filter by Intermediary flag
		if isIntermediaryStr != "" {
			isInter, _ := strconv.ParseBool(isIntermediaryStr)
			if wrp.IsIntermediary != isInter {
				continue
			}
		}

		// Filter by Uses Intermediary
		if filterUsesInter != "" {
			match := false
			for _, interID := range wrp.UsesIntermediaries {
				if strings.EqualFold(interID, filterUsesInter) {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}

		// Filter by Service-level criteria
		if filterSrvID != "" || filterEntitlement != "" || filterSubEntitlement != "" ||
			filterPolicy != "" || filterProvidedAtt != "" || filterCredFormat != "" ||
			filterCredMeta != "" || filterIUseID != "" {

			srvMatch := false
			for _, s := range wrp.Services {
				if filterSrvID != "" && !strings.EqualFold(s.ServiceIdentifier, filterSrvID) {
					continue
				}

				if filterEntitlement != "" {
					hasEnt := false
					for _, ent := range s.Entitlements {
						if strings.EqualFold(ent, filterEntitlement) {
							hasEnt = true
							break
						}
					}
					if !hasEnt {
						continue
					}
				}

				if filterSubEntitlement != "" {
					hasSub := false
					for _, sub := range s.SubEntitlements {
						if strings.EqualFold(sub, filterSubEntitlement) {
							hasSub = true
							break
						}
					}
					if !hasSub {
						continue
					}
				}

				if filterProvidedAtt != "" {
					hasAtt := false
					for _, att := range s.ProvidesAttestations {
						if strings.EqualFold(att.Type, filterProvidedAtt) || strings.EqualFold(att.Format, filterProvidedAtt) {
							hasAtt = true
							break
						}
					}
					if !hasAtt {
						continue
					}
				}

				// Check Intended Uses
				if filterPolicy != "" || filterCredFormat != "" || filterCredMeta != "" || filterIUseID != "" {
					iuseMatch := false
					for _, u := range s.IntendedUses {
						if filterIUseID != "" && !strings.EqualFold(u.IntendedUseID, filterIUseID) {
							continue
						}
						if filterPolicy != "" && !strings.Contains(strings.ToLower(u.PrivacyPolicy.PolicyURI), filterPolicy) {
							continue
						}
						if filterCredFormat != "" {
							hasFmt := false
							for _, c := range u.Credentials {
								if strings.EqualFold(c.Format, filterCredFormat) {
									hasFmt = true
									break
								}
							}
							if !hasFmt {
								continue
							}
						}
						if filterCredMeta != "" {
							hasMeta := false
							for _, c := range u.Credentials {
								if strings.EqualFold(c.Type, filterCredMeta) {
									hasMeta = true
									break
								}
							}
							if !hasMeta {
								continue
							}
						}
						iuseMatch = true
						break
					}
					if !iuseMatch {
						continue
					}
				}

				srvMatch = true
				break
			}

			if !srvMatch {
				continue
			}
		}

		matched = append(matched, wrp)
	}

	// The cached register is sorted by identifier (byte order), and filtering keeps the order.

	// Pagination (Cursor-based)
	limit := 20
	if lStr := q.Get("limit"); lStr != "" {
		if l, err := strconv.Atoi(lStr); err == nil && l > 0 {
			if l > 100 {
				limit = 100
			} else {
				limit = l
			}
		}
	}

	// The cursor is the one this list issued: it resumes after an identifier, so it stays usable
	// when its organisation has left the filtered list. One that cannot be read is refused: a
	// client must never be sent back to the first page.
	startIndex := 0
	if cursor := q.Get("cursor"); cursor != "" {
		after, err := repository.DecodeWRPCursor(cursor)
		if err != nil {
			jsonGuardError(w, http.StatusBadRequest, "invalid_cursor: the cursor is not one issued by this list; start again without a cursor")
			return
		}
		startIndex = sort.Search(len(matched), func(i int) bool { return matched[i].Identifier > after })
	}

	endIndex := startIndex + limit
	if endIndex > len(matched) {
		endIndex = len(matched)
	}

	pageItems := matched[startIndex:endIndex]
	hasNextPage := endIndex < len(matched)
	nextCursor := ""
	if hasNextPage && len(pageItems) > 0 {
		nextCursor = repository.EncodeWRPCursor(pageItems[len(pageItems)-1].Identifier)
	}

	// Project to public whitelist
	publicList := make([]*model.PublicWalletRelyingParty, len(pageItems))
	for i, wrp := range pageItems {
		pub := model.ProjectToPublic(wrp)
		if isolateSrv && filterSrvID != "" {
			var isolatedServices []model.PublicService
			for _, s := range pub.Services {
				if strings.EqualFold(s.ServiceIdentifier, filterSrvID) {
					isolatedServices = append(isolatedServices, s)
				}
			}
			pub.Services = isolatedServices
		}
		publicList[i] = pub
	}

	pagination := &PaginationMeta{
		NextCursor:  nextCursor,
		HasNextPage: hasNextPage,
		Total:       len(matched),
	}

	h.writeJWS(w, http.StatusOK, publicList, pagination)
}

// readPublicWRP is readWRP for a route that publishes the record: an organisation whose stored
// status is none of the known ones has no public record and is answered like an unknown one (see
// model.ProjectToPublic).
func (h *APIHandler) readPublicWRP(w http.ResponseWriter, id string) (*model.WalletRelyingParty, bool) {
	wrp, ok := h.readWRP(w, id)
	if ok && !model.IsKnownWRPStatus(wrp.Status) {
		http.Error(w, "Wallet Relying Party not found", http.StatusNotFound)
		return nil, false
	}
	return wrp, ok
}

// readWRP reads an organisation for a public route. It answers 404 when there is none and a
// generic 500 (the cause is logged) when the storage fails; it returns false once it has answered.
func (h *APIHandler) readWRP(w http.ResponseWriter, id string) (*model.WalletRelyingParty, bool) {
	wrp, err := h.repo.GetWRP(id)
	switch {
	case err == nil && wrp != nil:
		return wrp, true
	case err == nil || errors.Is(err, repository.ErrNotFound):
		http.Error(w, "Wallet Relying Party not found", http.StatusNotFound)
	default:
		log.Printf("api: reading WRP %q failed: %v", id, err)
		http.Error(w, "The register cannot be read", http.StatusInternalServerError)
	}
	return nil, false
}

// HandleGetWRPByIdentifier implements GET /wrp/{identifier}.
// Note: Suspended and cancelled WRPs remain visible per CIR 2025/848 & TS5.
func (h *APIHandler) HandleGetWRPByIdentifier(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("identifier")
	if id == "" {
		// Fallback for routers without path values
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 3 {
			id = parts[2]
		}
	}

	wrp, ok := h.readPublicWRP(w, id)
	if !ok {
		return
	}

	// Project strictly via whitelist
	pub := model.ProjectToPublic(wrp)
	h.writeJWS(w, http.StatusOK, pub, nil)
}

// HandleGetWRPService implements GET /wrp/{identifier}/services/{serviceidentifier}.
// Returns the parent WRP record containing only the filtered service instance (openapi.yml line 520).
func (h *APIHandler) HandleGetWRPService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("identifier")
	srvID := r.PathValue("serviceidentifier")
	if id == "" || srvID == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 5 {
			id = parts[2]
			srvID = parts[4]
		}
	}

	wrp, ok := h.readPublicWRP(w, id)
	if !ok {
		return
	}

	var matchedSrv *model.WalletRelyingPartyService
	for _, s := range wrp.Services {
		if strings.EqualFold(s.ServiceIdentifier, srvID) {
			sCopy := s
			matchedSrv = &sCopy
			break
		}
	}

	if matchedSrv == nil {
		http.Error(w, "Service identifier not found on this Wallet Relying Party", http.StatusNotFound)
		return
	}

	// Parent record with only the matched service
	wrpCopy := *wrp
	wrpCopy.Services = []model.WalletRelyingPartyService{*matchedSrv}
	pub := model.ProjectToPublic(&wrpCopy)

	h.writeJWS(w, http.StatusOK, pub, nil)
}

// maxMandateRefLen bounds the mandate reference of a creation request.
const maxMandateRefLen = 500

// auditEntry builds the audit row of an action taken through the API: the caller's address (as the
// audit log of the portal records it) and user agent, and, for a call authenticated by an API key,
// the identifier of the key (never the key).
func (h *APIHandler) auditEntry(r *http.Request, user *model.User, action, targetType, targetID string, details map[string]string) *model.AuditEntry {
	if details == nil {
		details = map[string]string{}
	}
	entry := &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      user.Username,
		Role:       user.Role,
		IP:         auth.ClientIP(r),
		UserAgent:  r.UserAgent(),
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Details:    details,
	}
	if key := auth.APIKeyFromContext(r.Context()); key != nil {
		entry.ActorProvider = "api_key"
		details["apiKeyId"] = key.ID
	}
	return entry
}

// HandleCreateWRP creates or registers a new Wallet Relying Party via API (POST /wrp).
// Enforces authentication (declarant, operator, or admin) and strictly routes
// through the registration workflow (creating a Request with status UNDER_REVIEW).
// It NEVER writes directly to the WRP registry.
//
// The preconditions are those of the portal's registration form: the organisation is not
// registered, it has no open creation request, and the call carries a mandate reference (query
// parameter mandateRef: the reference of the power of attorney of the declarant).
func (h *APIHandler) HandleCreateWRP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Authentication required. Please provide a valid Bearer token or session.",
		})
		return
	}

	// Filing a request is the declarant's part of the procedure, as in the portal: operators and
	// administrators review and decide, they do not file.
	if user.Role != model.RoleDeclarant {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Forbidden: only declarants file registration requests.",
		})
		return
	}

	var wrp model.WalletRelyingParty
	if status, msg := decodeDeclaration(r.Body, &wrp, true); status != 0 {
		http.Error(w, msg, status)
		return
	}

	// A control character in a declared text is refused before anything is saved: a declaration
	// that fails the automatic checks is still stored, and PostgreSQL cannot store a NUL.
	if bad := declarationControlCharacter(&wrp); bad != "" {
		http.Error(w, fmt.Sprintf("the declaration contains a control character in %s, which is not accepted", bad), http.StatusBadRequest)
		return
	}
	// A name is written on one line, as in the portal: a line break would end its line in a notice, and
	// a character that looks empty shows nothing. The refusal comes before anything is stored.
	if field, err := declaredNameLine(&wrp); err != nil {
		http.Error(w, fmt.Sprintf("%s must be written on one line, without an invisible or empty-looking character", field), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(wrp.Identifier) == "" {
		http.Error(w, "identifier is required", http.StatusBadRequest)
		return
	}
	mandateRef := strings.TrimSpace(r.URL.Query().Get("mandateRef"))
	if mandateRef == "" {
		http.Error(w, "a mandate reference is required: pass the power of attorney reference in the mandateRef query parameter", http.StatusBadRequest)
		return
	}
	if len([]rune(mandateRef)) > maxMandateRefLen {
		http.Error(w, fmt.Sprintf("mandateRef is limited to %d characters", maxMandateRefLen), http.StatusBadRequest)
		return
	}
	if err := model.CheckComment(mandateRef); err != nil {
		http.Error(w, "mandateRef "+err.Error(), http.StatusBadRequest)
		return
	}
	// The body has the shape of a registry record, but a caller only declares: the
	// histories, statuses, version, dates and registry URI are the registrar's.
	wrp.ClearServerManagedFields(time.Now().UTC())

	// A registered organisation cannot be created again.
	existing, err := h.repo.GetWRP(wrp.Identifier)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		log.Printf("api: reading WRP %q failed: %v", wrp.Identifier, err)
		http.Error(w, "the registry cannot be read", http.StatusInternalServerError)
		return
	}
	if existing != nil {
		http.Error(w, fmt.Sprintf("WRP with identifier %s already exists in registry", wrp.Identifier), http.StatusConflict)
		return
	}
	// The rule "one open creation or identity request per organisation" is kept per submitting
	// account: an open request of another account must not block the real declarant for ever
	// (anyone who is signed in can file a request for an identifier that is not theirs). The
	// operators see every open request, so a duplicate is visible when it is reviewed; the
	// number of duplicates is recorded in the audit row of the submission.
	//
	// This first read only spares the catalogue call for a call that is bound to be refused. The
	// checks that count are repeated, under a lock of the account that holds across replicas,
	// when the request is saved (repository.SaveRequestWithinLimits).
	openReqs, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: wrp.Identifier, OpenIdentity: true})
	if err != nil {
		log.Printf("api: listing the requests of %q failed: %v", wrp.Identifier, err)
		http.Error(w, "the requests cannot be read", http.StatusInternalServerError)
		return
	}
	othersOpen := 0
	for _, open := range openReqs {
		if open.SubmittedBy == user.Username {
			http.Error(w, fmt.Sprintf("a registration request is already in progress for %s", wrp.Identifier), http.StatusConflict)
			return
		}
		othersOpen++
	}
	// A bound on the open requests of one account: filing many for identifiers that are not one's
	// own is not a way to flood the review queue.
	if err := repository.CheckOpenRequestLimit(h.repo, user.Username); err != nil {
		h.refuseOpenRequestLimit(w, user.Username, err)
		return
	}

	wrp.RegistryURI = fmt.Sprintf("%s/wrp/%s", h.publicURL, wrp.Identifier)

	// A request identifier is random: it is not guessable and two calls never share one (a save
	// with an existing identifier overwrites the request).
	idGen := repository.NewRequestID

	var subOpts []workflow.SubmissionOption
	if h.catalogValidator != nil {
		subOpts = append(subOpts, workflow.WithCatalogValidator(h.catalogValidator))
	}

	evidence := []model.EvidenceEntry{{Kind: "power_of_attorney", Ref: mandateRef}}
	subOpts = append(subOpts, workflow.WithRegistry(h.repo), workflow.WithContext(r.Context()))
	// The organisation is not registered, so a submission never applies anything: it yields a
	// request for review, or one that failed the automatic checks.
	_, pendingReq, _, err := workflow.ProcessSubmission(nil, &wrp, user.Username, evidence, idGen, subOpts...)
	if err != nil {
		log.Printf("api: workflow submission of %q failed: %v", wrp.Identifier, err)
		http.Error(w, "workflow submission error", http.StatusInternalServerError)
		return
	}
	if pendingReq == nil {
		http.Error(w, "no action taken", http.StatusBadRequest)
		return
	}
	// Every declared domain name starts as pending validation (DNS TXT challenge).
	pendingReq.InitDomainValidationsWithExisting(nil)

	// The request and its audit row are stored together: no request without a trace.
	err = repository.SaveRequestWithinLimits(r.Context(), h.repo, pendingReq, func(tx repository.Repository) error {
		return repository.RecordAudit(tx, h.auditEntry(r, user, "CREATE_WRP_REQUEST_SUBMITTED", "REQUEST", pendingReq.RequestID, map[string]string{
			"wrpIdentifier":     wrp.Identifier,
			"status":            string(pendingReq.Status),
			"otherOpenRequests": strconv.Itoa(othersOpen),
		}))
	})
	switch {
	case errors.Is(err, repository.ErrRequestInProgress):
		http.Error(w, fmt.Sprintf("a registration request is already in progress for %s", wrp.Identifier), http.StatusConflict)
		return
	case errors.Is(err, repository.ErrTooManyOpenRequests):
		h.refuseOpenRequestLimit(w, user.Username, err)
		return
	case errors.Is(err, repository.ErrTooManyRefusedSubmissions):
		w.Header().Set("Retry-After", strconv.Itoa(int(repository.RefusedSubmissionWindow/time.Second)))
		http.Error(w, fmt.Sprintf("this account has had %d submissions refused by the automatic checks in the last hour: correct the declaration before sending it again, and wait before trying again", repository.MaxRefusedSubmissionsPerAccount), http.StatusTooManyRequests)
		return
	case errors.Is(err, repository.ErrNULCharacter), errors.Is(err, repository.ErrUnreadableRecord):
		log.Printf("api: the storage refused request %s: %v", pendingReq.RequestID, err)
		http.Error(w, "the declaration cannot be stored: it holds a control character or is not in a form that can be read again", http.StatusBadRequest)
		return
	case err != nil:
		log.Printf("api: saving request %s failed: %v", pendingReq.RequestID, err)
		http.Error(w, "failed to save request", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	// A declaration that fails a blocking check is recorded as rejected and is not sent
	// for review: the caller is told so, with the checks to correct.
	if pendingReq.Status == model.ReqStatusAutoRejected {
		failed := []map[string]string{}
		for _, c := range pendingReq.Checks {
			if c.Blocking && c.Result == "FAIL" {
				failed = append(failed, map[string]string{"id": c.ID, "title": c.Title, "detail": c.Detail})
			}
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":        "rejected",
			"requestId":     pendingReq.RequestID,
			"wrpIdentifier": wrp.Identifier,
			"requestStatus": pendingReq.Status,
			"message":       "The declaration failed the automatic checks; the request is recorded as rejected and was not sent for review.",
			"failedChecks":  failed,
		})
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":        "accepted",
		"requestId":     pendingReq.RequestID,
		"wrpIdentifier": wrp.Identifier,
		"requestStatus": pendingReq.Status,
		"message":       "Registration request created and sent for review.",
	})
}

// refuseOpenRequestLimit answers 429 when the account has too many open requests, 500 when they
// cannot be counted.
func (h *APIHandler) refuseOpenRequestLimit(w http.ResponseWriter, account string, err error) {
	if errors.Is(err, repository.ErrTooManyOpenRequests) {
		http.Error(w, fmt.Sprintf("this account has %d registration requests in progress: wait for a decision before filing another", repository.MaxOpenRequestsPerAccount), http.StatusTooManyRequests)
		return
	}
	log.Printf("api: counting the requests of %q failed: %v", account, err)
	http.Error(w, "the requests cannot be read", http.StatusInternalServerError)
}

// DecideRequestPayload represents an operator decision payload.
type DecideRequestPayload struct {
	Decision string `json:"decision"` // ACCEPTED or REFUSED
	Reason   string `json:"reason"`   // required for REFUSED
	// Checks are the criteria of the review grid the reviewer confirms, by name (check_legal_name,
	// check_identifiers, check_url, check_mandate, check_entitlements, check_intermediary,
	// check_no_other_registration, and check_annex3_status when an Annex III entitlement is
	// requested). An acceptance needs the same confirmations as in the portal.
	Checks map[string]bool `json:"checks"`
	// ConfirmMeasures lists the content digests (contentDigest) of the certificates under an
	// operator measure that the acceptance would issue, and that the reviewer confirms. The refusal
	// of an acceptance (409) answers with the content of each of them and its digest.
	ConfirmMeasures []string `json:"confirmMeasures"`
}

// measureAnswer is a certificate under an operator measure that an acceptance would issue, as the
// answer of a refusal gives it: what is withdrawn, what would be signed, and the digest of it.
type measureAnswer struct {
	ServiceID      string `json:"serviceId"`
	IntendedUseID  string `json:"intendedUseId"`
	IntermediaryID string `json:"intermediaryId,omitempty"`
	// Changed is true when a certificate for the use existed (its content changes), false for a new use.
	Changed   bool `json:"changed"`
	Withdrawn struct {
		CertificateID string `json:"certificateId"`
		ServiceID     string `json:"serviceId"`
		IntendedUseID string `json:"intendedUseId"`
		ReasonCode    string `json:"reasonCode,omitempty"`
		Reason        string `json:"reason,omitempty"`
		By            string `json:"by,omitempty"`
	} `json:"withdrawn"`
	// ContentDigest is the value to give in confirmMeasures, once the content is read.
	ContentDigest string               `json:"contentDigest"`
	Content       []measureAnswerField `json:"content"`
}

type measureAnswerField struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

func newMeasureAnswer(m issuance.MeasuredUse) measureAnswer {
	a := measureAnswer{ServiceID: m.ServiceID, IntendedUseID: m.IntendedUseID, IntermediaryID: m.IntermediaryID, Changed: m.Changed, ContentDigest: m.ContentDigest}
	a.Withdrawn.CertificateID, a.Withdrawn.ServiceID, a.Withdrawn.IntendedUseID = m.WithdrawnID, m.WithdrawnServiceID, m.WithdrawnUseID
	a.Withdrawn.ReasonCode, a.Withdrawn.Reason, a.Withdrawn.By = m.ReasonCode, m.Reason, m.WithdrawnBy
	a.Content = []measureAnswerField{}
	for _, f := range m.Content {
		if f.ToSign != "" {
			a.Content = append(a.Content, measureAnswerField{Field: f.Key, Value: f.ToSign})
		}
	}
	return a
}

// maxDecisionReasonLen bounds the reason of a decision.
const maxDecisionReasonLen = 2000

// HandleDecideRequest allows an operator or admin to accept or refuse an instruction request.
// An acceptance goes through the same preconditions as the portal (workflow.CheckAcceptance).
func (h *APIHandler) HandleDecideRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(user.Role, model.RoleOperator) && !strings.EqualFold(user.Role, model.RoleAdmin) {
		http.Error(w, "Forbidden: only operators or admins can decide requests", http.StatusForbidden)
		return
	}

	reqID := r.PathValue("id")
	if reqID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "requests" && i+1 < len(parts) {
				reqID = parts[i+1]
				break
			}
		}
	}

	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	// Separation of duties, as in the portal: nobody decides their own request.
	if req.SubmittedBy != "" && req.SubmittedBy == user.Username {
		http.Error(w, "Forbidden: a request cannot be decided by the account that submitted it", http.StatusForbidden)
		return
	}

	var payload DecideRequestPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, fmt.Sprintf("invalid payload: %v", err), http.StatusBadRequest)
		return
	}
	payload.Reason = strings.TrimSpace(payload.Reason)
	if len([]rune(payload.Reason)) > maxDecisionReasonLen {
		http.Error(w, fmt.Sprintf("reason is limited to %d characters", maxDecisionReasonLen), http.StatusBadRequest)
		return
	}
	if err := model.CheckComment(payload.Reason); err != nil {
		http.Error(w, "reason "+err.Error(), http.StatusBadRequest)
		return
	}

	switch outcome := strings.ToUpper(strings.TrimSpace(payload.Decision)); outcome {
	case "ACCEPTED":
		h.acceptRequest(w, r, user, req, payload)
	case "REFUSED":
		h.refuseRequest(w, r, user, reqID, payload)
	default:
		http.Error(w, "decision must be ACCEPTED or REFUSED", http.StatusBadRequest)
	}
}

// acceptRequest applies an accepted request after the preconditions shared with the portal.
func (h *APIHandler) acceptRequest(w http.ResponseWriter, r *http.Request, user *model.User, req *model.Request, payload DecideRequestPayload) {
	existing, err := h.repo.GetWRP(req.Proposed.Identifier)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		log.Printf("api: reading WRP %q failed: %v", req.Proposed.Identifier, err)
		http.Error(w, "the registry cannot be read", http.StatusInternalServerError)
		return
	}
	acceptance, err := workflow.CheckAcceptance(existing, req, user.Username, func(criterion string) bool { return payload.Checks[criterion] })
	if err != nil {
		var missing *workflow.CriterionMissingError
		var domains *workflow.DomainsNotValidatedError
		switch {
		case errors.Is(err, workflow.ErrNotUnderReview):
			http.Error(w, fmt.Sprintf("Request cannot be decided in status %s", req.Status), http.StatusConflict)
		case errors.Is(err, workflow.ErrOwnRequest):
			http.Error(w, "Forbidden: a request cannot be decided by the account that submitted it", http.StatusForbidden)
		case errors.Is(err, workflow.ErrAlreadyRegistered):
			http.Error(w, "The organisation is already registered: a creation request cannot be accepted (refuse it)", http.StatusConflict)
		case errors.Is(err, workflow.ErrVersionConflict):
			http.Error(w, "The registered record changed since the request was filed: the request cannot be accepted", http.StatusConflict)
		case errors.As(err, &missing):
			http.Error(w, fmt.Sprintf("The request cannot be accepted: review criterion not confirmed (%s); send it in the checks object of the payload", missing.Criterion), http.StatusBadRequest)
		case errors.As(err, &domains):
			http.Error(w, fmt.Sprintf("The request cannot be accepted: domain names not validated (%s)", strings.Join(domains.Domains, ", ")), http.StatusConflict)
		default:
			log.Printf("api: checking the acceptance of request %s failed: %v", req.RequestID, err)
			http.Error(w, "the request cannot be checked", http.StatusInternalServerError)
		}
		return
	}
	// Without the issuance service nothing can be applied: the request is left as it is.
	if h.issuanceSvc == nil {
		http.Error(w, "Issuance service not initialized: the request cannot be accepted", http.StatusServiceUnavailable)
		return
	}
	// A base version lowered by the check stays in memory: the application writes the outcome onto
	// the locked stored request, so no unguarded save of the whole request happens here.

	now := time.Now().UTC()
	reason := payload.Reason
	appealText, _ := h.appeals()
	req.Decision = &model.Decision{
		DecidedAt:  now,
		DecidedBy:  user.Username,
		Outcome:    "ACCEPTED",
		Reason:     reason,
		Appeals:    appealText,
		ReviewGrid: acceptance.ReviewGrid,
	}
	req.UpdatedAt = now
	req.Status = model.ReqStatusApplied
	req.History = append(req.History, model.RequestHistoryEntry{
		At:      now,
		By:      user.Username,
		From:    model.ReqStatusUnderReview,
		To:      model.ReqStatusApplied,
		Comment: fmt.Sprintf("Request accepted: %s", reason),
	})

	// An intended use that the acceptance would issue under an operator measure is confirmed use by
	// use, as on the review page: without it nothing is issued or stored.
	measured, err := h.issuanceSvc.UsesUnderMeasure(req)
	if err != nil {
		log.Printf("api: looking for measures on the intended uses of request %s failed: %v", req.RequestID, err)
		http.Error(w, "the request cannot be checked", http.StatusInternalServerError)
		return
	}
	ticked := make(map[string]bool, len(payload.ConfirmMeasures))
	for _, d := range payload.ConfirmMeasures {
		ticked[d] = true
	}
	var confirmed []string
	var unconfirmed []measureAnswer
	for _, m := range measured {
		// The confirmation is the digest of the content that would be signed (the digest of the
		// page of a lift), given for that use: it is bound to the content, so a confirmation made
		// for other content is refused.
		if m.ContentDigest != "" && ticked[m.ContentDigest] {
			confirmed = append(confirmed, m.ID())
			continue
		}
		unconfirmed = append(unconfirmed, newMeasureAnswer(m))
	}
	if len(unconfirmed) > 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":    "measure_confirmation_required",
			"message":  "An operator withdrew a registration certificate of this organisation: the acceptance would issue or replace the certificates listed in measures (a new use, or a use whose content changes). Read their content, and confirm each by giving its contentDigest in confirmMeasures, or refuse the request",
			"measures": unconfirmed,
		})
		return
	}

	// The application writes the register, the certificates and the request in one transaction.
	if err := h.issuanceSvc.ApplyAcceptedRequestWithOptions(req, user.Username, issuance.ConfirmUsesUnderMeasure(confirmed...)); err != nil {
		switch {
		case errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure):
			http.Error(w, "An operator withdrew a registration certificate of a service of this request: the certificates concerned must be confirmed", http.StatusConflict)
		case errors.Is(err, repository.ErrRequestAlreadyProcessed):
			http.Error(w, "The request was processed concurrently", http.StatusConflict)
		case errors.Is(err, issuance.ErrWRPNotActive):
			http.Error(w, "The WRP is suspended or cancelled: the request cannot be applied (lift the suspension first)", http.StatusConflict)
		case errors.Is(err, issuance.ErrCertificateOnHold):
			http.Error(w, "An operator revoked the access certificate of this organisation: the measure must be lifted before the request is applied", http.StatusConflict)
		case errors.Is(err, repository.ErrDuplicateOrganisation):
			http.Error(w, "Another organisation of the register already has one of the identifiers of this request: it cannot be applied", http.StatusConflict)
		case errors.Is(err, issuance.ErrDomainsNotValidated):
			http.Error(w, fmt.Sprintf("The request cannot be accepted: %v", err), http.StatusConflict)
		case errors.Is(err, repository.ErrConflict):
			http.Error(w, "The organisation changed since the request was prepared; the request must be reviewed again", http.StatusConflict)
		default:
			log.Printf("api: applying request %s failed: %v", req.RequestID, err)
			http.Error(w, "applying the accepted request failed", http.StatusInternalServerError)
		}
		return
	}

	// The application cannot be undone here: when its audit row cannot be written the caller is told, and the
	// failure is logged at error level.
	if err := repository.RecordAudit(h.repo, h.auditEntry(r, user, "REQUEST_ACCEPTED", "REQUEST", req.RequestID, map[string]string{
		"outcome": "ACCEPTED",
		"reason":  reason,
		"wrp":     req.WRPIdentifier,
	})); err != nil {
		http.Error(w, "The request was applied but its audit row could not be written; tell the registrar operator", http.StatusInternalServerError)
		return
	}

	// The notices, as in the portal; the application above stands whatever happens to them.
	_, lang := h.appeals()
	workflow.NotifyDecision(r.Context(), h.repo, h.notifier, req, model.ReqStatusUnderReview, lang, workflow.AcceptedDecisionReason)

	writeDecisionResponse(w, req, "ACCEPTED")
}

// refuseRequest records a refusal. The request is locked, so that a refusal cannot overwrite an
// application that runs at the same time, and the refusal and its audit row are written together.
func (h *APIHandler) refuseRequest(w http.ResponseWriter, r *http.Request, user *model.User, reqID string, payload DecideRequestPayload) {
	if payload.Reason == "" {
		http.Error(w, "reason is required to refuse a request", http.StatusBadRequest)
		return
	}
	var refused *model.Request
	appealText, lang := h.appeals()
	fullReason := workflow.RefusalReason(lang, payload.Reason, appealText)
	err := h.repo.WithTx(r.Context(), func(tx repository.Repository) error {
		req, err := tx.LockRequestForReview(r.Context(), reqID)
		if err != nil {
			return err
		}
		if req.SubmittedBy != "" && req.SubmittedBy == user.Username {
			return workflow.ErrOwnRequest
		}
		now := time.Now().UTC()
		req.Decision = &model.Decision{
			DecidedAt: now,
			DecidedBy: user.Username,
			Outcome:   "REFUSED",
			Reason:    fullReason,
			Appeals:   appealText,
		}
		req.UpdatedAt = now
		req.Status = model.ReqStatusRefused
		req.History = append(req.History, model.RequestHistoryEntry{
			At:      now,
			By:      user.Username,
			From:    model.ReqStatusUnderReview,
			To:      model.ReqStatusRefused,
			Comment: fmt.Sprintf("Request refused: %s", fullReason),
		})
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		refused = req
		return repository.RecordAudit(tx, h.auditEntry(r, user, "REQUEST_REFUSED", "REQUEST", req.RequestID, map[string]string{
			"outcome": "REFUSED",
			"reason":  payload.Reason,
			"wrp":     req.WRPIdentifier,
		}))
	})
	switch {
	case err == nil:
		workflow.NotifyDecision(r.Context(), h.repo, h.notifier, refused, model.ReqStatusUnderReview, lang, fullReason)
		writeDecisionResponse(w, refused, "REFUSED")
	case errors.Is(err, repository.ErrNotFound):
		http.Error(w, "Request not found", http.StatusNotFound)
	case errors.Is(err, repository.ErrRequestAlreadyProcessed):
		http.Error(w, "The request is not under review: it was already processed", http.StatusConflict)
	case errors.Is(err, workflow.ErrOwnRequest):
		http.Error(w, "Forbidden: a request cannot be decided by the account that submitted it", http.StatusForbidden)
	default:
		log.Printf("api: refusing request %s failed: %v", reqID, err)
		http.Error(w, "saving the refusal failed", http.StatusInternalServerError)
	}
}

func writeDecisionResponse(w http.ResponseWriter, req *model.Request, outcome string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"requestId": req.RequestID,
		"status":    req.Status,
		"outcome":   outcome,
	})
}

// HandleGetRequestMandate serves GET /api/requests/{id}/mandate.
// Mandates are kept for 10 years (art. 10) and only accessible to operators and admins.
func (h *APIHandler) HandleGetRequestMandate(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Error(w, "Unauthorized: authentication required", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(user.Role, model.RoleOperator) && !strings.EqualFold(user.Role, model.RoleAdmin) {
		http.Error(w, "Forbidden: only operators or admins can access power of attorney documents", http.StatusForbidden)
		return
	}

	reqID := r.PathValue("id")
	if reqID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "requests" && i+1 < len(parts) {
				reqID = parts[i+1]
				break
			}
		}
	}

	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	var mandateFileName string
	for _, ev := range req.Evidence {
		if ev.Kind == "power_of_attorney" && ev.File != "" {
			mandateFileName = ev.File
			break
		}
	}
	if mandateFileName == "" {
		http.Error(w, "No mandate document attached to this request", http.StatusNotFound)
		return
	}

	var data []byte

	// Prefer the database, via GetAttachmentByRequest
	fileReqID := req.AttachmentRequestID()
	if att, err := h.repo.GetAttachmentByRequest(fileReqID); err == nil && att != nil {
		data = att.Data
	}

	if len(data) == 0 && h.repo.BaseDir() != "" {
		mandatePath := filepath.Join(h.repo.BaseDir(), "mandates", filepath.Base(fileReqID), filepath.Base(mandateFileName))
		diskData, err := os.ReadFile(mandatePath)
		if err == nil {
			data = diskData
		}
	}

	if len(data) == 0 {
		http.Error(w, "Mandate file not found", http.StatusNotFound)
		return
	}

	// A download of a power of attorney leaves a trace: the document is personal data. The audit
	// row comes first, and without it the document is not sent.
	if err := repository.RecordAudit(h.repo, h.auditEntry(r, user, "REQUEST_MANDATE_DOWNLOADED", "REQUEST", reqID, map[string]string{
		"wrp": req.WRPIdentifier,
	})); err != nil {
		http.Error(w, "The download cannot be recorded in the audit log, so the document is not sent", http.StatusInternalServerError)
		return
	}

	// The file comes from a declarant. Its type is decided from its content, is
	// limited to PDF, PNG and JPEG (anything else is an opaque download), and it
	// is always sent as a download in a sandbox, so that it can never be
	// rendered as a page of this origin.
	contentType := model.AttachmentContentType(data)

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(mandateFileName)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// maxCheckParamLen bounds each query parameter of the intended-use check, which the signed answer
// repeats. The details of the answer never repeat what the caller sent.
const maxCheckParamLen = 512

// HandleCheckIntendedUse implements GET /wrp/check-intended-use.
// Verifies if a queried intended use configuration is active.
// CRITICAL RULE: Returns false (isRegistered=false) if WRP is SUSPENDED or CANCELLED, and for an
// intended use whose registration certificate an operator withdrew and has not given back.
func (h *APIHandler) HandleCheckIntendedUse(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("identifier"))
	srvID := strings.TrimSpace(q.Get("serviceidentifier"))
	iuseID := strings.TrimSpace(q.Get("intendeduseidentifier"))
	credFmt := strings.TrimSpace(q.Get("credentialformat"))
	claimPath := strings.TrimSpace(q.Get("claimpath"))
	credMeta := strings.TrimSpace(q.Get("credentialmeta"))
	policyURL := strings.TrimSpace(q.Get("policyurl"))

	if id == "" {
		http.Error(w, "Missing required query parameter: identifier", http.StatusBadRequest)
		return
	}
	// The question is echoed in the signed answer: each parameter is bounded, so that the answer
	// cannot be made large by the caller.
	for name, value := range map[string]string{
		"identifier": id, "serviceidentifier": srvID, "intendeduseidentifier": iuseID, "credentialformat": credFmt,
		"claimpath": claimPath, "credentialmeta": credMeta, "policyurl": policyURL,
	} {
		if len([]rune(value)) > maxCheckParamLen {
			http.Error(w, fmt.Sprintf("Query parameter %s is limited to %d characters", name, maxCheckParamLen), http.StatusBadRequest)
			return
		}
	}

	wrp, ok := h.readWRP(w, id)
	if !ok {
		return
	}
	query := IntendedUseQuery{
		Identifier: id, ServiceIdentifier: srvID, IntendedUseIdentifier: iuseID,
		CredentialFormat: credFmt, ClaimPath: claimPath, CredentialMeta: credMeta, PolicyURL: policyURL,
	}

	// 1. Only a registered organisation can have a valid use: a suspended or cancelled one does
	// not, and neither does one whose stored status is none of the known ones (nothing is granted
	// on a value that cannot be read). The status is compared in its normalised form: a record
	// stored as "revoked" or " CANCELLED " is not active either.
	if status := model.CanonicalWRPStatus(wrp.Status); status != model.WRPStatusRegistered {
		details := fmt.Sprintf("WRP %s is not active (current status: %s)", wrp.Identifier, status)
		if !model.IsKnownWRPStatus(wrp.Status) {
			details = fmt.Sprintf("WRP %s is not active (its status is not recognised)", wrp.Identifier)
		}
		h.writeCheckJWS(w, http.StatusOK, IntendedUseCheckResponse{
			IsRegistered: false,
			Valid:        false,
			Details:      details,
			Query:        query,
		})
		return
	}

	// 2. Search services
	foundMatch := false
	var failReason string
	// A use whose registration certificate an operator withdrew, through any intermediary, is not
	// valid while the measure stands: it is answered like a use that is not active.
	underMeasure := map[[2]string]bool{}
	for _, c := range issuance.OperatorHolds(wrp) {
		if c.Type == "WRPRC" && c.IUseID != "" {
			underMeasure[[2]string{c.ServiceID, c.IUseID}] = true
		}
	}

	for _, s := range wrp.Services {
		if srvID != "" && !strings.EqualFold(s.ServiceIdentifier, srvID) {
			continue
		}
		if s.Status != "ACTIVE" {
			failReason = fmt.Sprintf("Service %s is not ACTIVE (status: %s)", s.ServiceIdentifier, s.Status)
			continue
		}

		for _, u := range s.IntendedUses {
			if iuseID != "" && !strings.EqualFold(u.IntendedUseID, iuseID) {
				continue
			}
			if u.Status != "ACTIVE" {
				failReason = fmt.Sprintf("Intended use %s is not ACTIVE (status: %s)", u.IntendedUseID, u.Status)
				continue
			}
			if underMeasure[[2]string{s.ServiceIdentifier, u.IntendedUseID}] {
				failReason = fmt.Sprintf("The registration certificate of intended use %s was withdrawn by an operator", u.IntendedUseID)
				continue
			}
			if policyURL != "" && !strings.EqualFold(u.PrivacyPolicy.PolicyURI, policyURL) {
				failReason = "Privacy policy URI of the intended use does not match the one asked for"
				continue
			}

			// Check credentials & claims
			if credFmt != "" || credMeta != "" || claimPath != "" {
				credMatched := false
				for _, c := range u.Credentials {
					if credFmt != "" && !strings.EqualFold(c.Format, credFmt) {
						continue
					}
					if credMeta != "" && !strings.EqualFold(c.Type, credMeta) {
						continue
					}
					if claimPath != "" {
						pathMatched := false
						for _, cl := range c.Claims {
							if cl.MatchesPath(claimPath) {
								pathMatched = true
								break
							}
						}
						if !pathMatched {
							continue
						}
					}
					credMatched = true
					break
				}
				if !credMatched {
					failReason = "Matching credential or claim not found in active intended use"
					continue
				}
			}

			foundMatch = true
			break
		}

		if foundMatch {
			break
		}
	}

	if foundMatch {
		h.writeCheckJWS(w, http.StatusOK, IntendedUseCheckResponse{
			IsRegistered: true,
			Valid:        true,
			Details:      "Intended use configuration is active and registered",
			Query:        query,
		})
	} else {
		if failReason == "" {
			failReason = "Specified intended use parameters not found on active services"
		}
		h.writeCheckJWS(w, http.StatusOK, IntendedUseCheckResponse{
			IsRegistered: false,
			Valid:        false,
			Details:      failReason,
			Query:        query,
		})
	}
}

// HandleJWKS serves GET /.well-known/jwks.json containing the Register public key.
func (h *APIHandler) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	jwks := h.signer.GetJWKS()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(jwks)
}

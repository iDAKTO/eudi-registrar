// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

// Service layer of the declarant area.
//
// The procedures for filing a request, changing domain names, abandoning a
// request, suspension and cancellation by the WRP, and checking an identifier
// live here, outside the HTML handlers: the same checks of ownership, status
// and commitments apply whoever the caller is.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"
	"eudi-registrar/pkg/workflow"
)

// DeclarantError is the refusal of a procedure. The UI renders it as plain
// text or as an error page, in the language of the request.
type DeclarantError struct {
	Status int
	Code   string
	// Message, Titre, Detail: texts in English (source language), read by the logs.
	Message string
	// Page: the UI shows the error page (Titre, Message, Detail); otherwise plain text.
	Page   bool
	Title  string
	Detail string
	// ShowForm: the UI shows the form again with the message (domain names).
	ShowForm bool
	// Msg, MsgTitle, MsgDetail: the same texts as deferred catalogue messages,
	// translated by the UI into the request language. An empty key means the
	// text (Message, Titre, Detail) is shown as is.
	Msg, MsgTitle, MsgDetail i18n.Msg
}

func (e *DeclarantError) Error() string { return e.Message }

// Localize returns the message in a language (i18n.Localize).
func (e *DeclarantError) Localize(lang string) string { return e.text(lang) }

// texte, titre and detail return the texts of the error in a language.
func (e *DeclarantError) text(lang string) string   { return translateOr(lang, e.Msg, e.Message) }
func (e *DeclarantError) title(lang string) string  { return translateOr(lang, e.MsgTitle, e.Title) }
func (e *DeclarantError) detail(lang string) string { return translateOr(lang, e.MsgDetail, e.Detail) }

func translateOr(lang string, m i18n.Msg, text string) string {
	if m.Key == "" {
		return text
	}
	return m.Text(lang)
}

// textDiffers reads a refusal text: a catalogue message (i18n.Msg, or an error
// that wraps one), otherwise text shown as is (string, technical error).
// It returns the English text and the deferred message (empty key if none).
func textDiffers(v any) (string, i18n.Msg) {
	switch x := v.(type) {
	case nil:
		return "", i18n.Msg{}
	case i18n.Msg:
		return x.Error(), x
	case *i18n.Msg:
		if x == nil {
			return "", i18n.Msg{}
		}
		return x.Error(), *x
	case string:
		return x, i18n.Msg{}
	case error:
		var m i18n.Msg
		if errors.As(x, &m) && m.Error() == x.Error() {
			return x.Error(), m
		}
		return x.Error(), i18n.Msg{}
	}
	return fmt.Sprint(v), i18n.Msg{}
}

// errText builds a refusal rendered as plain text by the UI. msg is an
// i18n.Msg (translated when displayed) or text shown as is.
func errText(status int, code string, msg any) *DeclarantError {
	e := &DeclarantError{Status: status, Code: code}
	e.Message, e.Msg = textDiffers(msg)
	return e
}

// logInternalError records the cause of a failure that the user is not told
// about: the page shows a generic message.
func logInternalError(what string, err error) {
	log.Printf("[ERROR] %s: %v", what, err)
}

// errPage builds a refusal rendered as an error page by the UI. titre, msg and
// detail are i18n.Msg (translated when displayed) or texts shown as is.
func errPage(status int, code string, title, msg, detail any) *DeclarantError {
	e := &DeclarantError{Status: status, Code: code, Page: true}
	e.Title, e.MsgTitle = textDiffers(title)
	e.Message, e.Msg = textDiffers(msg)
	e.Detail, e.MsgDetail = textDiffers(detail)
	return e
}

// writeUIError writes a refusal of the service layer to the response, in
// the language of the request.
func (h *UIHandler) writeUIError(w http.ResponseWriter, r *http.Request, e *DeclarantError) {
	lang := h.lang(r)
	if e.Page {
		h.renderErrorPage(w, r, e.Status, e.title(lang), e.text(lang), e.detail(lang))
		return
	}
	http.Error(w, e.text(lang), e.Status)
}

// ---------------------------------------------------------------------------
// Filing a request (POST /declarant/new-request)
// ---------------------------------------------------------------------------

// RequestInput is the content of a request, read from the UI form.
type RequestInput struct {
	LegalName, TradeName, Country, IDType, IDValue, SiteURL string
	IsPSB, NoOtherReg                                       bool
	RepName, RepRole, RepEmail, RepPhone, MandateRef        string
	ContactEmail, ContactPhone, ContactURI                  string
	MandateFileName                                         string
	MandateFileData                                         []byte
	ServiceName, PolicyURL, PurposeFR, PurposeEN            string
	FromWRP                                                 string
	ServiceID, IntendedUseID                                string
	Entitlements                                            []string
	ProvidesAttestations                                    []model.ProvidedAttestation
	SubEntitlements                                         []string
	// Credentials: the requested attestations and attributes, already built.
	Credentials []model.Credential
	// EntitlementSources: sources of the Annex III entitlements (supporting documents).
	EntitlementSources                              []model.EvidenceEntry
	DPAName, DPACountry, DPAURI, DPAEmail, DPAPhone string
	// RawDNS: the domain names entered; empty means unchanged for an existing WRP.
	RawDNS          []string
	ConfirmAccuracy bool
}

// requestInputFromForm reads the form of the UI wizard. Only the
// mandate file can be refused here (the first check after the CSRF token).
func requestInputFromForm(r *http.Request) (RequestInput, *DeclarantError) {
	var s RequestInput
	s.LegalName = strings.TrimSpace(r.FormValue("legal_name"))
	s.TradeName = strings.TrimSpace(r.FormValue("trade_name"))
	s.Country = strings.ToUpper(strings.TrimSpace(r.FormValue("country")))
	if s.Country == "" {
		s.Country = "FR"
	}
	s.IDType = strings.ToUpper(strings.TrimSpace(r.FormValue("id_type")))
	if s.IDType == "" {
		s.IDType = strings.ToUpper(strings.TrimSpace(r.FormValue("identifier_type")))
	}
	s.IDValue = strings.TrimSpace(r.FormValue("id_value"))
	if s.IDValue == "" {
		s.IDValue = strings.TrimSpace(r.FormValue("identifier_val"))
	}
	s.SiteURL = strings.TrimSpace(r.FormValue("url"))
	if s.SiteURL == "" {
		s.SiteURL = strings.TrimSpace(r.FormValue("site_url"))
	}
	s.IsPSB = r.FormValue("is_psb") == "on" || r.FormValue("is_psb") == "true"
	s.NoOtherReg = r.FormValue("no_other_registration") == "on" || r.FormValue("no_other_registration") == "true"

	s.RepName = strings.TrimSpace(r.FormValue("rep_name"))
	s.RepRole = strings.TrimSpace(r.FormValue("rep_role"))
	s.RepEmail = strings.TrimSpace(r.FormValue("rep_email"))
	s.RepPhone = strings.TrimSpace(r.FormValue("rep_phone"))
	s.MandateRef = strings.TrimSpace(r.FormValue("mandate_ref"))

	s.ContactEmail = strings.TrimSpace(r.FormValue("contact_email"))
	s.ContactPhone = strings.TrimSpace(r.FormValue("contact_phone"))
	s.ContactURI = strings.TrimSpace(r.FormValue("contact_uri"))

	// Mandate file upload validation
	if file, fileHeader, err := r.FormFile("mandate_file"); err == nil && file != nil {
		defer file.Close()
		// The name is kept and shown as it was sent: one line, no control or invisible character.
		if model.CheckSingleLine(fileHeader.Filename) != nil {
			return s, errText(http.StatusBadRequest, "mandate_type", i18n.M("server.declarant.mandate_file_name"))
		}
		ext := strings.ToLower(filepath.Ext(fileHeader.Filename))
		if ext != ".pdf" && ext != ".png" && ext != ".jpg" && ext != ".jpeg" {
			return s, errText(http.StatusBadRequest, "mandate_type", i18n.M("server.declarant.mandate_file_type"))
		}
		if fileHeader.Size > 10<<20 {
			return s, errText(http.StatusBadRequest, "mandate_size", i18n.M("server.declarant.mandate_file_size"))
		}
		data, err := io.ReadAll(io.LimitReader(file, 10<<20+1))
		if err != nil || len(data) > 10<<20 {
			return s, errText(http.StatusBadRequest, "mandate_size", i18n.M("server.declarant.mandate_file_size"))
		}
		// The extension alone proves nothing: the content must be what it announces.
		if !model.AttachmentMatchesExtension(fileHeader.Filename, data) {
			return s, errText(http.StatusBadRequest, "mandate_type", i18n.M("server.declarant.mandate_file_type"))
		}
		s.MandateFileName = filepath.Base(fileHeader.Filename)
		s.MandateFileData = data
	}

	s.ServiceName = strings.TrimSpace(r.FormValue("service_name"))
	s.PolicyURL = strings.TrimSpace(r.FormValue("privacy_policy"))
	if s.PolicyURL == "" {
		s.PolicyURL = strings.TrimSpace(r.FormValue("policy_url"))
	}
	s.PurposeFR = strings.TrimSpace(r.FormValue("purpose_fr"))
	s.PurposeEN = strings.TrimSpace(r.FormValue("purpose_en"))
	if s.PurposeFR == "" {
		s.PurposeFR = strings.TrimSpace(r.FormValue("purpose"))
	}

	s.FromWRP = strings.TrimSpace(r.FormValue("from_wrp"))
	s.ServiceID = strings.TrimSpace(r.FormValue("service_id"))
	s.IntendedUseID = strings.TrimSpace(r.FormValue("intended_use_id"))
	s.Entitlements = r.Form["entitlements"]

	// Provided attestations (for issuers)
	paJSON := strings.TrimSpace(r.FormValue("provided_attestations_json"))
	if paJSON != "" {
		_ = json.Unmarshal([]byte(paJSON), &s.ProvidesAttestations)
	}
	if len(s.ProvidesAttestations) == 0 {
		paFormats := r.Form["provided_attestation_format"]
		paTypes := r.Form["provided_attestation_type"]
		for i := 0; i < len(paFormats) && i < len(paTypes); i++ {
			pf := strings.TrimSpace(paFormats[i])
			pt := strings.TrimSpace(paTypes[i])
			if pf != "" && pt != "" {
				s.ProvidesAttestations = append(s.ProvidesAttestations, model.ProvidedAttestation{
					Format: pf,
					Type:   pt,
				})
			}
		}
	}

	// Sub-entitlements (ETSI TS 119 475 Annex A.3)
	for _, se := range r.Form["sub_entitlements"] {
		se = strings.TrimSpace(se)
		if se != "" {
			s.SubEntitlements = append(s.SubEntitlements, se)
		}
	}
	if se := strings.TrimSpace(r.FormValue("sub_entitlements_text")); se != "" {
		for _, line := range strings.Split(se, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				s.SubEntitlements = append(s.SubEntitlements, line)
			}
		}
	}

	s.Credentials = credentialsFromForm(r)

	// Sources for Annex III entitlements
	if v := strings.TrimSpace(r.FormValue("entitlement_source_pid")); v != "" {
		s.EntitlementSources = append(s.EntitlementSources, model.EvidenceEntry{Kind: "entitlement_source", Ref: "PID_Provider: " + v})
	}
	if v := strings.TrimSpace(r.FormValue("entitlement_source_pub_eaa")); v != "" {
		s.EntitlementSources = append(s.EntitlementSources, model.EvidenceEntry{Kind: "entitlement_source", Ref: "PuB_EAA_Provider: " + v})
	}
	if v := strings.TrimSpace(r.FormValue("entitlement_source_prb_eaa")); v != "" {
		s.EntitlementSources = append(s.EntitlementSources, model.EvidenceEntry{Kind: "entitlement_source", Ref: "PrB_EAA_Provider: " + v})
	}
	if v := strings.TrimSpace(r.FormValue("entitlement_source_qeaa")); v != "" {
		s.EntitlementSources = append(s.EntitlementSources, model.EvidenceEntry{Kind: "entitlement_source", Ref: "QEAA_Provider: " + v})
	}

	s.DPAName = strings.TrimSpace(r.FormValue("dpa_name"))
	s.DPACountry = strings.ToUpper(strings.TrimSpace(r.FormValue("dpa_country")))
	s.DPAURI = strings.TrimSpace(r.FormValue("dpa_uri"))
	s.DPAEmail = strings.TrimSpace(r.FormValue("dpa_email"))
	s.DPAPhone = strings.TrimSpace(r.FormValue("dpa_phone"))

	s.RawDNS = r.Form["dns_names[]"]
	if len(s.RawDNS) == 0 {
		s.RawDNS = r.Form["dns_names"]
	}
	s.ConfirmAccuracy = formBoxTicked(r.FormValue("confirm_accuracy"))
	return s, nil
}

// unmarshalShallowJSON decodes a JSON text typed into the form, unless it nests objects or arrays
// deeper than a declaration does: a text that deep is treated as not being JSON, so that no nested
// value reaches the stored request.
func unmarshalShallowJSON(text string, into any) error {
	if err := model.CheckJSONDepth([]byte(text), model.MaxDeclarationJSONDepth); err != nil {
		return err
	}
	return json.Unmarshal([]byte(text), into)
}

// credentialsFromForm reads the requested attestations from the form:
// multi-attestation JSON, otherwise a single attestation from the catalogue or
// a custom one.
func credentialsFromForm(r *http.Request) []model.Credential {
	var credentials []model.Credential
	credentialsJSON := strings.TrimSpace(r.FormValue("credentials_json"))
	if credentialsJSON != "" {
		var rawCreds []struct {
			Format string `json:"format"`
			Type   string `json:"type"`
			Claims []struct {
				Path any `json:"path"`
			} `json:"claims"`
		}
		if err := unmarshalShallowJSON(credentialsJSON, &rawCreds); err == nil && len(rawCreds) > 0 {
			for _, rc := range rawCreds {
				var credClaims []model.Claim
				for _, rClaim := range rc.Claims {
					pathArr, _ := model.NormalizePath(rClaim.Path)
					if len(pathArr) == 1 {
						if s, ok := pathArr[0].(string); ok && strings.Contains(s, "~") {
							parts := strings.SplitN(s, "~", 2)
							pathArr = []any{parts[0], parts[1]}
						}
					}
					if len(pathArr) > 0 {
						credClaims = append(credClaims, claimWithLabels(pathArr))
					}
				}
				if len(credClaims) > 0 {
					credentials = append(credentials, model.Credential{
						Format: rc.Format,
						Type:   rc.Type,
						Claims: credClaims,
					})
				}
			}
		}
	}
	if len(credentials) > 0 {
		return credentials
	}

	// Credential format & type from catalog or custom (single credential fallback)
	catalogAtt := strings.TrimSpace(r.FormValue("catalog_attestation"))
	isCustom := catalogAtt == "__custom__"

	var claims []model.Claim
	var credFormat, credType string

	if isCustom {
		credFormat = strings.TrimSpace(r.FormValue("custom_cred_format"))
		if credFormat == "" {
			credFormat = "dc+sd-jwt"
		}
		credType = strings.TrimSpace(r.FormValue("custom_cred_type"))
		if credType == "" {
			credType = "urn:custom:attestation:1"
		}

		lines := strings.Split(r.FormValue("custom_claims_lines"), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var pathArr []any
			if err := unmarshalShallowJSON(line, &pathArr); err == nil && len(pathArr) > 0 {
				claims = append(claims, claimWithLabels(pathArr))
			} else {
				claims = append(claims, model.Claim{
					Path: []any{line},
					DisplayName: []model.LanguageString{
						{Lang: "fr", Value: line},
						{Lang: "en", Value: line},
					},
				})
			}
		}
	} else {
		credFormat = strings.TrimSpace(r.FormValue("cred_format"))
		credType = strings.TrimSpace(r.FormValue("cred_type"))
		if credType == "" {
			if catalogAtt != "" {
				credType = catalogAtt
			} else if credFormat == "mso_mdoc" {
				credType = "eu.europa.ec.eudi.pid.1"
			} else {
				credType = "urn:eudi:pid:1"
			}
		}
		if credFormat == "" {
			if strings.Contains(credType, "urn:") || strings.Contains(catalogAtt, "sdjwt") {
				credFormat = "dc+sd-jwt"
			} else {
				credFormat = "mso_mdoc"
			}
		}

		claimsSelected := r.Form["claims"]
		for _, cl := range claimsSelected {
			cl = strings.TrimSpace(cl)
			if cl == "" {
				continue
			}
			var pathArr []any
			if err := unmarshalShallowJSON(cl, &pathArr); err == nil && len(pathArr) > 0 {
				claims = append(claims, claimWithLabels(pathArr))
			} else if strings.Contains(cl, ",") {
				for _, sub := range strings.Split(cl, ",") {
					sub = strings.TrimSpace(sub)
					if sub != "" {
						claims = append(claims, model.Claim{
							Path: []any{sub},
							DisplayName: []model.LanguageString{
								{Lang: "fr", Value: TrClaim("fr", sub)},
								{Lang: "en", Value: TrClaim("en", sub)},
							},
						})
					}
				}
			} else if strings.Contains(cl, "~") {
				parts := strings.SplitN(cl, "~", 2)
				claims = append(claims, claimWithLabels([]any{parts[0], parts[1]}))
			} else {
				claims = append(claims, model.Claim{
					Path: []any{cl},
					DisplayName: []model.LanguageString{
						{Lang: "fr", Value: TrClaim("fr", cl)},
						{Lang: "en", Value: TrClaim("en", cl)},
					},
				})
			}
		}
	}

	if len(claims) > 0 {
		credentials = append(credentials, model.Credential{
			Format: credFormat,
			Type:   credType,
			Claims: claims,
		})
	}
	return credentials
}

// claimWithLabels builds a claim with its French and English labels.
func claimWithLabels(pathArr []any) model.Claim {
	return model.Claim{
		Path: pathArr,
		DisplayName: []model.LanguageString{
			{Lang: "fr", Value: TrClaim("fr", pathArr)},
			{Lang: "en", Value: TrClaim("en", pathArr)},
		},
	}
}

// SubmissionResult holds the requests produced by a filing.
type SubmissionResult struct {
	// Appliquee: the transparency part, applied immediately (UPDATE_TRANSPARENCY).
	Applied *model.Request
	// Pending: the request sent for review, or automatically rejected.
	Pending *model.Request
	// TargetID: the request the UI redirects to.
	TargetID string
	WRP      string
	// Existante: the registered WRP (nil for a creation).
	Existing  *model.WalletRelyingParty
	ServiceID string
	DNS       []string
	// RequiredCommitments: the commitments the declarant must tick.
	RequiredCommitments []string
}

// submitRequest files a request (a creation without FromWRP, a modification with it).
func (h *UIHandler) submitRequest(user *model.User, s RequestInput) (*SubmissionResult, *DeclarantError) {
	legalName, tradeName, country, idType, idVal, siteURL := s.LegalName, s.TradeName, s.Country, s.IDType, s.IDValue, s.SiteURL
	isPSB, noOtherReg := s.IsPSB, s.NoOtherReg
	repName, repRole, repEmail, repPhone, mandateRef := s.RepName, s.RepRole, s.RepEmail, s.RepPhone, s.MandateRef
	if country == "" {
		country = "FR"
	}
	contactEmail := s.ContactEmail
	if contactEmail == "" {
		contactEmail = repEmail
	}
	contactPhone := s.ContactPhone
	if contactPhone == "" {
		contactPhone = repPhone
	}
	contactURI := s.ContactURI
	if contactURI == "" {
		contactURI = siteURL
	}
	srvName, policyURL, purposeFR, purposeEN := s.ServiceName, s.PolicyURL, s.PurposeFR, s.PurposeEN
	if purposeEN == "" {
		purposeEN = purposeFR
	}

	// The reference of the power of attorney and the sources of the entitlements are shown as they
	// were typed on the statement and on the review page: the rule of the other free texts applies.
	if key := commentRefusal(mandateRef); key != "" {
		return nil, errText(http.StatusBadRequest, "invalid_mandate_reference", i18n.M(key))
	}
	for _, source := range s.EntitlementSources {
		if key := commentRefusal(source.Ref); key != "" {
			return nil, errText(http.StatusBadRequest, "invalid_entitlement_source", i18n.M(key))
		}
	}

	// The limit of open identity requests per account is the one of the API.
	if err := repository.CheckOpenRequestLimit(h.repo, user.Username); err != nil {
		if errors.Is(err, repository.ErrTooManyOpenRequests) {
			return nil, errPage(http.StatusTooManyRequests, "too_many_open_requests", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_open_requests", repository.MaxOpenRequestsPerAccount), "")
		}
		logInternalError("filing a request: counting the open requests", err)
		return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
	}

	var wrpIdentifier string
	fromWRP := s.FromWRP
	var existingWRP *model.WalletRelyingParty

	if fromWRP != "" {
		if !auth.CanAccessWRP(user, fromWRP) && user.Role != model.RoleAdmin && user.Role != model.RoleOperator {
			return nil, errPage(http.StatusForbidden, "access_denied", i18n.M("server.declarant.access_denied_title"), i18n.M("server.declarant.not_linked"), i18n.M("server.declarant.org_detail", fromWRP))
		}
		wrp, err := h.repo.GetWRP(fromWRP)
		if err != nil || wrp == nil {
			return nil, errPage(http.StatusNotFound, "unknown_organisation", i18n.M("server.declarant.org_not_found_title"), i18n.M("server.declarant.org_not_found"), i18n.M("server.declarant.org_detail", fromWRP))
		}
		existingWRP = wrp
		wrpIdentifier = existingWRP.Identifier
		// Applying a request puts the WRP back to REGISTERED, so an intended
		// use filed on a suspended or cancelled WRP would lift the suspension.
		// No declarant procedure may change the status of a suspended or
		// cancelled WRP, apart from its cancellation.
		if model.CanonicalWRPStatus(existingWRP.Status) != model.WRPStatusRegistered {
			return nil, errPage(http.StatusConflict, "organisation_not_active", i18n.M("server.declarant.org_inactive_title"), i18n.M("server.declarant.org_inactive_submit"), i18n.M("server.declarant.org_status_detail", existingWRP.Identifier, existingWRP.Status))
		}
	} else {
		normalizedVal, normalizedID, err := NormalizeIdentifier(country, idType, idVal)
		if err != nil {
			return nil, errText(http.StatusBadRequest, "invalid_identifier", err)
		}
		idVal = normalizedVal
		wrpIdentifier = normalizedID

		// Server check 4c: POST without from_wrp: if the entity exists or a creation request is open, answer 409 with a themed error page. No merging.
		if existing, _ := h.repo.GetWRP(wrpIdentifier); existing != nil {
			return nil, errPage(http.StatusConflict, "organisation_exists", i18n.M("server.declarant.org_exists_title"), i18n.M("server.declarant.org_exists"), i18n.M("server.declarant.identifier_detail", wrpIdentifier))
		}

		// Only a request that the account can read stops it, with the reference of that request:
		// an open request of another account is neither mentioned nor in the way (the rule of the
		// API), so that the form does not tell a declarant what another organisation filed, and a
		// request filed for an identifier that is not theirs does not block the real organisation.
		// The operators see every request for the identifier and accept one.
		pendingReqs, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpIdentifier})
		if err != nil {
			// A request that cannot be read may be the one that stops this filing.
			logInternalError("filing a request: listing the requests of the organisation", err)
			return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
		}
		for _, req := range pendingReqs {
			if req.IsOpenIdentityRequest() && auth.CanAccessRequest(user, req) {
				return nil, errPage(http.StatusConflict, "request_pending", i18n.M("server.declarant.request_in_progress_title"), i18n.M("server.declarant.request_in_progress"), i18n.M("server.declarant.request_detail", req.RequestID))
			}
		}
	}

	slug := identifierSlug(srvName, legalName)
	srvID := s.ServiceID
	if srvID == "" {
		srvID = defaultServiceID(existingWRP, slug, srvName)
	}
	iuseID := s.IntendedUseID
	if iuseID == "" {
		iuseID = defaultIntendedUseID(existingWRP, srvID, slug)
	}

	entitlements := s.Entitlements
	if len(entitlements) == 0 {
		if existingWRP != nil {
			return nil, errText(http.StatusBadRequest, "missing_entitlements", i18n.M("server.declarant.entitlements_missing_form"))
		}
		return nil, errText(http.StatusBadRequest, "missing_entitlements", i18n.M("server.declarant.entitlements_missing"))
	}
	for _, ent := range entitlements {
		if _, ok := crypto.EntitlementURIMap[ent]; !ok {
			return nil, errText(http.StatusBadRequest, "unknown_entitlement", i18n.M("server.declarant.entitlement_unknown", ent))
		}
	}

	isIssuer := false
	isVerifier := false
	for _, ent := range entitlements {
		if ent == "PID_Provider" || ent == "PUB_EAA_Provider" || ent == "Non_Q_EAA_Provider" || ent == "QEAA_Provider" {
			isIssuer = true
		}
		if ent == "Service_Provider" {
			isVerifier = true
		}
	}

	providesAttestations := s.ProvidesAttestations
	// Server-side check: issuer MUST declare at least one provided attestation
	if isIssuer && len(providesAttestations) == 0 {
		return nil, errText(http.StatusBadRequest, "missing_provided_attestations", i18n.M("server.declarant.provided_attestations_missing"))
	}
	subEntitlements := s.SubEntitlements

	var credentials []model.Credential
	if isVerifier {
		credentials = s.Credentials
		if len(credentials) == 0 {
			return nil, errText(http.StatusBadRequest, "missing_attributes", i18n.M("server.declarant.attributes_missing"))
		}
		if purposeFR == "" {
			return nil, errText(http.StatusBadRequest, "missing_purpose", i18n.M("server.declarant.purpose_missing"))
		}

		// Server-side validation of claim paths for each credential format
		for _, cred := range credentials {
			for _, claim := range cred.Claims {
				if err := model.ValidateClaimPathForFormat(cred.Format, claim.Path); err != nil {
					return nil, errText(http.StatusBadRequest, "invalid_path", i18n.M("server.declarant.claim_path_invalid", err.Error()))
				}
			}
		}
	}

	if existingWRP == nil && mandateRef == "" {
		return nil, errText(http.StatusBadRequest, "missing_mandate", i18n.M("server.declarant.mandate_ref_missing"))
	}

	var evidence []model.EvidenceEntry
	if mandateRef != "" || s.MandateFileName != "" {
		evidence = append(evidence, model.EvidenceEntry{
			Kind: "power_of_attorney",
			Ref:  mandateRef,
			File: s.MandateFileName,
		})
	}
	evidence = append(evidence, s.EntitlementSources...)

	// DPA / Supervisory Authority
	dpaName := s.DPAName
	if dpaName == "" {
		dpaName = h.deployment.SupervisoryAuthorityName
	}
	dpaCountry := s.DPACountry
	if dpaCountry == "" {
		dpaCountry = country
	}
	dpaURI := s.DPAURI
	if dpaURI == "" {
		dpaURI = h.deployment.SupervisoryAuthorityURI
	}
	dpaEmail := s.DPAEmail
	dpaPhone := s.DPAPhone
	if dpaPhone != "" && !e164Regex.MatchString(dpaPhone) {
		return nil, errText(http.StatusBadRequest, "invalid_authority_phone", i18n.M("server.declarant.dpa_phone_invalid"))
	}
	if dpaEmail != "" && (!strings.Contains(dpaEmail, "@") || !strings.Contains(dpaEmail, ".") || strings.Contains(dpaEmail, " ")) {
		return nil, errText(http.StatusBadRequest, "invalid_authority_email", i18n.M("server.declarant.dpa_email_invalid"))
	}

	var contactAddr *model.ElectronicAddress
	if contactEmail != "" || contactPhone != "" || contactURI != "" {
		contactAddr = &model.ElectronicAddress{
			Email: contactEmail,
			Phone: contactPhone,
			URI:   contactURI,
		}
	}

	var dpaContact *model.ElectronicAddress
	if dpaEmail != "" || dpaPhone != "" {
		dpaContact = &model.ElectronicAddress{
			Email: dpaEmail,
			Phone: dpaPhone,
		}
	}

	rawDNS := s.RawDNS
	var serviceDNSNames []string
	if len(rawDNS) > 0 {
		var err error
		serviceDNSNames, err = validator.ValidateServiceDNSNames(rawDNS)
		if err != nil {
			return nil, errText(http.StatusBadRequest, "invalid_dns_names", i18n.M("server.error.dns_invalid", err.Error()))
		}
	}

	var intendedUses []model.IntendedUse
	if isVerifier {
		intendedUses = []model.IntendedUse{
			{
				IntendedUseID: iuseID,
				Status:        "ACTIVE",
				Purpose: []model.LanguageString{
					{Lang: "fr", Value: purposeFR},
					{Lang: "en", Value: purposeEN},
				},
				PrivacyPolicy: model.Policy{
					PolicyURI: policyURL,
				},
				Credentials: credentials,
			},
		}
	} else if purposeFR != "" {
		intendedUses = []model.IntendedUse{
			{
				IntendedUseID: iuseID,
				Status:        "ACTIVE",
				Purpose: []model.LanguageString{
					{Lang: "fr", Value: purposeFR},
					{Lang: "en", Value: purposeEN},
				},
				PrivacyPolicy: model.Policy{
					PolicyURI: policyURL,
				},
			},
		}
	}

	proposedWRP := model.WalletRelyingParty{
		Identifier:                  wrpIdentifier,
		LegalName:                   legalName,
		TradeName:                   tradeName,
		Country:                     country,
		URL:                         siteURL,
		Contact:                     contactAddr,
		Status:                      model.WRPStatusRegistered,
		IsPSB:                       isPSB,
		NoOtherNationalRegistration: noOtherReg,
		Identifiers: []model.Identifier{
			{Type: idType, Value: idVal},
		},
		LegalRepresentative: &model.LegalRepresentative{
			Name:  repName,
			Role:  repRole,
			Email: repEmail,
			Phone: repPhone,
		},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    dpaName,
			Country: dpaCountry,
			URI:     dpaURI,
			Contact: dpaContact,
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier:    srvID,
				ServiceTradeName:     srvName,
				Entitlements:         entitlements,
				SubEntitlements:      subEntitlements,
				ProvidesAttestations: providesAttestations,
				DNSNames:             serviceDNSNames,
				Contact:              contactAddr,
				SupportURI:           contactURI,
				Status:               "ACTIVE",
				ServiceDescription: []model.LanguageString{
					{Lang: "fr", Value: srvName},
					{Lang: "en", Value: srvName},
				},
				IntendedUses: intendedUses,
			},
		},
	}

	if existingWRP != nil {
		mergedServices := append([]model.WalletRelyingPartyService{}, existingWRP.Services...)
		found := false
		for i, srv := range mergedServices {
			if srv.ServiceIdentifier == srvID {
				sWasIssuer := false
				for _, e := range srv.Entitlements {
					if isAnnex3Entitlement(e) || e == "PID_Provider" || e == "PUB_EAA_Provider" || e == "PuB_EAA_Provider" || e == "Non_Q_EAA_Provider" || e == "QEAA_Provider" {
						sWasIssuer = true
						break
					}
				}
				if len(srv.ProvidesAttestations) > 0 {
					sWasIssuer = true
				}
				if len(entitlements) == 0 {
					return nil, errText(http.StatusBadRequest, "missing_entitlements", i18n.M("server.declarant.entitlements_missing_form"))
				}
				if (sWasIssuer || isIssuer) && len(providesAttestations) == 0 {
					return nil, errText(http.StatusBadRequest, "missing_provided_attestations", i18n.M("server.declarant.provided_attestations_missing_form"))
				}
				existingUses := append([]model.IntendedUse{}, srv.IntendedUses...)
				if len(proposedWRP.Services) > 0 && len(proposedWRP.Services[0].IntendedUses) > 0 {
					newUse := proposedWRP.Services[0].IntendedUses[0]
					if newUse.PrivacyPolicy.PolicyURI == "" {
						for _, u := range existingUses {
							if u.PrivacyPolicy.PolicyURI != "" {
								newUse.PrivacyPolicy.PolicyURI = u.PrivacyPolicy.PolicyURI
								break
							}
						}
						if newUse.PrivacyPolicy.PolicyURI == "" && existingWRP.URL != "" {
							newUse.PrivacyPolicy.PolicyURI = existingWRP.URL
						}
					}
					uFound := false
					for j, u := range existingUses {
						if u.IntendedUseID == newUse.IntendedUseID {
							existingUses[j] = newUse
							uFound = true
							break
						}
					}
					if !uFound {
						existingUses = append(existingUses, newUse)
					}
				}
				updatedS := srv
				updatedS.Entitlements = entitlements
				updatedS.SubEntitlements = subEntitlements
				updatedS.ProvidesAttestations = providesAttestations
				if len(rawDNS) > 0 {
					updatedS.DNSNames = serviceDNSNames
				}
				updatedS.IntendedUses = existingUses
				mergedServices[i] = updatedS
				found = true
				break
			}
		}
		if !found {
			mergedServices = append(mergedServices, proposedWRP.Services[0])
		}
		proposedWRP.Services = mergedServices
		// When modifying usages or adding a WRPRC for an existing registered WRP,
		// the identity block is already validated and fixed. Do not overwrite or re-audit identity.
		proposedWRP.LegalName = existingWRP.LegalName
		proposedWRP.TradeName = existingWRP.TradeName
		proposedWRP.Country = existingWRP.Country
		proposedWRP.URL = existingWRP.URL
		proposedWRP.Identifiers = existingWRP.Identifiers
		proposedWRP.LegalRepresentative = existingWRP.LegalRepresentative
		proposedWRP.Contact = existingWRP.Contact
		proposedWRP.PostalAddress = existingWRP.PostalAddress
		proposedWRP.SupervisoryAuthority = existingWRP.SupervisoryAuthority
		proposedWRP.IsPSB = existingWRP.IsPSB
		proposedWRP.NoOtherNationalRegistration = existingWRP.NoOtherNationalRegistration
		proposedWRP.IsIntermediary = existingWRP.IsIntermediary
		proposedWRP.UsesIntermediaries = existingWRP.UsesIntermediaries
		proposedWRP.RegisteredAt = existingWRP.RegisteredAt
		proposedWRP.Version = existingWRP.Version
	}

	idGen := repository.NewRequestID

	res := &SubmissionResult{WRP: wrpIdentifier, Existing: existingWRP, ServiceID: srvID, DNS: serviceDNSNames}
	res.RequiredCommitments = []string{model.CommitmentAccuracy}
	if existingWRP == nil {
		res.RequiredCommitments = append(res.RequiredCommitments, model.CommitmentNoOtherRegistration)
	}

	// The commitments are ticked by the declarant, never presumed: the form does
	// not pre-tick them and the server refuses the submission without them
	// (after the checks of the fields), then records them on the request.
	if !s.ConfirmAccuracy {
		return nil, errText(http.StatusBadRequest, "missing_commitment", i18n.M("server.declarant.commitment_accuracy"))
	}
	if existingWRP == nil && !noOtherReg {
		return nil, errText(http.StatusBadRequest, "missing_commitment", i18n.M("server.declarant.commitment_no_other"))
	}
	engagedAt := time.Now().UTC()
	commitments := []model.CommitmentEntry{{Code: model.CommitmentAccuracy, At: engagedAt, By: user.Username}}
	if existingWRP == nil {
		commitments = append(commitments, model.CommitmentEntry{Code: model.CommitmentNoOtherRegistration, At: engagedAt, By: user.Username})
	}

	var subOpts []workflow.SubmissionOption
	if h.catalogValidator != nil {
		subOpts = append(subOpts, workflow.WithCatalogValidator(h.catalogValidator))
	}

	subOpts = append(subOpts, workflow.WithRegistry(h.repo))
	appliedReq, pendingReq, _, err := workflow.ProcessSubmission(existingWRP, &proposedWRP, user.Username, evidence, idGen, subOpts...)
	if err != nil {
		logInternalError("filing a request: building it", err)
		return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
	}

	// A single open identity request per WRP, checked on the server and not
	// only on the form. A pure transparency change remains allowed while an
	// identity request is under review.
	if existingWRP != nil && pendingReq != nil && pendingReq.IsOpenIdentityRequest() {
		openReqs, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: existingWRP.Identifier})
		if err != nil {
			logInternalError("filing a request: listing the requests of the organisation", err)
			return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
		}
		for _, open := range openReqs {
			if open.IsOpenIdentityRequest() {
				return nil, errPage(http.StatusConflict, "identity_request_pending", i18n.M("server.declarant.request_in_progress_title"), i18n.M("server.declarant.identity_request_in_progress"), i18n.M("server.declarant.request_detail", open.RequestID))
			}
		}
	}
	for _, req := range []*model.Request{appliedReq, pendingReq} {
		if req != nil {
			req.Commitments = commitments
		}
	}

	// Adjust response due date if configured
	respDays := h.policyCfg.ResponseDays
	if respDays <= 0 {
		respDays = 10
	}
	if pendingReq != nil {
		due := time.Now().UTC().Add(time.Duration(respDays) * 24 * time.Hour)
		pendingReq.ResponseDueAt = &due
	}

	res.Applied, res.Pending = appliedReq, pendingReq

	targetReqID := ""
	if appliedReq != nil {
		targetReqID = appliedReq.RequestID
		// A change that is applied at once is stored under the lock of the account and of the
		// organisation, after the bounds are checked: the bound on refused submissions (a change
		// that fails is stored as refused, and changes in flight count against it) and the
		// bounds on the changes applied without review. The uploaded file is not stored with it:
		// nobody reviews the change; it is kept only if the change is held for an operator.
		appliedReq.Status = model.ReqStatusUnderReview
		if err := repository.SaveAppliedChangeWithinLimits(context.Background(), h.repo, appliedReq, repository.AppliedChangeLimits{
			PerAccount:      h.policyCfg.MaxAppliedChangesPerAccount,
			PerOrganisation: h.policyCfg.MaxAppliedChangesPerOrganisation,
		}); err != nil {
			switch {
			case errors.Is(err, repository.ErrTooManyRefusedSubmissions):
				return nil, errPage(http.StatusTooManyRequests, "too_many_refused_submissions", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_refused_submissions", repository.MaxRefusedSubmissionsPerAccount), "")
			case errors.Is(err, repository.ErrTooManyAppliedChangesAccount):
				return nil, errPage(http.StatusTooManyRequests, "too_many_applied_changes", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_applied_changes_account"), "")
			case errors.Is(err, repository.ErrTooManyAppliedChangesOrganisation):
				return nil, errPage(http.StatusTooManyRequests, "too_many_applied_changes", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_applied_changes_organisation"), "")
			}
			logInternalError("filing a request: saving the applied part", err)
			return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.saving_applied_error"))
		}
		if h.issuanceSvc != nil {
			if err := h.issuanceSvc.ApplyAcceptedRequest(appliedReq, user.Username); err != nil {
				// The access certificate of the organisation does not name it as its record does: the
				// change cannot be signed, whatever the declarant wrote. It is not stored as a refused
				// submission, which would count against the account.
				if errors.Is(err, issuance.ErrAccessCertificateNamesAnotherOrganisation) {
					h.dropUnappliedChange(appliedReq, err)
					return nil, errPage(http.StatusConflict, "access_certificate_other_identifier", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.access_certificate_other_identifier"), "")
				}
				// A change that cannot go through without review for a reason that is not the
				// declarant's fault (daily limit of automatic changes, a write conflict that did not
				// resolve) is held for an operator instead of being refused. An organisation holds at
				// most one such request.
				if errors.Is(err, issuance.ErrReissueBudgetExceeded) || errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) || errors.Is(err, issuance.ErrCertificateOnHold) || errors.Is(err, issuance.ErrWriteConflict) {
					// An operator reviews it: the file is kept with it, stored with the request.
					held, holdErr := h.holdForReviewWithFile(appliedReq, user, err, s.MandateFileName, s.MandateFileData)
					if holdErr != nil {
						h.discardInFlightChange(appliedReq)
						return nil, holdErr
					}
					if held {
						if pendingReq == nil {
							res.Applied, res.Pending = nil, appliedReq
						} else {
							// The upload is stored once: the identity part refers to the held part's copy.
							if len(s.MandateFileData) > 0 && s.MandateFileName != "" {
								pendingReq.FileRequestID = appliedReq.RequestID
							}
							// The identity part of a mixed submission must not carry the held part.
							workflow.FileIdentityOnRegisteredBlock(pendingReq, existingWRP, time.Now().UTC())
						}
						goto pending
					}
				}
				logInternalError("filing a request: applying it", err)
				appliedReq.Status = model.ReqStatusAutoRejected
				appliedReq.History = append(appliedReq.History, model.RequestHistoryEntry{
					At:      time.Now().UTC(),
					By:      "system",
					From:    model.ReqStatusUnderReview,
					To:      model.ReqStatusAutoRejected,
					Comment: "Immediate application of the request failed",
				})
				_ = h.repo.SaveRequest(appliedReq)
				repository.TryAudit(h.repo, &model.AuditEntry{
					Timestamp:  time.Now().UTC(),
					Actor:      "system",
					Role:       "system",
					Action:     "REQUEST_AUTO_REJECTED",
					TargetType: "REQUEST",
					TargetID:   appliedReq.RequestID,
					RequestID:  appliedReq.RequestID,
					Result:     "FAILURE",
					Details: map[string]string{
						"error":  err.Error(),
						"wrp_id": appliedReq.WRPIdentifier,
					},
				})
				switch {
				case errors.Is(err, issuance.ErrReissueBudgetExceeded):
					return nil, errPage(http.StatusTooManyRequests, "reissue_budget_exceeded", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.reissue_budget_exceeded"), "")
				case errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure):
					return nil, errPage(http.StatusConflict, "held_under_measure", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.held_under_measure"), "")
				case errors.Is(err, issuance.ErrCertificateOnHold):
					return nil, errPage(http.StatusConflict, "held_certificate_measure", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.held_certificate_measure"), "")
				case errors.Is(err, issuance.ErrWriteConflict):
					return nil, errPage(http.StatusConflict, "write_conflict", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.application_conflict"), "")
				}
				return nil, errPage(http.StatusInternalServerError, "application_failed", i18n.M("server.declarant.application_failed_title"), i18n.M("server.declarant.application_failed"), "")
			}
		}
	}

pending:
	if pendingReq != nil {
		targetReqID = pendingReq.RequestID

		// The request and its audit row are stored together under the lock of the account, with
		// the limits of the API: a filing that fails the automatic checks is counted too.
		// The account is not linked to the organisation when the request is
		// filed. It is linked when its CREATE request is applied
		// (issuance.Service). A submission refused by the automatic checks is not reviewed: its
		// file is not kept. The file goes with the request: when it cannot be stored, the request
		// is not.
		keepFile := pendingReq.Status != model.ReqStatusAutoRejected && pendingReq.FileRequestID == "" && len(s.MandateFileData) > 0 && s.MandateFileName != ""
		if keepFile {
			if err := writeMandateFile(h.repo, targetReqID, s.MandateFileData); err != nil {
				logInternalError("filing a request: storing the file", err)
				return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.attachment_error"))
			}
		}
		err := repository.SaveRequestWithinLimits(context.Background(), h.repo, pendingReq, func(tx repository.Repository) error {
			if keepFile {
				if err := tx.SaveAttachment(mandateAttachment(targetReqID, s.MandateFileName, s.MandateFileData)); err != nil {
					return fmt.Errorf("%w: %v", errAttachmentNotSaved, err)
				}
			}
			return repository.RecordAudit(tx, &model.AuditEntry{
				Timestamp:  time.Now().UTC(),
				Actor:      user.Username,
				Role:       user.Role,
				Action:     "CREATE_WRP_REQUEST_SUBMITTED",
				TargetType: "REQUEST",
				TargetID:   pendingReq.RequestID,
				Details: map[string]string{
					"wrp": wrpIdentifier,
				},
			})
		})
		if err != nil && keepFile {
			removeMandateFile(h.repo, targetReqID)
		}
		switch {
		case errors.Is(err, repository.ErrTooManyOpenRequests):
			return nil, errPage(http.StatusTooManyRequests, "too_many_open_requests", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_open_requests", repository.MaxOpenRequestsPerAccount), "")
		case errors.Is(err, repository.ErrTooManyRefusedSubmissions):
			return nil, errPage(http.StatusTooManyRequests, "too_many_refused_submissions", i18n.M("server.declarant.too_many_open_requests_title"), i18n.M("server.declarant.too_many_refused_submissions", repository.MaxRefusedSubmissionsPerAccount), "")
		case errors.Is(err, repository.ErrRequestInProgress):
			return nil, errPage(http.StatusConflict, "request_pending", i18n.M("server.declarant.request_in_progress_title"), i18n.M("server.declarant.request_in_progress"), "")
		case errors.Is(err, repository.ErrNULCharacter), errors.Is(err, repository.ErrUnreadableRecord):
			logInternalError("filing a request: the storage refused the content", err)
			return nil, errText(http.StatusBadRequest, "input_not_storable", i18n.M("server.declarant.input_not_storable"))
		case errors.Is(err, errAttachmentNotSaved):
			logInternalError("filing a request: storing the file", err)
			return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.attachment_error"))
		case err != nil:
			logInternalError("filing a request: saving the request", err)
			return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.saving_error"))
		}
	}

	if targetReqID != "" && len(serviceDNSNames) > 0 {
		repository.TryAudit(h.repo, &model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      user.Username,
			Role:       user.Role,
			Action:     "DNS_NAMES_CHANGED",
			TargetType: "REQUEST",
			TargetID:   targetReqID,
			Details: map[string]string{
				"wrp_id":     wrpIdentifier,
				"service_id": srvID,
				"domains":    strings.Join(serviceDNSNames, ","),
			},
		})
	}

	res.TargetID = targetReqID
	return res, nil
}

// ---------------------------------------------------------------------------
// Domain names of a service (POST /declarant/domains)
// ---------------------------------------------------------------------------

// DomainsResult is a request to change domain names.
type DomainsResult struct {
	Request     *model.Request
	WRP         *model.WalletRelyingParty
	ServiceID   string
	Previous    []string
	Current     []string
	ResponseDue time.Time
}

// changeDomains files the UPDATE_IDENTITY request that replaces the domain
// names of a service. The service must exist: the UI passes the one it
// resolved. Operators and administrators review requests and do not file them
// (the operator's own domain edit goes through fileDomainChange as well).
func (h *UIHandler) changeDomains(user *model.User, wrpID, serviceID string, rawDNS []string) (*DomainsResult, *DeclarantError) {
	if auth.IsStaff(user) {
		return nil, errPage(http.StatusForbidden, "access_denied", i18n.M("server.declarant.access_denied_title"), i18n.M("server.declarant.domains_staff_refused"), "")
	}
	if !auth.CanAccessWRP(user, wrpID) {
		return nil, errPage(http.StatusForbidden, "access_denied", i18n.M("server.declarant.access_denied_title"), i18n.M("server.declarant.settings_access_denied"), i18n.M("server.declarant.org_detail", wrpID))
	}
	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		return nil, errPage(http.StatusNotFound, "unknown_organisation", i18n.M("server.declarant.org_not_found_title"), i18n.M("server.declarant.org_not_found"), i18n.M("server.declarant.org_detail", wrpID))
	}
	var selectedSrv *model.WalletRelyingPartyService
	for i := range wrp.Services {
		if wrp.Services[i].ServiceIdentifier == serviceID {
			selectedSrv = &wrp.Services[i]
			break
		}
	}
	if selectedSrv == nil {
		return nil, errPage(http.StatusBadRequest, "unknown_service", i18n.M("server.declarant.no_service_title"), i18n.M("server.declarant.no_service"), i18n.M("server.declarant.org_detail", wrpID))
	}
	// No request on a suspended or cancelled WRP.
	if model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusRegistered {
		return nil, errPage(http.StatusConflict, "organisation_not_active", i18n.M("server.declarant.org_inactive_title"), i18n.M("server.declarant.org_inactive_domains"), i18n.M("server.declarant.org_status_detail", wrp.Identifier, wrp.Status))
	}

	validatedDNS, err := validator.ValidateServiceDNSNames(rawDNS)
	if err != nil {
		e := errText(http.StatusBadRequest, "invalid_dns_names", i18n.M("server.error.dns_invalid", err.Error()))
		e.ShowForm = true
		return nil, e
	}

	comment := fmt.Sprintf("Update of domain names for service %s: [%s]", selectedSrv.ServiceIdentifier, strings.Join(validatedDNS, ", "))
	req, oldDomains, errD := h.fileDomainChange(user, wrp, selectedSrv.ServiceIdentifier, validatedDNS, "DECLARANT", comment)
	if errD != nil {
		return nil, errD
	}
	due := time.Time{}
	if req.ResponseDueAt != nil {
		due = *req.ResponseDueAt
	}
	return &DomainsResult{Request: req, WRP: wrp, ServiceID: selectedSrv.ServiceIdentifier, Previous: oldDomains, Current: validatedDNS, ResponseDue: due}, nil
}

// fileDomainChange files the UPDATE_IDENTITY request that replaces the domain names of one
// service of a registered organisation. It goes through the submission path of every other
// request (workflow.ProcessSubmission): automatic checks, then UNDER_REVIEW for an operator to
// accept, refuse or ask for a supplement. A single identity request may be open per
// organisation. initiatorRole is "DECLARANT" or "OPERATOR_INITIATIVE"; summary is the first line
// of the history. It returns the request and the previous domain names.
func (h *UIHandler) fileDomainChange(user *model.User, wrp *model.WalletRelyingParty, serviceID string, dns []string, initiatorRole, summary string) (*model.Request, []string, *DeclarantError) {
	proposed := *wrp
	proposed.Services = make([]model.WalletRelyingPartyService, len(wrp.Services))
	copy(proposed.Services, wrp.Services)
	var oldDomains []string
	found := false
	for i := range proposed.Services {
		if proposed.Services[i].ServiceIdentifier == serviceID {
			oldDomains = proposed.Services[i].DNSNames
			proposed.Services[i].DNSNames = dns
			found = true
			break
		}
	}
	if !found {
		return nil, nil, errPage(http.StatusBadRequest, "unknown_service", i18n.M("server.declarant.no_service_title"), i18n.M("server.declarant.no_service"), i18n.M("server.declarant.org_detail", wrp.Identifier))
	}

	subOpts := []workflow.SubmissionOption{workflow.WithRegistry(h.repo)}
	if h.catalogValidator != nil {
		subOpts = append(subOpts, workflow.WithCatalogValidator(h.catalogValidator))
	}
	idGen := repository.NewRequestID
	applied, req, _, err := workflow.ProcessSubmission(wrp, &proposed, user.Username, nil, idGen, subOpts...)
	if err != nil {
		logInternalError("domain change: building the request", err)
		return nil, nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
	}
	if applied != nil {
		// Domain names belong to the identity block: they are never applied without review.
		logInternalError("domain change: unexpected immediate application", fmt.Errorf("request %s", applied.RequestID))
		return nil, nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
	}
	if req == nil {
		return nil, nil, errText(http.StatusConflict, "no_change", i18n.M("server.declarant.domains_unchanged"))
	}

	// A single open identity request per organisation (the rule of the other submissions).
	if req.IsOpenIdentityRequest() {
		open, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: wrp.Identifier})
		if err != nil {
			logInternalError("filing a change of domains: listing the requests of the organisation", err)
			return nil, nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.submission_error"))
		}
		for _, o := range open {
			if o.IsOpenIdentityRequest() {
				return nil, nil, errPage(http.StatusConflict, "identity_request_pending", i18n.M("server.declarant.request_in_progress_title"), i18n.M("server.declarant.identity_request_in_progress"), i18n.M("server.declarant.request_detail", o.RequestID))
			}
		}
	}

	req.InitiatorRole = initiatorRole
	req.OperatorModified = initiatorRole == "OPERATOR_INITIATIVE"
	if len(req.History) > 0 {
		req.History[0].Comment = summary
	}
	respDays := h.policyCfg.ResponseDays
	if respDays <= 0 {
		respDays = 10
	}
	due := time.Now().UTC().Add(time.Duration(respDays) * 24 * time.Hour)
	req.ResponseDueAt = &due

	details := map[string]string{
		"wrp_id":         wrp.Identifier,
		"service_id":     serviceID,
		"old_domains":    strings.Join(oldDomains, ","),
		"new_domains":    strings.Join(dns, ","),
		"initiator_role": initiatorRole,
	}
	err = h.repo.WithTx(context.Background(), func(tx repository.Repository) error {
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		return repository.RecordAudit(tx, &model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      user.Username,
			Role:       user.Role,
			Action:     "DNS_NAMES_CHANGED",
			TargetType: "REQUEST",
			TargetID:   req.RequestID,
			RequestID:  req.RequestID,
			Result:     "SUCCESS",
			Details:    details,
		})
	})
	if err != nil {
		logInternalError("domain change: saving the request", err)
		return nil, nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.saving_request_error"))
	}
	return req, oldDomains, nil
}

// ---------------------------------------------------------------------------
// Suspension and cancellation requested by the WRP
// ---------------------------------------------------------------------------

// LifecycleResult is the effect of a suspension or a cancellation.
type LifecycleResult struct {
	WRP               *model.WalletRelyingParty
	StatusBefore      string
	StatusAfter       string
	ValidCertificates int // valid certificates revoked (or that would be)
	// PublicationPending is set when the change is recorded and the certificates are revoked but the
	// lists could not be published at once: the periodic job publishes them.
	PublicationPending error
}

// declarantLifecycle applies a suspension or a cancellation requested by the
// WRP.
func (h *UIHandler) declarantLifecycle(user *model.User, wrpID, action string) (*LifecycleResult, *DeclarantError) {
	if !auth.IsDeclarant(user) || !auth.CanAccessWRP(user, wrpID) {
		return nil, errText(http.StatusForbidden, "access_denied", i18n.M("server.declarant.lifecycle_forbidden"))
	}

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		return nil, errText(http.StatusNotFound, "unknown_organisation", i18n.M("server.error.wrp_not_found"))
	}

	var allowed bool
	var reason, statusAfter string
	switch action {
	case lifecycleSuspend:
		allowed = model.WRPStatusAllowsSelfSuspension(wrp.Status)
		reason = "Suspension requested by the WRP (art. 9(3))"
		statusAfter = model.WRPStatusSuspended
	case lifecycleCancel:
		allowed = model.WRPStatusAllowsSelfCancellation(wrp.Status)
		reason = "Cancellation requested by the WRP (art. 9(3))"
		statusAfter = model.WRPStatusCancelled
	default:
		return nil, errText(http.StatusBadRequest, "unknown_action", i18n.M("server.error.unknown_action"))
	}
	if !allowed {
		return nil, errPage(http.StatusConflict, "incompatible_status", i18n.M("server.declarant.action_unavailable_title"), i18n.M("server.declarant.action_unavailable"), i18n.M("server.declarant.org_status_detail", wrp.Identifier, wrp.Status))
	}

	res := &LifecycleResult{WRP: wrp, StatusBefore: wrp.Status, StatusAfter: statusAfter}
	for _, c := range wrp.Certificates {
		if c.Status == "VALID" {
			res.ValidCertificates++
		}
	}

	if err := h.applyLifecycleAction(wrp, lifecycleRequest{
		Action: action, Reason: reason, Origin: originOrganisation, Actor: user,
	}); errors.Is(err, issuance.ErrPublicationPending) {
		res.PublicationPending = err
	} else if err != nil {
		if errors.Is(err, errLifecycleTransition) {
			// Another request changed the status between the check and the change.
			return nil, errPage(http.StatusConflict, "incompatible_status", i18n.M("server.declarant.action_unavailable_title"), i18n.M("server.declarant.action_unavailable"), i18n.M("server.declarant.org_status_detail", wrp.Identifier, wrp.Status))
		}
		logInternalError("lifecycle action by the organisation", err)
		return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.error.lifecycle_error"))
	}
	res.StatusAfter = wrp.Status
	return res, nil
}

// ---------------------------------------------------------------------------
// Abandoning a request by its author
// ---------------------------------------------------------------------------

// abandonDeclarantRequest abandons a request on behalf of its author.
func (h *UIHandler) abandonDeclarantRequest(r *http.Request, user *model.User, reqID string) (*model.Request, *DeclarantError) {
	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil || !auth.CanAccessRequest(user, req) {
		return nil, errText(http.StatusNotFound, "unknown_request", i18n.M("server.error.not_found"))
	}
	// Only the author abandons through this route. Staff close a request from
	// the operator area, with a reason, a notice to the declarant and the
	// separation of duties.
	if auth.IsStaff(user) || req.SubmittedBy != user.Username {
		return nil, errText(http.StatusForbidden, "access_denied", i18n.M("server.declarant.abandon_forbidden"))
	}
	if !declarantMayAbandon(req) {
		return nil, errText(http.StatusConflict, "incompatible_status", i18n.M("server.error.abandon_status", req.Status))
	}
	// The status is checked again on the locked request: a decision taken meanwhile wins.
	closed, _, err := h.abandonRequest(r, reqID, user, declarantMayAbandon, "Request abandoned by the declarant", "")
	if err != nil {
		if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
			status := req.Status
			if fresh, gerr := h.repo.GetRequest(reqID); gerr == nil && fresh != nil {
				status = fresh.Status
			}
			return nil, errText(http.StatusConflict, "incompatible_status", i18n.M("server.error.abandon_status", status))
		}
		logInternalError("abandoning a request", err)
		return nil, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.error.abandon_error"))
	}
	h.discardMandateFile(closed)
	return closed, nil
}

// ---------------------------------------------------------------------------
// Identifier check (GET /api/v1/ui/identifier-check)
// ---------------------------------------------------------------------------

var reSIRENOrNTR = regexp.MustCompile(`^(?i)(?:FR)?(\d{9})$`)

// checkIdentifier checks the format, the Luhn key, the existence of the
// WRP and the presence of an open identity request. It tells the caller no more
// than the public register does (whether the organisation is registered and its
// status): an open request is reported only when the caller filed it or belongs
// to the organisation it concerns, never another organisation's pending
// application. It returns an error when the requests of the organisation cannot all be read:
// the answer would say "no open request" on what could be read.
func (h *UIHandler) checkIdentifier(user *model.User, country, idType, rawVal string) (IdentifierCheckResponse, error) {
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		country = "FR"
	}
	idType = strings.ToUpper(strings.TrimSpace(idType))

	res := IdentifierCheckResponse{
		ValidFormat:    false,
		LuhnOK:         false,
		Exists:         false,
		Status:         "",
		PendingRequest: false,
	}

	cleanVal := strings.ReplaceAll(strings.TrimSpace(rawVal), " ", "")
	upperVal := strings.ToUpper(cleanVal)

	// A missing or unknown type is not a valid identifier: nothing is looked up.
	if !IsIdentifierType(idType) {
		return res, nil
	}

	if strings.HasPrefix(upperVal, fmt.Sprintf("%s-%s-", country, idType)) ||
		strings.HasPrefix(upperVal, "FR-SIREN-") ||
		strings.HasPrefix(upperVal, "FR-NTR-") {
		return res, nil
	}

	var readErr error
	state := func(identifier string) {
		if wrp, err := h.repo.GetWRP(identifier); err == nil && wrp != nil {
			res.Exists = true
			res.Status = wrp.Status
		}
		reqs, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: identifier})
		if err != nil {
			readErr = err
			return
		}
		for _, req := range reqs {
			if req.IsOpenIdentityRequest() && auth.CanAccessRequest(user, req) {
				res.PendingRequest = true
				break
			}
		}
	}

	if country == "FR" && (idType == "SIREN" || idType == "NTR") {
		matches := reSIRENOrNTR.FindStringSubmatch(cleanVal)
		if len(matches) == 2 {
			res.ValidFormat = true
			digits := matches[1]
			res.LuhnOK = validator.VerifyLuhn(digits)
			if res.LuhnOK {
				state(fmt.Sprintf("FR-%s-%s", idType, digits))
			}
		}
	} else if cleanVal != "" {
		res.ValidFormat = true
		res.LuhnOK = true
		state(fmt.Sprintf("%s-%s-%s", country, idType, cleanVal))
	}
	return res, readErr
}

// ---------------------------------------------------------------------------
// Default identifiers of a service and of an intended use
// ---------------------------------------------------------------------------

// Identifiers derived from a name must satisfy the validator's local identifier
// rule (an ASCII letter or digit, then letters, digits and ".", "_", ":", "-",
// 64 characters at most). The slug is made of lower-case ASCII letters and
// digits separated by single underscores (the separator of the identifiers
// already registered), and is short enough to take a prefix and a suffix.
const maxSlugLength = 48

// asciiFolds maps the Latin letters with a diacritic, and the few that have no
// decomposition, to their ASCII spelling.
var asciiFolds = func() map[rune]string {
	m := map[rune]string{'æ': "ae", 'œ': "oe", 'ß': "ss", 'þ': "th"}
	for _, group := range []string{
		"aàáâãäåāăą", "cçćĉċč", "dďđð", "eèéêëēĕėęě", "gĝğġģ", "hĥħ", "iìíîïĩīĭįı", "jĵ", "kķ",
		"lĺļľŀł", "nñńņňŉ", "oòóôõöøōŏő", "rŕŗř", "sśŝşš", "tţťŧ", "uùúûüũūŭůűų", "wŵ", "yýÿŷ", "zźżž",
	} {
		letters := []rune(group)
		for _, r := range letters[1:] {
			m[r] = string(letters[0])
		}
	}
	return m
}()

// asciiSlug turns a name into lower-case ASCII words joined by "_": common Latin
// accents are transliterated, every other character (apostrophes, "&", Greek or
// other scripts, punctuation) separates words or disappears, and separators
// collapse. The result is empty when the name holds no Latin letter or digit.
func asciiSlug(name string) string {
	var b strings.Builder
	pendingSep := false
	for _, r := range strings.ToLower(name) {
		var piece string
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			piece = string(r)
		default:
			piece = asciiFolds[r]
		}
		if piece == "" {
			pendingSep = b.Len() > 0
			continue
		}
		if pendingSep {
			b.WriteByte('_')
			pendingSep = false
		}
		b.WriteString(piece)
	}
	slug := b.String()
	if len(slug) > maxSlugLength {
		slug = strings.TrimRight(slug[:maxSlugLength], "_")
	}
	return slug
}

// identifierSlug is the slug the default identifiers are built from: the
// service name; when it holds nothing a Latin alphabet can spell (a Greek name),
// the legal name; otherwise a short digest of the name, so that the same name
// always gives the same identifier and no identifier is empty.
func identifierSlug(serviceName, legalName string) string {
	if slug := asciiSlug(serviceName); slug != "" {
		return slug
	}
	if slug := asciiSlug(legalName); slug != "" {
		return slug
	}
	name := strings.TrimSpace(serviceName)
	if name == "" {
		name = strings.TrimSpace(legalName)
	}
	sum := sha256.Sum256([]byte(name))
	return "x" + hex.EncodeToString(sum[:4])
}

// defaultServiceID is "srv-<slug>". The identifier of a service of the
// organisation that has the same name is reused (the filing then updates that
// service); an identifier already taken by a service with another name is
// avoided with a numeric suffix.
func defaultServiceID(existing *model.WalletRelyingParty, slug, serviceName string) string {
	base := "srv-" + slug
	if existing == nil {
		return base
	}
	for n := 1; n < 1000; n++ {
		id := base
		if n > 1 {
			id = fmt.Sprintf("%s_%d", base, n)
		}
		taken := false
		for _, srv := range existing.Services {
			if srv.ServiceIdentifier != id {
				continue
			}
			taken = !strings.EqualFold(strings.TrimSpace(srv.ServiceTradeName), strings.TrimSpace(serviceName)) || strings.TrimSpace(serviceName) == ""
		}
		if !taken {
			return id
		}
	}
	return base + "_" + auth.GenerateRandomHex(4)
}

// defaultIntendedUseID is "iuse-<slug>-01". An identifier is unique within the
// organisation: one that a use of another service already holds is skipped
// (-02, -03…); the use of the same service keeps its identifier, which is how a
// filing replaces it.
func defaultIntendedUseID(existing *model.WalletRelyingParty, serviceID, slug string) string {
	for n := 1; n < 100; n++ {
		id := fmt.Sprintf("iuse-%s-%02d", slug, n)
		taken := false
		if existing != nil {
			for _, srv := range existing.Services {
				if srv.ServiceIdentifier == serviceID {
					continue
				}
				for _, u := range srv.IntendedUses {
					taken = taken || u.IntendedUseID == id
				}
			}
		}
		if !taken {
			return id
		}
	}
	return fmt.Sprintf("iuse-%s-%s", slug, auth.GenerateRandomHex(4))
}

// errAttachmentNotSaved marks the failure to store the file that comes with a request.
var errAttachmentNotSaved = errors.New("the file of the request could not be stored")

// discardInFlightChange refuses a change that was stored to be applied at once and then could not
// go on (it could not be held for review): left as it was, it would stay "in flight" and count
// against the declarant's bounds for ever.
func (h *UIHandler) discardInFlightChange(req *model.Request) {
	req.Status = model.ReqStatusAutoRejected
	req.History = append(req.History, model.RequestHistoryEntry{
		At: time.Now().UTC(), By: "system", From: model.ReqStatusUnderReview, To: model.ReqStatusAutoRejected,
		Comment: "The change could not be kept for review",
	})
	if err := h.repo.SaveRequest(req); err != nil {
		logInternalError("discarding a change that could not be held", err)
	}
}

// dropUnappliedChange removes a change that was stored to be applied at once and could not be, for a
// cause that is not the declarant's: it is not kept as a refused submission. The audit log keeps
// that it was not applied.
func (h *UIHandler) dropUnappliedChange(req *model.Request, cause error) {
	if err := h.repo.DeleteRequest(req.RequestID); err != nil {
		logInternalError("dropping a change that could not be applied", err)
	}
	repository.TryAudit(h.repo, &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      "system",
		Role:       "system",
		Action:     "REQUEST_NOT_APPLIED",
		TargetType: "WRP",
		TargetID:   req.WRPIdentifier,
		Result:     "FAILURE",
		Details: map[string]string{
			"error":     cause.Error(),
			"requestId": req.RequestID,
			"account":   req.SubmittedBy,
		},
	})
}

// holdForReview keeps a change that could not be applied without review as a request waiting for an
// operator (workflow.HoldForReview). It reports false, with nothing changed, when the organisation
// already has a held request or the account the largest number of held changes: the caller then
// refuses the change.
func (h *UIHandler) holdForReview(req *model.Request, user *model.User, cause error) (bool, *DeclarantError) {
	return h.holdForReviewWithFile(req, user, cause, "", nil)
}

// holdForReviewWithFile is holdForReview for a change that comes with a file: the request and its
// file are stored together, under the locks of the account and of the organisation that make the
// two bounds hold when changes are filed at the same moment; when the file cannot be stored the
// request is not kept and the declarant is told.
func (h *UIHandler) holdForReviewWithFile(req *model.Request, user *model.User, cause error, fileName string, data []byte) (bool, *DeclarantError) {
	keepFile := len(data) > 0 && fileName != ""
	if keepFile {
		if err := writeMandateFile(h.repo, req.RequestID, data); err != nil {
			logInternalError("holding a request for review: storing its file", err)
			return false, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.attachment_error"))
		}
	}
	respDays := h.policyCfg.ResponseDays
	err := repository.SaveHeldRequestWithinLimits(context.Background(), h.repo, req, isHeldRequest,
		func(r *model.Request) { workflow.HoldForReview(r, cause.Error(), time.Now().UTC(), respDays) },
		func(tx repository.Repository) error {
			if !keepFile {
				return nil
			}
			if err := tx.SaveAttachment(mandateAttachment(req.RequestID, fileName, data)); err != nil {
				return fmt.Errorf("%w: %v", errAttachmentNotSaved, err)
			}
			return nil
		})
	if err != nil && keepFile {
		removeMandateFile(h.repo, req.RequestID)
	}
	switch {
	case errors.Is(err, repository.ErrHeldRequestExists), errors.Is(err, repository.ErrTooManyHeldRequests):
		return false, nil
	case errors.Is(err, errAttachmentNotSaved):
		logInternalError("holding a request for review: storing its file", err)
		return false, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.attachment_error"))
	case err != nil:
		logInternalError("holding a request for review: saving it", err)
		return false, errText(http.StatusInternalServerError, "internal_error", i18n.M("server.declarant.saving_applied_error"))
	}
	repository.TryAudit(h.repo, &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      "system",
		Role:       "system",
		Action:     "REQUEST_HELD_FOR_REVIEW",
		TargetType: "REQUEST",
		TargetID:   req.RequestID,
		RequestID:  req.RequestID,
		Result:     "SUCCESS",
		Details:    map[string]string{"reason": cause.Error(), "wrp_id": req.WRPIdentifier, "submittedBy": user.Username},
	})
	return true, nil
}

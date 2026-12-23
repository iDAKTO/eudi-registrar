// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"
)

// DiffResult holds the classification of changes between registered and proposed WRP.
type DiffResult struct {
	HasIdentityDiff     bool
	HasTransparencyDiff bool
	IdentityFields      []string
	TransparencyFields  []string
}

// ClassifyDiff compares registered WRP and proposed WRP to identify changes in
// the Identity & Rights block (Annex I points 1-6, 11-16) and Transparency block (points 7-10).
func ClassifyDiff(registered *model.WalletRelyingParty, proposed *model.WalletRelyingParty) DiffResult {
	var res DiffResult
	if registered == nil {
		res.HasIdentityDiff = true
		res.HasTransparencyDiff = true
		res.IdentityFields = append(res.IdentityFields, "CREATE_NEW_WRP")
		return res
	}
	if proposed == nil {
		return res
	}

	// 1. Identity and Rights block (Annex I points 1-6 & 11-16)
	// Points 1 & 2: Names
	if registered.LegalName != proposed.LegalName {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "legalName")
	}
	if registered.TradeName != proposed.TradeName {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "tradeName")
	}
	// Point 3 & 6: Identifiers & Country
	if registered.Country != proposed.Country {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "country")
	}
	if !reflect.DeepEqual(registered.Identifiers, proposed.Identifiers) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "identifiers")
	}
	// Point 4: Postal Address (never public, but part of identity block)
	if !reflect.DeepEqual(registered.PostalAddress, proposed.PostalAddress) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "postalAddress")
	}
	// Point 5: WRP URL
	if registered.URL != proposed.URL {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "url")
	}
	// Point 11: Public Sector Body
	if registered.IsPSB != proposed.IsPSB {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "isPSB")
	}
	// Representative (art. 6(3)(b)) & No other national registration (art. 6(3)(d))
	if !reflect.DeepEqual(registered.LegalRepresentative, proposed.LegalRepresentative) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "legalRepresentative")
	}
	if registered.NoOtherNationalRegistration != proposed.NoOtherNationalRegistration {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "noOtherNationalRegistration")
	}
	// Intermediary links (Annex I points 14-16)
	if registered.IsIntermediary != proposed.IsIntermediary {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "isIntermediary")
	}
	if !reflect.DeepEqual(registered.UsesIntermediaries, proposed.UsesIntermediaries) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "usesIntermediaries")
	}

	// A service identifier declared twice hides a service from the comparison below: such a
	// record is never applied without review.
	if hasDuplicateServiceIdentifiers(registered) || hasDuplicateServiceIdentifiers(proposed) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "duplicateServiceIdentifier")
	}

	// Compare Services
	regSrvMap := make(map[string]model.WalletRelyingPartyService)
	for _, s := range registered.Services {
		regSrvMap[s.ServiceIdentifier] = s
	}
	propSrvMap := make(map[string]model.WalletRelyingPartyService)
	for _, s := range proposed.Services {
		propSrvMap[s.ServiceIdentifier] = s
	}

	// Service additions/deletions belong to transparency if services only request data,
	// but changes to Entitlements, Intermediary links, or DNSNames belong to Identity.
	for sID, propS := range propSrvMap {
		regS, exists := regSrvMap[sID]
		if !exists {
			// New service: check if it carries special entitlements
			res.HasTransparencyDiff = true
			res.TransparencyFields = append(res.TransparencyFields, fmt.Sprintf("service[%s].added", sID))
			if serviceCarriesIdentityAttributes(propS) {
				res.HasIdentityDiff = true
				res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].entitlements", sID))
			}
			continue
		}

		// Existing service: compare identity fields
		if !reflect.DeepEqual(regS.Entitlements, propS.Entitlements) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].entitlements", sID))
		}
		if !reflect.DeepEqual(regS.SubEntitlements, propS.SubEntitlements) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].subEntitlements", sID))
		}
		if !reflect.DeepEqual(regS.DNSNames, propS.DNSNames) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].dnsNames", sID))
		}
		if !reflect.DeepEqual(regS.ServedWRPServices, propS.ServedWRPServices) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].servedWRPServices", sID))
		}

		// Existing service: compare transparency fields (Annex I points 7-10)
		if serviceStatus(regS) != serviceStatus(propS) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].status", sID))
		}
		if regS.ServiceTradeName != propS.ServiceTradeName {
			res.HasTransparencyDiff = true
			res.TransparencyFields = append(res.TransparencyFields, fmt.Sprintf("service[%s].serviceTradeName", sID))
		}
		if !reflect.DeepEqual(regS.ServiceDescription, propS.ServiceDescription) {
			res.HasTransparencyDiff = true
			res.TransparencyFields = append(res.TransparencyFields, fmt.Sprintf("service[%s].srvDescription", sID))
		}
		// The support URI and the contact of a service are certified (subject alternative names
		// of the access certificate): a change is reviewed.
		if regS.SupportURI != propS.SupportURI {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].supportURI", sID))
		}
		if !reflect.DeepEqual(regS.Contact, propS.Contact) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].contact", sID))
		}
		if !reflect.DeepEqual(regS.IntendedUses, propS.IntendedUses) {
			res.HasTransparencyDiff = true
			res.TransparencyFields = append(res.TransparencyFields, fmt.Sprintf("service[%s].intendedUses", sID))
		}
		if !reflect.DeepEqual(regS.ProvidesAttestations, propS.ProvidesAttestations) {
			res.HasIdentityDiff = true
			res.IdentityFields = append(res.IdentityFields, fmt.Sprintf("service[%s].providesAttestations", sID))
		}
	}

	for sID := range regSrvMap {
		if _, exists := propSrvMap[sID]; !exists {
			res.HasTransparencyDiff = true
			res.TransparencyFields = append(res.TransparencyFields, fmt.Sprintf("service[%s].removed", sID))
		}
	}

	// General contacts & DPA (Annex I point 7). The contact goes to the subject alternative names
	// of the access certificate, so a change is reviewed like the other certified fields.
	if !reflect.DeepEqual(registered.Contact, proposed.Contact) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "contact")
	}
	if !reflect.DeepEqual(registered.SupervisoryAuthority, proposed.SupervisoryAuthority) {
		res.HasIdentityDiff = true
		res.IdentityFields = append(res.IdentityFields, "supervisoryAuthority")
	}

	return res
}

// normaliseDNSNames returns a copy of the organisation whose services carry normalised domain
// names, and a blocking check for each service whose names are not valid. The caller's value is not
// modified.
func normaliseDNSNames(wrp *model.WalletRelyingParty) (*model.WalletRelyingParty, []model.CheckResult) {
	out := *wrp
	out.Services = append([]model.WalletRelyingPartyService(nil), wrp.Services...)
	var checks []model.CheckResult
	for i := range out.Services {
		srv := &out.Services[i]
		if len(srv.DNSNames) == 0 {
			continue
		}
		names, err := validator.ValidateServiceDNSNames(srv.DNSNames)
		if err != nil {
			checks = append(checks, model.CheckResult{
				ID:       "service_dns_names_" + srv.ServiceIdentifier,
				Block:    "identity",
				Title:    fmt.Sprintf("Domain names of service %s (SAN WRPAC)", srv.ServiceTradeName),
				Result:   "FAIL",
				Detail:   err.Error(),
				Blocking: true,
			})
			continue
		}
		srv.DNSNames = names
	}
	return &out, checks
}

// normaliseFreeTexts returns a copy of the organisation whose descriptive texts (service
// descriptions and purposes of intended uses) are on a single line: a text typed on several lines
// is accepted and its line breaks become spaces. The caller's value is not modified.
func normaliseFreeTexts(wrp *model.WalletRelyingParty) *model.WalletRelyingParty {
	out := *wrp
	out.Services = make([]model.WalletRelyingPartyService, len(wrp.Services))
	normaliseAll := func(in []model.LanguageString) []model.LanguageString {
		if in == nil {
			return nil
		}
		res := make([]model.LanguageString, len(in))
		for i, l := range in {
			res[i] = model.LanguageString{Lang: l.Lang, Value: model.NormalizeFreeText(l.Value)}
		}
		return res
	}
	for i, srv := range wrp.Services {
		srv.ServiceDescription = normaliseAll(srv.ServiceDescription)
		uses := make([]model.IntendedUse, len(srv.IntendedUses))
		for j, u := range srv.IntendedUses {
			u.Purpose = normaliseAll(u.Purpose)
			uses[j] = u
		}
		if srv.IntendedUses != nil {
			srv.IntendedUses = uses
		}
		out.Services[i] = srv
	}
	return &out
}

// keepCatalogStamps gives back to every intended use the declarant did not touch the catalogue
// version it was registered with. The version is a stamp of the registrar, set when an intended
// use is declared or changed: a new stamp alone is not a change of the declaration, and must not
// turn a request that only touches the identity block into a mixed one.
func keepCatalogStamps(registered, proposed *model.WalletRelyingParty) {
	if registered == nil || proposed == nil {
		return
	}
	if proposed.Services != nil {
		proposed.Services = append(make([]model.WalletRelyingPartyService, 0, len(proposed.Services)), proposed.Services...)
	}
	for i := range proposed.Services {
		var regSrv *model.WalletRelyingPartyService
		for k := range registered.Services {
			if registered.Services[k].ServiceIdentifier == proposed.Services[i].ServiceIdentifier {
				regSrv = &registered.Services[k]
				break
			}
		}
		if regSrv == nil {
			continue
		}
		// The arrays may be shared with the registered record: stamps are written into copies.
		if uses := proposed.Services[i].IntendedUses; uses != nil {
			proposed.Services[i].IntendedUses = append(make([]model.IntendedUse, 0, len(uses)), uses...)
		}
		for j := range proposed.Services[i].IntendedUses {
			use := &proposed.Services[i].IntendedUses[j]
			for k := range regSrv.IntendedUses {
				reg := regSrv.IntendedUses[k]
				if reg.IntendedUseID != use.IntendedUseID || reg.CatalogVersion == use.CatalogVersion {
					continue
				}
				same := *use
				same.CatalogVersion = reg.CatalogVersion
				if reflect.DeepEqual(same, reg) {
					use.CatalogVersion = reg.CatalogVersion
				}
				break
			}
		}
	}
}

// serviceCarriesIdentityAttributes reports whether a service declares anything
// from the identity and rights block: entitlements, sub-entitlements, DNS names,
// support URI and contact (certified in the WRPAC), served services or provided attestations.
func serviceCarriesIdentityAttributes(s model.WalletRelyingPartyService) bool {
	return len(s.Entitlements) > 0 || len(s.SubEntitlements) > 0 || len(s.DNSNames) > 0 ||
		len(s.ServedWRPServices) > 0 || len(s.ProvidesAttestations) > 0 ||
		s.SupportURI != "" || s.Contact != nil
}

// serviceStatus is the status of a service, an empty one meaning active.
func serviceStatus(s model.WalletRelyingPartyService) string {
	if s.Status == "" {
		return "ACTIVE"
	}
	return s.Status
}

func hasDuplicateServiceIdentifiers(wrp *model.WalletRelyingParty) bool {
	seen := make(map[string]bool, len(wrp.Services))
	for _, s := range wrp.Services {
		if seen[s.ServiceIdentifier] {
			return true
		}
		seen[s.ServiceIdentifier] = true
	}
	return false
}

// ProcessSubmission inspects the server-side diff between registered and proposed WRP,
// determining request types automatically (never trusting client declaration).
// SubmissionOption configures optional behavior during request submission.
type SubmissionOption func(*submissionOptions)

type submissionOptions struct {
	catalogValidator validator.CatalogValidator
	registry         Registry
	ctx              context.Context
}

// WithContext bounds the automatic checks (and the calls they make to the catalogue) by the
// context, normally the one of the HTTP request: a declaration whose requester went away stops
// being checked. Without it the checks stop after validator.ValidationTimeout.
func WithContext(ctx context.Context) SubmissionOption {
	return func(o *submissionOptions) {
		o.ctx = ctx
	}
}

func (o *submissionOptions) context() context.Context {
	if o.ctx != nil {
		return o.ctx
	}
	return context.Background()
}

// Registry is the part of the register a submission is checked against: the organisations its
// declared intermediaries must resolve to.
type Registry interface {
	GetWRP(identifier string) (*model.WalletRelyingParty, error)
}

// WithRegistry supplies the register, so that the intermediaries a submission declares are checked
// to exist and to have the intermediary status.
func WithRegistry(reg Registry) SubmissionOption {
	return func(o *submissionOptions) {
		o.registry = reg
	}
}

// WithCatalogValidator supplies an external catalog validator.
func WithCatalogValidator(cv validator.CatalogValidator) SubmissionOption {
	return func(o *submissionOptions) {
		o.catalogValidator = cv
	}
}

// Mixed requests touching both identity and transparency are automatically split into two:
// 1. Transparency request: applied immediately without operator review.
// 2. Identity request: routed to operator review (UNDER_REVIEW).
func ProcessSubmission(
	registered *model.WalletRelyingParty,
	proposed *model.WalletRelyingParty,
	submittedBy string,
	evidence []model.EvidenceEntry,
	idGen func() string,
	opts ...SubmissionOption,
) (appliedReq *model.Request, pendingReq *model.Request, resultingWRP *model.WalletRelyingParty, err error) {
	now := time.Now().UTC()
	due := now.Add(10 * 24 * time.Hour) // standard 10 working days (art. 6(2), REGISTRAR_RESPONSE_DAYS)

	var opt submissionOptions
	for _, fn := range opts {
		fn(&opt)
	}

	// Automated compliance controls (WORKFLOW.md §3), against the TS5 schema embedded in the binary.
	val, err := validator.NewDefaultValidator()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("loading the validator: %w", err)
	}
	if opt.catalogValidator != nil {
		val.SetCatalogValidator(opt.catalogValidator)
	}

	// Domain names are normalised (punycode, lower case, de-duplicated) on a copy, whatever the
	// entry point: they end up in the subject alternative names of the access certificate.
	normalised, dnsChecks := normaliseDNSNames(proposed)
	proposed = normaliseFreeTexts(normalised)

	checks := val.ValidateWRPAgainstContext(opt.context(), registered, proposed)
	checks = append(checks, dnsChecks...)
	keepCatalogStamps(registered, proposed)
	if opt.registry != nil {
		checks = append(checks, validator.CheckDeclaredIntermediaries(proposed, opt.registry.GetWRP)...)
		// An identifier names one legal person: no other organisation of the register may have it.
		if repo, ok := opt.registry.(repository.Repository); ok && identifiersChanged(registered, proposed) {
			checks = append(checks, validator.CheckIdentifiersAvailable(proposed, func(w *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error) {
				return repository.FindOtherWRPsSharingIdentifier(repo, w)
			})...)
		}
	}

	hasBlockingFailure := false
	var failReasons []string
	for _, c := range checks {
		if c.Blocking && c.Result == "FAIL" {
			hasBlockingFailure = true
			failReasons = append(failReasons, fmt.Sprintf("%s (%s)", c.Title, c.Detail))
		}
	}

	if hasBlockingFailure {
		reqType := model.ReqTypeCreate
		baseVer := 0
		baseContent := ""
		if registered != nil {
			diff := ClassifyDiff(registered, proposed)
			if diff.HasIdentityDiff {
				reqType = model.ReqTypeUpdateIdentity
			} else {
				reqType = model.ReqTypeUpdateTransparency
			}
			baseVer = registered.Version
		}

		reasonMsg := fmt.Sprintf("Automatically rejected by the completeness and validity checks: %s", strings.Join(failReasons, " ; "))
		req := &model.Request{
			RequestID:     idGen(),
			Type:          reqType,
			WRPIdentifier: proposed.Identifier,
			Status:        model.ReqStatusAutoRejected,
			SubmittedBy:   submittedBy,
			SubmittedAt:   &now,
			ResponseDueAt: &due,
			BaseVersion:   baseVer,
			BaseContent:   baseContent,
			Proposed:      *proposed,
			Evidence:      evidence,
			Checks:        checks,
			CreatedAt:     now,
			UpdatedAt:     now,
			Decision: &model.Decision{
				DecidedAt: now,
				DecidedBy: "system",
				Outcome:   "REJECTED",
				Reason:    reasonMsg,
			},
			History: []model.RequestHistoryEntry{
				{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Request submitted"},
				{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Running automatic completeness and format checks"},
				{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusAutoRejected, Comment: fmt.Sprintf("Blocking checks failed: %s", strings.Join(failReasons, " ; "))},
			},
		}
		return nil, req, nil, nil
	}

	// Case 1: Initial registration
	if registered == nil {
		req := &model.Request{
			RequestID:     idGen(),
			Type:          model.ReqTypeCreate,
			WRPIdentifier: proposed.Identifier,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   submittedBy,
			SubmittedAt:   &now,
			ResponseDueAt: &due,
			BaseVersion:   0,
			Proposed:      *proposed,
			Evidence:      evidence,
			Checks:        checks,
			CreatedAt:     now,
			UpdatedAt:     now,
			History: []model.RequestHistoryEntry{
				{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Initial registration request submitted"},
				{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Running automatic completeness and format checks"},
				{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusUnderReview, Comment: "Automatic checks passed — application sent for operator review"},
			},
		}
		req.InitDomainValidationsWithExisting(nil)
		return nil, req, nil, nil
	}

	diff := ClassifyDiff(registered, proposed)

	// No changes
	if !diff.HasIdentityDiff && !diff.HasTransparencyDiff {
		return nil, nil, registered, nil
	}

	// Case 2: Only Transparency changes
	if !diff.HasIdentityDiff && diff.HasTransparencyDiff {
		// Apply immediately
		newWRP := *registered
		newWRP.Contact = proposed.Contact
		newWRP.SupervisoryAuthority = proposed.SupervisoryAuthority
		newWRP.Services = proposed.Services
		newWRP.UpdatedAt = now
		newWRP.Version = registered.Version + 1

		req := &model.Request{
			RequestID:     idGen(),
			Type:          model.ReqTypeUpdateTransparency,
			WRPIdentifier: registered.Identifier,
			Status:        model.ReqStatusApplied,
			SubmittedBy:   submittedBy,
			SubmittedAt:   &now,
			BaseVersion:   registered.Version,
			BaseContent:   registered.ContentDigest(),
			Proposed:      newWRP,
			Checks:        checks,
			CreatedAt:     now,
			UpdatedAt:     now,
			Decision: &model.Decision{
				DecidedAt: now,
				DecidedBy: "system",
				Outcome:   "ACCEPTED",
				Reason:    "Automatic application of the transparency block (CIR 2025/848 art. 6(3a))",
			},
			History: []model.RequestHistoryEntry{
				{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Transparency request submitted"},
				{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Automatic form checks (Annex I §7-10)"},
				{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusAccepted, Comment: "Checks passed — request accepted"},
				// The entry of the application itself is written when the change is applied
				// (issuance.Service), not before: a change that is held is not applied.
			},
		}
		return req, nil, &newWRP, nil
	}

	// Case 3: Only Identity changes
	identityOnly := func() (*model.Request, *model.Request, *model.WalletRelyingParty, error) {
		req := &model.Request{
			RequestID:     idGen(),
			Type:          model.ReqTypeUpdateIdentity,
			WRPIdentifier: registered.Identifier,
			Status:        model.ReqStatusUnderReview,
			SubmittedBy:   submittedBy,
			SubmittedAt:   &now,
			ResponseDueAt: &due,
			BaseVersion:   registered.Version,
			BaseContent:   registered.ContentDigest(),
			Proposed:      *proposed,
			Evidence:      evidence,
			Checks:        checks,
			CreatedAt:     now,
			UpdatedAt:     now,
			History: []model.RequestHistoryEntry{
				{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Identity change request submitted"},
				{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Running automatic checks"},
				{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusUnderReview, Comment: "Operator check of the identity block and entitlements"},
			},
		}
		req.InitDomainValidationsWithExisting(registered)
		return nil, req, registered, nil
	}
	if diff.HasIdentityDiff && !diff.HasTransparencyDiff {
		return identityOnly()
	}

	// Case 4: Mixed (Both Identity and Transparency) -> SPLIT INTO TWO!
	// 4A: Transparency part applied immediately onto current registered WRP.
	// Nothing from the identity block may reach the register before the operator
	// has decided: the supervisory authority stays as registered, an existing
	// service keeps its registered identity attributes, and a new service that
	// carries any identity attribute is held back entirely.
	intermediateWRP := *registered
	registeredServices := make(map[string]model.WalletRelyingPartyService, len(registered.Services))
	for _, regS := range registered.Services {
		registeredServices[regS.ServiceIdentifier] = regS
	}
	intermediateWRP.Services = make([]model.WalletRelyingPartyService, 0, len(proposed.Services))
	for _, s := range proposed.Services {
		interS := s
		if regS, exists := registeredServices[s.ServiceIdentifier]; exists {
			interS.Entitlements = regS.Entitlements
			interS.SubEntitlements = regS.SubEntitlements
			interS.DNSNames = regS.DNSNames
			interS.ServedWRPServices = regS.ServedWRPServices
			interS.ProvidesAttestations = regS.ProvidesAttestations
			interS.SupportURI = regS.SupportURI
			interS.Contact = regS.Contact
			interS.Status = regS.Status
			// The intended uses of a service that does not hold Service_Provider yet wait for the
			// operator together with the entitlement: until the operator has decided, the use
			// would be published without a certificate.
			if !reflect.DeepEqual(regS.Entitlements, s.Entitlements) && !validator.IsServiceProvider(&regS) {
				interS.IntendedUses = regS.IntendedUses
			}
		} else if serviceCarriesIdentityAttributes(s) {
			continue
		}
		intermediateWRP.Services = append(intermediateWRP.Services, interS)
	}
	// The entitlement rule is run again on the record as it will be after the immediate part,
	// which is not the record that was proposed.
	for _, c := range validator.CheckIntendedUsesEntitlement(&intermediateWRP) {
		if c.Blocking && c.Result == "FAIL" {
			return identityOnly()
		}
	}
	// When the transparency part is empty once the identity block is set aside
	// (typically a new service with entitlements), the whole request is reviewed.
	if split := ClassifyDiff(registered, &intermediateWRP); !split.HasTransparencyDiff && !split.HasIdentityDiff {
		return identityOnly()
	}
	intermediateWRP.Version = registered.Version + 1
	intermediateWRP.UpdatedAt = now

	transparencyReq := &model.Request{
		RequestID:     idGen(),
		Type:          model.ReqTypeUpdateTransparency,
		WRPIdentifier: registered.Identifier,
		Status:        model.ReqStatusApplied,
		SubmittedBy:   submittedBy,
		SubmittedAt:   &now,
		BaseVersion:   registered.Version,
		BaseContent:   registered.ContentDigest(),
		Proposed:      intermediateWRP,
		Checks:        checks,
		CreatedAt:     now,
		UpdatedAt:     now,
		Decision: &model.Decision{
			DecidedAt: now,
			DecidedBy: "system",
			Outcome:   "ACCEPTED",
			Reason:    "Request split: immediate application of the transparency part (art. 6(3a))",
		},
		History: []model.RequestHistoryEntry{
			{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Mixed request submitted"},
			{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Automatic checks"},
			{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusAccepted, Comment: "Transparency part split and validated"},
		},
	}

	// 4B: Identity part sent to operator review. It is filed on the registered record, which is the
	// one that exists whatever becomes of the transparency part: that part may be held for review
	// (daily limit, new use on a service under an operator measure), and then the record the
	// identity part would have been based on is never reached. The record as it will be once the
	// transparency part is applied is accepted as a base too, so that the two parts can be decided
	// in either order.
	identityProposed := *proposed
	identityProposed.Version = registered.Version
	identityProposed.UpdatedAt = now

	identityReq := &model.Request{
		RequestID:             idGen(),
		Type:                  model.ReqTypeUpdateIdentity,
		WRPIdentifier:         registered.Identifier,
		Status:                model.ReqStatusUnderReview,
		SubmittedBy:           submittedBy,
		SubmittedAt:           &now,
		ResponseDueAt:         &due,
		BaseVersion:           registered.Version,
		BaseContent:           registered.ContentDigest(),
		AlternateBaseContents: []string{intermediateWRP.ContentDigest()},
		Proposed:              identityProposed,
		Evidence:              evidence,
		Checks:                checks,
		CreatedAt:             now,
		UpdatedAt:             now,
		History: []model.RequestHistoryEntry{
			{At: now, By: submittedBy, From: model.ReqStatusDraft, To: model.ReqStatusSubmitted, Comment: "Mixed request submitted"},
			{At: now, By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusAutoChecks, Comment: "Automatic checks"},
			{At: now, By: "system", From: model.ReqStatusAutoChecks, To: model.ReqStatusUnderReview, Comment: "Identity part split: operator review required"},
		},
	}

	identityReq.InitDomainValidationsWithExisting(registered)

	return transparencyReq, identityReq, &intermediateWRP, nil
}

// identifiersChanged reports whether the declaration brings identifiers the registered record does
// not have (always true for a creation): only then is the register searched.
func identifiersChanged(registered, proposed *model.WalletRelyingParty) bool {
	if registered == nil {
		return true
	}
	return !reflect.DeepEqual(registered.Identifiers, proposed.Identifiers) || registered.OrganizationIdentifier != proposed.OrganizationIdentifier
}

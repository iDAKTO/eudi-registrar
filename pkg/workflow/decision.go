// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"errors"
	"sort"
	"strings"

	"eudi-registrar/pkg/model"
)

// The preconditions of accepting a registration request are one function, used by the operator
// portal and by the JSON API, so that the two cannot drift apart.

var (
	// ErrNotUnderReview : the request is not awaiting a decision (already decided, or not yet reviewable).
	ErrNotUnderReview = errors.New("the request is not under review")
	// ErrOwnRequest : separation of duties, nobody decides the request they submitted.
	ErrOwnRequest = errors.New("a request cannot be decided by the account that submitted it")
	// ErrVersionConflict : the registered record is newer than the version the request was based on;
	// accepting it would silently revert the newer change.
	ErrVersionConflict = errors.New("the registered record changed since the request was filed")
	// ErrAlreadyRegistered : a creation request for an organisation that has been registered since.
	ErrAlreadyRegistered = errors.New("an organisation is already registered under this identifier")
)

// CriterionMissingError : a criterion of the review grid was not ticked by the reviewer.
type CriterionMissingError struct {
	Criterion string
	// FullGrid is true when the whole identity grid applies (the request changes identity data),
	// false when only the transparency criteria are required.
	FullGrid bool
}

func (e *CriterionMissingError) Error() string {
	return "review criterion not confirmed: " + e.Criterion
}

// DomainsNotValidatedError : declared domain names whose ownership was not validated (DNS TXT
// challenge or operator override).
type DomainsNotValidatedError struct{ Domains []string }

func (e *DomainsNotValidatedError) Error() string {
	return "domain names not validated: " + strings.Join(e.Domains, ", ")
}

// Names of the criteria of the review grid.
const (
	CheckLegalName      = "check_legal_name"
	CheckIdentifiers    = "check_identifiers"
	CheckURL            = "check_url"
	CheckMandate        = "check_mandate"
	CheckEntitlements   = "check_entitlements"
	CheckIntermediary   = "check_intermediary"
	CheckNoOtherReg     = "check_no_other_registration"
	CheckAnnexIIIStatus = "check_annex3_status"
)

// Acceptance is the outcome of CheckAcceptance.
type Acceptance struct {
	// ReviewGrid is the grid to record on the decision.
	ReviewGrid map[string]bool
	// BaseVersionAdjusted is true when the base version of a request filed before the content
	// digest existed was lowered to the registered version (the request was based on a version
	// the register does not hold); the caller stores the request again, under the request lock.
	BaseVersionAdjusted bool
}

// IsAnnexIIIEntitlement reports whether the entitlement is one of those of Annex III of
// Regulation (EU) 2025/848, for which the reviewer must confirm the status of the provider.
func IsAnnexIIIEntitlement(ent string) bool {
	switch strings.TrimSpace(ent) {
	case "PID_Provider", "PUB_EAA_Provider", "PuB_EAA_Provider",
		"Non_Q_EAA_Provider", "PrB_EAA_Provider", "QEAA_Provider",
		"QCert_for_ESeal_Provider", "QCert_for_ESig_Provider",
		"rQSigCDs_Provider", "rQSealCDs_Provider", "ESig_ESeal_Creation_Provider":
		return true
	default:
		return false
	}
}

// CheckAcceptance verifies everything that must hold before a request is accepted, and returns
// the review grid to record. existing is the registered record of the organisation, or nil;
// decidedBy is the account that decides; ticked reports whether the reviewer confirmed a
// criterion. On success the request's domain validations are initialised (and the names already
// registered are marked as such), so a request whose validations were never initialised cannot
// pass for validated.
//
// The checks, in order: the request is under review; the decider is not its submitter; a creation
// does not target an organisation that is registered; the registered version is not newer than
// the base version; every criterion of the grid is confirmed (the identity criteria only when
// the request changes identity data), plus the Annex III status when an Annex III entitlement is
// requested; every declared domain name is validated.
func CheckAcceptance(existing *model.WalletRelyingParty, req *model.Request, decidedBy string, ticked func(criterion string) bool) (*Acceptance, error) {
	if req.Status != model.ReqStatusUnderReview {
		return nil, ErrNotUnderReview
	}
	if req.SubmittedBy != "" && decidedBy != "" && req.SubmittedBy == decidedBy {
		return nil, ErrOwnRequest
	}
	if req.Type == model.ReqTypeCreate && existing != nil {
		return nil, ErrAlreadyRegistered
	}

	out := &Acceptance{ReviewGrid: make(map[string]bool)}

	if existing != nil {
		switch {
		case req.BaseContent != "":
			// The request is current as long as the registered content is the one it was prepared
			// on. Writes that do not change it (a key handed out, a notice delivered, a
			// certificate issued) raise the stored version and leave the request acceptable.
			if !req.BaseIsCurrent(existing) {
				return nil, ErrVersionConflict
			}
		case req.BaseVersion > 0:
			// A request filed before the content digest existed: the version number decides.
			switch {
			case existing.Version > req.BaseVersion:
				return nil, ErrVersionConflict
			case existing.Version < req.BaseVersion:
				req.BaseVersion = existing.Version
				out.BaseVersionAdjusted = true
			}
		}
	}

	// For a transparency change (new intended use on a registered organisation) the identity
	// criteria were audited at the initial registration and are recorded as validated.
	transparencyOnly := req.Type == model.ReqTypeUpdateTransparency
	if !transparencyOnly && existing != nil && !ClassifyDiff(existing, &req.Proposed).HasIdentityDiff {
		transparencyOnly = true
	}
	required := []string{CheckLegalName, CheckIdentifiers, CheckURL, CheckMandate, CheckEntitlements, CheckIntermediary, CheckNoOtherReg}
	if transparencyOnly {
		for _, c := range []string{CheckLegalName, CheckIdentifiers, CheckURL, CheckMandate, CheckNoOtherReg} {
			out.ReviewGrid[c] = true
		}
		required = []string{CheckEntitlements, CheckIntermediary}
	}
	for _, c := range required {
		if !ticked(c) {
			return nil, &CriterionMissingError{Criterion: c, FullGrid: !transparencyOnly}
		}
		out.ReviewGrid[c] = true
	}

	if requestsAnnexIIIEntitlement(req) {
		if !ticked(CheckAnnexIIIStatus) {
			return nil, &CriterionMissingError{Criterion: CheckAnnexIIIStatus, FullGrid: !transparencyOnly}
		}
		out.ReviewGrid[CheckAnnexIIIStatus] = true
	}

	req.InitDomainValidationsWithExisting(existing)
	if ok, unvalidated := req.AllDomainsValidated(); !ok {
		sort.Strings(unvalidated)
		return nil, &DomainsNotValidatedError{Domains: unvalidated}
	}
	return out, nil
}

func requestsAnnexIIIEntitlement(req *model.Request) bool {
	for _, srv := range req.Proposed.Services {
		for _, ent := range srv.Entitlements {
			if IsAnnexIIIEntitlement(ent) {
				return true
			}
		}
	}
	return false
}

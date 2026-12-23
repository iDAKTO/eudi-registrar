// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

var (
	// ErrRebaseBaseUnavailable : the version of the register the request was prepared on cannot be
	// read, so the changes of the request cannot be told from later changes of the register.
	ErrRebaseBaseUnavailable = errors.New("the registered version the request was prepared on is not available")
	// ErrNothingToRebase : the request holds no change of the identity block that the register does
	// not already hold; it cannot be rebased and is to be refused or closed.
	ErrNothingToRebase = errors.New("the request holds no identity change to carry over to the current record")
	// ErrRebaseConflict : a change of the request cannot be carried over to the current record.
	ErrRebaseConflict = errors.New("a change of the request conflicts with the current record")
)

// RebaseInvalidError : the rebased request fails a blocking automatic check.
type RebaseInvalidError struct{ Failures []string }

func (e *RebaseInvalidError) Error() string {
	return "the rebased request fails automatic checks: " + strings.Join(e.Failures, " ; ")
}

var reServiceField = regexp.MustCompile(`^service\[(.*)\]\.([A-Za-z]+)$`)

// Rebase moves a request that is under review onto the record that is registered now. The
// registered content changed after the request was prepared; accepting the request as it stands
// would write its proposed record over the newer one. Rebase keeps the identity changes of the
// request, the ones that differ between base (the record the request was prepared on) and its
// proposed record, applies them to the current record and classifies the result again. What the
// request proposed outside the identity block is not carried over: the register already holds the
// newer state of it.
//
// The request is changed in place (proposed record, base, type, automatic checks, domain
// validations, history); the caller stores it under the request lock.
func Rebase(base, current *model.WalletRelyingParty, req *model.Request, by string, opts ...SubmissionOption) error {
	if req.Status != model.ReqStatusUnderReview {
		return ErrNotUnderReview
	}
	if current == nil || req.Type == model.ReqTypeCreate {
		return ErrNothingToRebase
	}
	if base == nil {
		return ErrRebaseBaseUnavailable
	}

	changes := ClassifyDiff(base, &req.Proposed)
	if !changes.HasIdentityDiff {
		if changes.HasTransparencyDiff {
			return rebaseTransparency(base, current, req, by, changes, opts...)
		}
		return ErrNothingToRebase
	}

	// A field of the identity block that the register changed since the base, and that the request
	// changes to another value, is a conflict: carrying the request's value over would drop the
	// newer one without anyone having decided it.
	registerChanged := fieldSet(ClassifyDiff(base, current).IdentityFields)
	stillDiffers := fieldSet(ClassifyDiff(current, &req.Proposed).IdentityFields)
	for _, field := range changes.IdentityFields {
		if registerChanged[field] && stillDiffers[field] {
			return fmt.Errorf("%w: %s was changed in the register since the request was prepared", ErrRebaseConflict, field)
		}
	}

	// The base is read from the stored record before anything works on it.
	baseVersion, baseDigest := current.Version, current.ContentDigest()
	patched := *current
	patched.Services = append([]model.WalletRelyingPartyService(nil), current.Services...)
	proposed := &req.Proposed
	var carried []string

	for _, field := range changes.IdentityFields {
		m := reServiceField.FindStringSubmatch(field)
		if m == nil {
			if !carryOrganisationField(&patched, proposed, field) {
				return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
			}
			carried = append(carried, field)
			continue
		}
		id, attr := m[1], m[2]
		prop := findServiceByID(proposed, id)
		if prop == nil {
			return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
		}
		cur := findServiceByID(&patched, id)
		if findServiceByID(base, id) == nil {
			// A service the request adds, with its identity attributes: carried whole.
			if cur != nil {
				return fmt.Errorf("%w: service %s was added to the register meanwhile", ErrRebaseConflict, id)
			}
			patched.Services = append(patched.Services, *prop)
			carried = append(carried, field)
			continue
		}
		if cur == nil {
			return fmt.Errorf("%w: service %s is no longer registered", ErrRebaseConflict, id)
		}
		if !carryServiceField(cur, prop, attr) {
			return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
		}
		if attr == "entitlements" {
			// The intended uses the declarant filed with the new entitlements were held back with
			// them (see ProcessSubmission): they follow, when the register does not hold them.
			baseSrv := findServiceByID(base, id)
			for _, u := range prop.IntendedUses {
				if !hasUse(baseSrv, u.IntendedUseID) && !hasUse(cur, u.IntendedUseID) {
					cur.IntendedUses = append(append([]model.IntendedUse(nil), cur.IntendedUses...), u)
				}
			}
		}
		carried = append(carried, field)
	}

	after := ClassifyDiff(current, &patched)
	if !after.HasIdentityDiff {
		return ErrNothingToRebase
	}

	// The automatic checks are run again on the record that would be registered.
	normalised, checks, err := rebaseChecks(current, &patched, opts...)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	previousVersion := req.BaseVersion
	req.Proposed = *normalised
	req.Type = model.ReqTypeUpdateIdentity
	recordBase(req, baseVersion, baseDigest)
	req.Checks = checks
	req.InitDomainValidationsWithExisting(current)
	req.OperatorModified = true
	req.UpdatedAt = now
	req.History = append(req.History, model.RequestHistoryEntry{
		At: now, By: by, From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview,
		Comment: fmt.Sprintf("Request rebased from version %d to version %d of the register; identity changes carried over: %s",
			previousVersion, current.Version, strings.Join(carried, ", ")),
	})
	return nil
}

// recordBase records the registered content a rebased request is prepared on, from the version and
// the digest that were read from the stored record before the rebase worked on it.
func recordBase(req *model.Request, version int, digest string) {
	req.BaseVersion = version
	req.BaseContent = digest
	req.AlternateBaseContents = nil
}

// fieldSet turns a list of field names into a set.
func fieldSet(fields []string) map[string]bool {
	set := make(map[string]bool, len(fields))
	for _, f := range fields {
		set[f] = true
	}
	return set
}

// rebaseChecks runs the automatic checks again on the record a rebased request would register, and
// reports a blocking failure. It returns the record with its domain names normalised and the checks.
func rebaseChecks(current, patched *model.WalletRelyingParty, opts ...SubmissionOption) (*model.WalletRelyingParty, []model.CheckResult, error) {
	var o submissionOptions
	for _, fn := range opts {
		fn(&o)
	}
	val, err := validator.NewDefaultValidator()
	if err != nil {
		return nil, nil, fmt.Errorf("loading the validator: %w", err)
	}
	if o.catalogValidator != nil {
		val.SetCatalogValidator(o.catalogValidator)
	}
	normalised, dnsChecks := normaliseDNSNames(patched)
	checks := val.ValidateWRPAgainstContext(o.context(), current, normalised)
	checks = append(checks, dnsChecks...)
	if o.registry != nil {
		checks = append(checks, validator.CheckDeclaredIntermediaries(normalised, o.registry.GetWRP)...)
	}
	var failures []string
	for _, c := range checks {
		if c.Blocking && c.Result == "FAIL" {
			failures = append(failures, fmt.Sprintf("%s (%s)", c.Title, c.Detail))
		}
	}
	if len(failures) > 0 {
		return nil, nil, &RebaseInvalidError{Failures: failures}
	}
	return normalised, checks, nil
}

// rebaseTransparency brings a request that changes the transparency block only (typically a change
// held for review that went stale) onto the current record: the intended uses and descriptions it
// adds, changes or removes are applied to the current record. A change the register made to the
// same thing since the base is a conflict, which the operator sees.
func rebaseTransparency(base, current *model.WalletRelyingParty, req *model.Request, by string, changes DiffResult, opts ...SubmissionOption) error {
	// The base is read from the stored record before anything works on it.
	baseVersion, baseDigest := current.Version, current.ContentDigest()
	patched := *current
	patched.Services = make([]model.WalletRelyingPartyService, len(current.Services))
	copy(patched.Services, current.Services)
	proposed := &req.Proposed
	var carried []string

	for _, field := range changes.TransparencyFields {
		m := reServiceField.FindStringSubmatch(field)
		if m == nil {
			return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
		}
		id, attr := m[1], m[2]
		baseSrv, propSrv, curSrv := findServiceByID(base, id), findServiceByID(proposed, id), findServiceByID(&patched, id)
		switch attr {
		case "added":
			if propSrv == nil {
				return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
			}
			if curSrv != nil {
				if !reflect.DeepEqual(*curSrv, *propSrv) {
					return fmt.Errorf("%w: service %s was added to the register meanwhile", ErrRebaseConflict, id)
				}
				continue
			}
			patched.Services = append(patched.Services, *propSrv)
		case "removed":
			if curSrv == nil {
				continue
			}
			if baseSrv == nil || !reflect.DeepEqual(*curSrv, *baseSrv) {
				return fmt.Errorf("%w: service %s was changed in the register since the request was prepared", ErrRebaseConflict, id)
			}
			kept := patched.Services[:0:0]
			for _, s := range patched.Services {
				if s.ServiceIdentifier != id {
					kept = append(kept, s)
				}
			}
			patched.Services = kept
		case "serviceTradeName", "srvDescription", "intendedUses":
			if baseSrv == nil || propSrv == nil || curSrv == nil {
				return fmt.Errorf("%w: service %s is no longer registered", ErrRebaseConflict, id)
			}
			svc := *curSrv
			if err := carryTransparencyField(&svc, baseSrv, propSrv, attr); err != nil {
				return fmt.Errorf("%w: service %s: %v", ErrRebaseConflict, id, err)
			}
			for i := range patched.Services {
				if patched.Services[i].ServiceIdentifier == id {
					patched.Services[i] = svc
				}
			}
		default:
			return fmt.Errorf("%w: %s", ErrRebaseConflict, field)
		}
		carried = append(carried, field)
	}

	if after := ClassifyDiff(current, &patched); !after.HasTransparencyDiff && !after.HasIdentityDiff {
		return ErrNothingToRebase
	} else if after.HasIdentityDiff {
		return fmt.Errorf("%w: the change reaches the identity block of the current record", ErrRebaseConflict)
	}

	normalised, checks, err := rebaseChecks(current, &patched, opts...)
	if err != nil {
		return err
	}
	// The record of a transparency request is the current one with the change applied.
	now := time.Now().UTC()
	previousVersion := req.BaseVersion
	for _, c := range req.Checks {
		if c.ID == "held_for_review" {
			checks = append(checks, c)
		}
	}
	req.Proposed = *normalised
	recordBase(req, baseVersion, baseDigest)
	req.Checks = checks
	req.InitDomainValidationsWithExisting(current)
	req.OperatorModified = true
	req.UpdatedAt = now
	req.History = append(req.History, model.RequestHistoryEntry{
		At: now, By: by, From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview,
		Comment: fmt.Sprintf("Request rebased from version %d to version %d of the register; changes carried over: %s",
			previousVersion, current.Version, strings.Join(carried, ", ")),
	})
	return nil
}

// carryTransparencyField carries one transparency attribute of a service from the proposed service
// to the current one, as a three-way merge with the base: a value that the register changed since
// the base and that differs from the proposed one is a conflict.
func carryTransparencyField(cur, base, prop *model.WalletRelyingPartyService, attr string) error {
	switch attr {
	case "serviceTradeName":
		if cur.ServiceTradeName != base.ServiceTradeName && cur.ServiceTradeName != prop.ServiceTradeName {
			return errors.New("the trade name was changed in the register meanwhile")
		}
		cur.ServiceTradeName = prop.ServiceTradeName
	case "srvDescription":
		if !reflect.DeepEqual(cur.ServiceDescription, base.ServiceDescription) && !reflect.DeepEqual(cur.ServiceDescription, prop.ServiceDescription) {
			return errors.New("the description was changed in the register meanwhile")
		}
		cur.ServiceDescription = prop.ServiceDescription
	case "intendedUses":
		uses, err := mergeIntendedUses(cur.IntendedUses, base.IntendedUses, prop.IntendedUses)
		if err != nil {
			return err
		}
		cur.IntendedUses = uses
	}
	return nil
}

// mergeIntendedUses applies to the current intended uses what the request does to the base ones: it
// adds the uses the request adds, removes those it removes and replaces those it changes, by
// identifier. A use that the register changed since the base is a conflict unless it already has the
// value the request gives it.
func mergeIntendedUses(cur, base, prop []model.IntendedUse) ([]model.IntendedUse, error) {
	index := func(uses []model.IntendedUse) map[string]model.IntendedUse {
		m := make(map[string]model.IntendedUse, len(uses))
		for _, u := range uses {
			m[u.IntendedUseID] = u
		}
		return m
	}
	baseM, propM, curM := index(base), index(prop), index(cur)
	out := append([]model.IntendedUse(nil), cur...)
	replace := func(u model.IntendedUse) {
		for i := range out {
			if out[i].IntendedUseID == u.IntendedUseID {
				out[i] = u
			}
		}
	}
	for _, p := range prop {
		b, inBase := baseM[p.IntendedUseID]
		c, inCur := curM[p.IntendedUseID]
		switch {
		case !inBase:
			if inCur {
				if !reflect.DeepEqual(c, p) {
					return nil, fmt.Errorf("the intended use %q was added to the register meanwhile", p.IntendedUseID)
				}
				continue
			}
			out = append(out, p)
		case !reflect.DeepEqual(b, p):
			switch {
			case !inCur:
				return nil, fmt.Errorf("the intended use %q was removed from the register meanwhile", p.IntendedUseID)
			case reflect.DeepEqual(c, p):
			case reflect.DeepEqual(c, b):
				replace(p)
			default:
				return nil, fmt.Errorf("the intended use %q was changed in the register meanwhile", p.IntendedUseID)
			}
		}
	}
	for _, b := range base {
		if _, kept := propM[b.IntendedUseID]; kept {
			continue
		}
		c, inCur := curM[b.IntendedUseID]
		if !inCur {
			continue
		}
		if !reflect.DeepEqual(c, b) {
			return nil, fmt.Errorf("the intended use %q was changed in the register meanwhile", b.IntendedUseID)
		}
		kept := out[:0:0]
		for _, u := range out {
			if u.IntendedUseID != b.IntendedUseID {
				kept = append(kept, u)
			}
		}
		out = kept
	}
	return out, nil
}

// carryOrganisationField copies one identity field of the organisation from the proposed record to
// the patched one. It reports false for a field it does not know.
func carryOrganisationField(dst, src *model.WalletRelyingParty, field string) bool {
	switch field {
	case "legalName":
		dst.LegalName = src.LegalName
	case "tradeName":
		dst.TradeName = src.TradeName
	case "country":
		dst.Country = src.Country
	case "identifiers":
		dst.Identifiers = src.Identifiers
	case "postalAddress":
		dst.PostalAddress = src.PostalAddress
	case "url":
		dst.URL = src.URL
	case "isPSB":
		dst.IsPSB = src.IsPSB
	case "legalRepresentative":
		dst.LegalRepresentative = src.LegalRepresentative
	case "noOtherNationalRegistration":
		dst.NoOtherNationalRegistration = src.NoOtherNationalRegistration
	case "isIntermediary":
		dst.IsIntermediary = src.IsIntermediary
	case "usesIntermediaries":
		dst.UsesIntermediaries = src.UsesIntermediaries
	case "contact":
		dst.Contact = src.Contact
	case "supervisoryAuthority":
		dst.SupervisoryAuthority = src.SupervisoryAuthority
	default:
		return false
	}
	return true
}

// carryServiceField copies one identity attribute of a service.
func carryServiceField(dst, src *model.WalletRelyingPartyService, attr string) bool {
	switch attr {
	case "entitlements":
		dst.Entitlements = src.Entitlements
	case "subEntitlements":
		dst.SubEntitlements = src.SubEntitlements
	case "dnsNames":
		dst.DNSNames = src.DNSNames
	case "servedWRPServices":
		dst.ServedWRPServices = src.ServedWRPServices
	case "supportURI":
		dst.SupportURI = src.SupportURI
	case "contact":
		dst.Contact = src.Contact
	case "providesAttestations":
		dst.ProvidesAttestations = src.ProvidesAttestations
	case "status":
		dst.Status = src.Status
	default:
		return false
	}
	return true
}

func findServiceByID(wrp *model.WalletRelyingParty, id string) *model.WalletRelyingPartyService {
	for i := range wrp.Services {
		if wrp.Services[i].ServiceIdentifier == id {
			return &wrp.Services[i]
		}
	}
	return nil
}

func hasUse(srv *model.WalletRelyingPartyService, id string) bool {
	if srv == nil {
		return false
	}
	for _, u := range srv.IntendedUses {
		if u.IntendedUseID == id {
			return true
		}
	}
	return false
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

var (
	// ErrStaleRequest is returned when the registered content is no longer the one a request was
	// prepared on: accepting it would silently undo a later change, so it has to be reviewed again
	// (rebased). It is a conflict (errors.Is(err, repository.ErrConflict)).
	ErrStaleRequest = fmt.Errorf("%w: the request was prepared on registered content that has changed since", repository.ErrConflict)
	// ErrRequestChanged is returned when the stored request was modified while it was being
	// accepted: what the deciding account saw is not what is stored.
	ErrRequestChanged = fmt.Errorf("%w: the request was modified while it was being applied", repository.ErrConflict)
	// ErrWriteConflict is returned when a write lost against a concurrent write of the same
	// organisation more than once in a row. The change itself is not at fault: it can be tried
	// again or held for review.
	ErrWriteConflict = fmt.Errorf("%w: the organisation was written by another change while this one was applied", repository.ErrConflict)
	// ErrRenewalNeedsAccessCertificate is returned by the renewal of an organisation whose registration
	// certificates are due while it has no access certificate that can sign them (none is valid, or
	// its subject does not name the organisation): nothing was renewed, and the renewal does not
	// count the organisation as renewed.
	ErrRenewalNeedsAccessCertificate = errors.New("registration certificates are due but the organisation has no usable access certificate")
	// ErrAccessCertificateNamesAnotherOrganisation is returned when a change that nobody reviewed needs a
	// registration certificate and the access certificate of the organisation names it by another
	// organisation identifier than the record gives it: the certificate cannot be signed under that
	// access certificate, and a new access certificate is issued only for a change that an operator
	// accepted.
	ErrAccessCertificateNamesAnotherOrganisation = errors.New("the access certificate of this organisation does not name it by the identifier of its record: no registration certificate can be signed under it")
	// ErrCertificateOnHold is returned when a change would issue an access certificate in place of
	// one that an operator revoked: an operator lifts the measure first.
	ErrCertificateOnHold = errors.New("an operator revoked the access certificate of this organisation: an operator must lift the measure before a new one is issued")
)

// applyAttempts is the number of times an application that lost a write against a concurrent write
// of the same organisation is started again. Each attempt reads the registered state again.
const applyAttempts = 3

// renewalWindow is how long before its expiry a registration certificate is replaced by the periodic
// job (docs/WORKFLOW.md §8).
const renewalWindow = 30 * 24 * time.Hour

// writeConflict marks an error that comes from a write that lost against a concurrent one, so that
// the application can be started again.
type writeConflict struct{ err error }

func (e *writeConflict) Error() string { return e.err.Error() }
func (e *writeConflict) Unwrap() error { return e.err }

// applyInput is one application of a state to the register: an accepted request, or the
// registrar's own maintenance of the certificates of an organisation (req is nil).
type applyInput struct {
	req      *model.Request
	proposed model.WalletRelyingParty
	actor    string
	role     string
	action   string
	// auto is true for a change applied without review: it is counted against the daily limit.
	auto bool
	// renewBefore: an active registration certificate that expires before is replaced.
	renewBefore time.Time
	// maintenance applications issue nothing when nothing is due, and never replace the access
	// certificate unless allowWRPAC is set.
	maintenance bool
	allowWRPAC  bool
	opts        *applyOptions
	// lift is set when the application lifts an operator measure: the measure is cleared in the
	// same transaction that records what is issued in its place, so that nothing is lifted when
	// nothing can be issued.
	lift *liftInput
	// issued holds what the application issued before its transaction (see issuedInApplication).
	issued *issuedInApplication
}

// liftInput is the measure that an application lifts.
type liftInput struct {
	certID string
	reason string
	// digest is the content digest the operator approved (registration certificates).
	digest string
	// issued is set once the application is committed: the registration certificates it issued.
	issued []string
}

// ApplyAcceptedRequestWithOptions is ApplyAcceptedRequest with options (e.g. WithWRPACCSR).
//
// A request that is stored is read again under the request lock, and what is written back is the
// stored copy with the outcome (status, decision, new history entries): a copy that the caller read
// earlier never overwrites a comment, an assignment or a decision recorded meanwhile. When the stored
// proposal is not the one the caller holds, the application is refused.
func (s *Service) ApplyAcceptedRequestWithOptions(req *model.Request, actor string, opts ...ApplyOption) error {
	var o applyOptions
	for _, opt := range opts {
		opt(&o)
	}
	if req == nil {
		return errors.New("a request is required")
	}
	if err := s.checkIdentifiersAvailable(req); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyWithRetry(&applyInput{
		req:         req,
		proposed:    req.Proposed,
		actor:       actor,
		role:        "system",
		action:      "APPLY_REQUEST",
		auto:        isAutoApplied(req),
		renewBefore: s.now(),
		opts:        &o,
	})
}

// checkIdentifiersAvailable refuses a record whose identifiers (or whose organisation identifier)
// belong to another organisation of the register: an identifier names one legal person. It reads the
// register, so it is called without the issuance lock, which is held across signing; the answer is
// given before anything is issued. It is not a guard against two applications at the same moment:
// that is the database's unique organisation identifier, which refuses the second write.
func (s *Service) checkIdentifiersAvailable(req *model.Request) error {
	// A change applied without review does not touch the identifiers (that would be an identity
	// change, which is reviewed): the register is not read for it.
	if req.Type == model.ReqTypeUpdateTransparency {
		return nil
	}
	// The organisation identifier of certificates is computed from the identifiers.
	updated := *recordForCertificates(&req.Proposed)
	others, shared, err := repository.FindOtherWRPsSharingIdentifier(s.repo, &updated)
	if err != nil {
		return err
	}
	if len(others) == 0 {
		return nil
	}
	// An organisation whose identifiers are not the ones that changed is not refused for a clash that
	// was already there.
	if existing, gerr := s.repo.GetWRP(updated.Identifier); gerr == nil && existing != nil && reflect.DeepEqual(existing.Identifiers, updated.Identifiers) {
		return nil
	}
	return fmt.Errorf("%w: %s %s", repository.ErrDuplicateOrganisation, shared[0].Type, shared[0].Value)
}

// applyWithRetry runs the application again when it lost a write against a concurrent write of the
// same organisation (for instance the delivery of a key): the registered state is read again, and a
// request that is still current is applied on it. The caller holds s.mu.
func (s *Service) applyWithRetry(in *applyInput) error {
	in.issued = &issuedInApplication{}
	err := s.applyAttempts(in)
	s.settleOrphans(in, in.proposed.Identifier)
	return err
}

func (s *Service) applyAttempts(in *applyInput) error {
	var err error
	for attempt := 1; attempt <= applyAttempts; attempt++ {
		err = s.applyAttempt(in)
		var wc *writeConflict
		if !errors.As(err, &wc) {
			return err
		}
		// Applying again on the newer record is safe only when the application checks that what it
		// applies is still current: a maintenance run, or a request that carries its base. A request
		// without a base would silently overwrite the concurrent change.
		if in.req != nil && in.req.BaseContent == "" && in.req.BaseVersion <= 0 {
			return fmt.Errorf("%w: %v", ErrWriteConflict, wc.err)
		}
		log.Printf("[WARN] applying %s: write conflict, attempt %d of %d: %v", in.proposed.Identifier, attempt, applyAttempts, wc.err)
	}
	return fmt.Errorf("%w: %v", ErrWriteConflict, err)
}

func (s *Service) applyAttempt(in *applyInput) error {
	req := in.req
	o := in.opts
	if o == nil {
		o = &applyOptions{}
	}

	// 0. Preliminary status check before remote issuance (Phase a)
	// The domain validations are read from the stored request, not from the caller's copy: what a
	// validation says is what an operator or the DNS check recorded, whatever the caller read.
	var stored *model.Request
	if req != nil && req.RequestID != "" && s.repo != nil {
		currReq, err := s.repo.GetRequest(req.RequestID)
		if err == nil && currReq != nil {
			if currReq.Status != model.ReqStatusUnderReview {
				return repository.ErrRequestAlreadyProcessed
			}
			stored = currReq
		}
	}

	now := time.Now().UTC()
	publicURL := s.cfg.Server.PublicURL
	proposed := in.proposed

	// 1. Check or load existing WRP
	existingWRP, err := s.repo.GetWRP(proposed.Identifier)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return fmt.Errorf("reading the registered organisation: %w", err)
	}
	if err != nil {
		existingWRP = nil
	}
	// What is compared with the new state, and what the certificates are made from, is the record in
	// the form certificates are made from.
	existingWRP = s.certificateRecord(existingWRP)
	if in.maintenance {
		// Maintenance never changes what is registered: it works on the record as stored now.
		if existingWRP == nil {
			return nil
		}
		proposed = *existingWRP
	}
	isNew := existingWRP == nil
	// The certificates to revoke and to issue are worked out from the stored record that this
	// application writes, not from what this process remembers.
	if err := s.syncOrganisationEntries(existingWRP); err != nil {
		return err
	}

	// Applying a request must not put a WRP back to REGISTERED nor issue new
	// certificates, which would lift a suspension or leave the terminal CANCELLED
	// status. Only the operator lifts a suspension (Resume...).
	if existingWRP != nil {
		switch model.CanonicalWRPStatus(existingWRP.Status) {
		case model.WRPStatusSuspended, model.WRPStatusCancelled:
			return ErrWRPNotActive
		}
	}

	// A DNS name ends up in the SAN of the WRPAC. Whoever the caller is (portal,
	// API, automatic application), it must already belong to the registered WRP
	// or have been validated on this very request.
	if !o.skipDomainValidation && req != nil {
		validated := req
		if stored != nil {
			validated = stored
		}
		if missing := unvalidatedNewDomains(existingWRP, validated); len(missing) > 0 {
			return fmt.Errorf("%w: %s", ErrDomainsNotValidated, strings.Join(missing, ", "))
		}
	}

	// A request prepared on registered content that has changed since must not silently undo the
	// change: it has to be reviewed again. Writes that leave the content as it is (a key handed
	// out, a notice delivered) do not make a request stale; the repository still refuses a write
	// that is based on an older version of the record, which the retry in applyWithRetry resolves.
	if existingWRP != nil && req != nil && !req.BaseIsCurrent(existingWRP) {
		return fmt.Errorf("%w (prepared on version %d of %s, registered version %d)", ErrStaleRequest, req.BaseVersion, existingWRP.Identifier, existingWRP.Version)
	}

	// Prepare updated WRP
	updatedWRP := proposed
	if isNew {
		updatedWRP.Version = 1
		updatedWRP.RegisteredAt = now
	} else {
		// The repository increments the version when it saves, and refuses the save when the
		// stored version is no longer the one read here (another change was saved meanwhile).
		updatedWRP.Version = existingWRP.Version
		updatedWRP.RegisteredAt = existingWRP.RegisteredAt
	}
	updatedWRP.UpdatedAt = now
	updatedWRP.Status = model.WRPStatusRegistered
	// The organisation identifier of certificates is computed from the identifiers: a stored one
	// would keep the old value after an accepted change of identifiers. It is kept while the
	// identifiers are the same and the access certificate carries it (certificateRecord).
	updatedWRP = *s.updatedCertificateRecord(existingWRP, &updatedWRP)

	// The identifiers of the organisation were checked against the register before the lock was
	// taken (checkIdentifiersAvailable): reading the whole register here would hold the lock
	// across it. The database refuses an organisation identifier that another record has
	// (ErrDuplicateOrganisation) when the record is saved.

	// The certificate and status histories and the registry URI are the registrar's: they
	// come from the registered record, never from the content of a request.
	if existingWRP != nil {
		updatedWRP.Certificates = append([]model.CertificateHistoryEntry{}, existingWRP.Certificates...)
		updatedWRP.StatusHistory = existingWRP.StatusHistory
	} else {
		updatedWRP.Certificates = nil
		updatedWRP.StatusHistory = nil
	}
	updatedWRP.RegistryURI = fmt.Sprintf("%s/wrp/%s", publicURL, updatedWRP.Identifier)

	// A lift clears the measure on the record that this application writes: it is written, or
	// refused, with what is issued in its place.
	var liftedCert *model.CertificateHistoryEntry
	// liftedAll is every measure the lift clears: the one asked for, and for a registration
	// certificate the measures on the same service and use through the other intermediaries, since
	// the lift is bound to the content of the use through all of them.
	var liftedAll []model.CertificateHistoryEntry
	if in.lift != nil {
		for i := range updatedWRP.Certificates {
			if c := &updatedWRP.Certificates[i]; c.ID == in.lift.certID {
				if !c.OperatorHold {
					return ErrNoHold
				}
				cp := *c
				liftedCert = &cp
			}
		}
		if liftedCert == nil {
			return fmt.Errorf("certificate %s not found for WRP %s: %w", in.lift.certID, updatedWRP.Identifier, repository.ErrNotFound)
		}
		for i := range updatedWRP.Certificates {
			c := &updatedWRP.Certificates[i]
			if c.OperatorHold && (c.ID == liftedCert.ID || sameUseHold(c, liftedCert)) {
				c.OperatorHold = false
				liftedAll = append(liftedAll, *c)
			}
		}
	}

	// Registration certificates: what the new state calls for, compared with what is active.
	// The plan is made before anything is issued, so that a refused request issues nothing.
	targets, err := s.wrprcTargets(&updatedWRP)
	if err != nil {
		return fmt.Errorf("listing the registration certificates: %w", err)
	}
	if liftedCert != nil && liftedCert.Type == "WRPRC" {
		// The content is checked on the record that is written, not only when the lift was asked
		// for: a change that landed in between is refused.
		var forUse []wrprcTarget
		for _, t := range targets {
			if t.key.ServiceID == liftedCert.ServiceID && t.key.IntendedUseID == liftedCert.IUseID {
				forUse = append(forUse, t)
			}
		}
		d, err := liftDigest(&updatedWRP, forUse, liftedAll)
		if err != nil {
			return err
		}
		if d != in.lift.digest {
			return ErrLiftContentChanged
		}
	}
	baseEntries := make([]StatusListRecord, len(s.statusRegistry.Entries))
	copy(baseEntries, s.statusRegistry.Entries)
	baseCertificates := append([]model.CertificateHistoryEntry{}, updatedWRP.Certificates...)

	// The one rule on the issuance of a registration certificate while an operator measure is in
	// force: whatever the route, a certificate is issued only when it is a pure renewal (same
	// content as the one it replaces) or when an operator confirmed it. A change that would give
	// another content to a use whose certificate is withheld is held too, although nothing is issued
	// for it now: lifting the measure would issue that content.
	//
	// The periodic job renews each certificate on its own: one that is not a pure renewal is left
	// as it is (and reported) and the others are renewed.
	var (
		stagedStatusEntries []StatusListRecord
		toIssue             []wrprcTarget
		onHold              []certKey
		renewed             map[certKey]bool
		confirmedMeasures   []MeasuredUse
		skipped             = map[certKey]bool{}
		renewalsHeld        []MeasuredUse
	)
	// A measure covers every intermediary of its use, but the certificate through another
	// intermediary was not withdrawn by anybody: when it comes up for renewal while the measure
	// stands, the renewal is left to an operator like any renewal that is held, and the valid
	// certificate stays valid until it expires.
	if in.maintenance && !in.auto {
		for _, e := range baseEntries {
			if e.WRPID != updatedWRP.Identifier || e.Revoked || e.ExpiresAt.IsZero() || !e.ExpiresAt.Before(in.renewBefore) || skipped[e.key()] {
				continue
			}
			for _, t := range targets {
				if t.key != e.key() || !hasOperatorHold(&updatedWRP, "WRPRC", t.key) {
					continue
				}
				if m := measuredIssuances(&updatedWRP, []wrprcTarget{t}, nil); len(m) > 0 {
					skipped[t.key] = true
					renewalsHeld = append(renewalsHeld, m[0])
				}
			}
		}
	}
	for {
		stagedStatusEntries = append([]StatusListRecord{}, baseEntries...)
		updatedWRP.Certificates = append([]model.CertificateHistoryEntry{}, baseCertificates...)
		toIssue, onHold, renewed = s.reconcileWRPRCs(existingWRP, &updatedWRP, targets, stagedStatusEntries, now, in.renewBefore, skipped)
		changedHeld, err := s.changedHeldContent(existingWRP, &updatedWRP, targets, onHold)
		if err != nil {
			return err
		}
		confirmedMeasures = nil
		var unconfirmed *MeasuredUse
		for _, m := range measuredIssuances(&updatedWRP, append(append([]wrprcTarget{}, toIssue...), changedHeld...), renewed) {
			if !in.auto && (o.confirmedUses[m.ID()] || o.liftedFor(m)) {
				confirmedMeasures = append(confirmedMeasures, m)
			} else if unconfirmed == nil {
				mm := m
				unconfirmed = &mm
			}
		}
		if unconfirmed == nil {
			break
		}
		key := certKey{unconfirmed.ServiceID, unconfirmed.IntendedUseID, unconfirmed.IntermediaryID}
		if !in.maintenance || in.auto || skipped[key] {
			log.Printf("[INFO] %s: this application would issue a certificate for %s with content that is not a pure renewal, while an operator measure is in force: an operator must confirm it", updatedWRP.Identifier, unconfirmed.describe())
			return fmt.Errorf("%w: %s", ErrNewUseUnderOperatorMeasure, unconfirmed.describe())
		}
		skipped[key] = true
		renewalsHeld = append(renewalsHeld, *unconfirmed)
	}
	for _, k := range onHold {
		log.Printf("[INFO] %s: no registration certificate is issued for %s: an operator revoked it and has not lifted the measure", updatedWRP.Identifier, k.describe())
	}
	for _, m := range renewalsHeld {
		s.noteRenewalHeld(&updatedWRP, m, now)
	}
	if in.auto && len(toIssue) > 0 {
		if used, budget := issuedWithoutReviewCount(&updatedWRP, now.Add(-24*time.Hour)), s.reissueBudget(); used+len(toIssue) > budget {
			log.Printf("[WARN] %s: a change applied without review would issue %d registration certificate(s), %d were issued without review in the last 24 hours (limit %d)", updatedWRP.Identifier, len(toIssue), used, budget)
			return fmt.Errorf("%w: %d issued, %d more requested, at most %d allowed", ErrReissueBudgetExceeded, used, len(toIssue), budget)
		}
	}
	if in.maintenance && in.lift == nil && len(toIssue) == 0 && !revokedAny(s.statusRegistry.Entries, stagedStatusEntries) &&
		!(in.allowWRPAC && s.getActiveWRPACSerial(updatedWRP) == "") {
		return nil
	}
	listSize, err := s.statusListSize()
	if err != nil {
		return err
	}

	// 2. WRPAC: Determine if we need to issue or re-issue WRPAC
	activeWRPACSerial := s.getActiveWRPACSerial(updatedWRP)
	var activeWRPACCert *x509.Certificate
	needNewWRPAC := activeWRPACSerial == ""

	if activeWRPACSerial != "" {
		certBytes, err := s.repo.GetWRPACCert(updatedWRP.Identifier, activeWRPACSerial)
		if err == nil {
			block, _ := pem.Decode(certBytes)
			if block != nil {
				parsed, err := x509.ParseCertificate(block.Bytes)
				if err == nil {
					activeWRPACCert = parsed
					// The certificate is reissued when anything it certifies changed, when it
					// certifies something the record no longer holds, and when it does not name
					// the organisation as it is named now. Only a change that an operator
					// accepted replaces an access certificate: one applied without review (the
					// removal of a service, for instance) leaves it as it is.
					if existingWRP != nil && !in.auto {
						if crypto.WRPACContentDigest(existingWRP) != crypto.WRPACContentDigest(&updatedWRP) {
							needNewWRPAC = true
						}
						if in.req != nil && crypto.WRPACCertifiesBeyond(parsed, &updatedWRP) {
							needNewWRPAC = true
						}
						if certificateOrganisationIdentifier(parsed) != updatedWRP.ComputeOrganizationIdentifier() {
							needNewWRPAC = true
						}
					}
				} else {
					needNewWRPAC = true
				}
			} else {
				needNewWRPAC = true
			}
		} else {
			needNewWRPAC = true
		}
	}
	if in.maintenance && !in.allowWRPAC {
		if needNewWRPAC {
			// Without a valid access certificate no registration certificate can be signed, and a
			// new one is delivered to the declarant, not issued in the background. A lift that
			// cannot sign is refused: the measure stays.
			if in.lift != nil {
				return ErrLiftNeedsAccessCertificate
			}
			log.Printf("[WARN] %s: registration certificates are due but the organisation has no valid access certificate", updatedWRP.Identifier)
			return ErrRenewalNeedsAccessCertificate
		}
	}
	// A change that nobody reviewed does not replace the access certificate, so a registration
	// certificate that it calls for is signed under the one the organisation has: when that one names
	// the organisation by another identifier, the signer refuses it, and the change is refused here
	// with the cause.
	if !needNewWRPAC && in.auto && len(toIssue) > 0 && activeWRPACCert != nil &&
		certificateOrganisationIdentifier(activeWRPACCert) != updatedWRP.ComputeOrganizationIdentifier() {
		return ErrAccessCertificateNamesAnotherOrganisation
	}
	// An access certificate that an operator revoked is not replaced by the next change.
	if needNewWRPAC && activeWRPACSerial == "" && hasOperatorHold(&updatedWRP, "WRPAC", certKey{}) {
		return ErrCertificateOnHold
	}

	var wrpacRes *crypto.WRPACCertificateResult
	var encKey []byte
	var stagedWRPACRevocations []RevokedWRPAC

	if o.wrpacCSR != "" && !needNewWRPAC {
		return errors.New("a CSR was supplied but this request does not issue a new WRPAC")
	}

	// Status list positions are taken only now, once everything that can refuse the change has
	// run, and given back when the change does not reach the register.
	var allocated []int
	committed, bodyOK := false, false
	defer func() {
		if committed || bodyOK {
			// Written, or the commit failed and its outcome is unknown: the positions are kept.
			return
		}
		s.releaseStatusIndices(allocated)
	}()

	if needNewWRPAC {
		// Stage revocation of old WRPAC if existed
		if activeWRPACSerial != "" && activeWRPACCert != nil {
			stagedWRPACRevocations = append(stagedWRPACRevocations, RevokedWRPAC{
				WRPID:     updatedWRP.Identifier,
				SerialHex: activeWRPACSerial,
				RevokedAt: now,
				ExpiresAt: activeWRPACCert.NotAfter,
				Reason:    4, // superseded
			})
			s.markWRPACRevokedInHistory(&updatedWRP, activeWRPACSerial, now)
		}

		// Phase (a) 1: Issue new WRPAC remotely/in-memory. An access certificate issued by an
		// earlier attempt of this application is used again when it is still right.
		wrpacDigest := crypto.WRPACContentDigest(&updatedWRP)
		if prev := in.issued.reusableWRPAC(wrpacDigest, o.wrpacCSR); prev != nil {
			wrpacRes, encKey = prev.res, prev.encKey
		} else {
			if o.wrpacCSR != "" {
				csrIssuer, ok := s.issuer.(CSRIssuer)
				if !ok {
					return errors.New("the configured issuer cannot certify a CSR")
				}
				res, err := csrIssuer.IssueWRPACFromCSR(context.Background(), &updatedWRP, publicURL, 365, o.wrpacCSR)
				if err != nil {
					return fmt.Errorf("issuing WRPAC from CSR: %w", err)
				}
				wrpacRes = res
			} else {
				res, err := s.issuer.IssueWRPAC(context.Background(), &updatedWRP, publicURL, 365)
				if err != nil {
					return fmt.Errorf("issuing WRPAC: %w", err)
				}
				wrpacRes = res

				kek := s.cfg.Security.KEKSecret
				k, err := crypto.EncryptKeyAESGCM(wrpacRes.PrivateKey, kek, updatedWRP.Identifier, wrpacRes.SerialHex)
				if err != nil {
					in.issued.wrpac = &issuedWRPAC{res: wrpacRes, digest: wrpacDigest, csr: o.wrpacCSR}
					return fmt.Errorf("encrypting WRPAC private key: %w", err)
				}
				encKey = k
			}
			in.issued.wrpac = &issuedWRPAC{res: wrpacRes, digest: wrpacDigest, csr: o.wrpacCSR, encKey: encKey}
		}

		activeWRPACCert = wrpacRes.Certificate
		activeWRPACSerial = wrpacRes.SerialHex

		primarySrvID := ""
		if len(updatedWRP.Services) > 0 {
			primarySrvID = updatedWRP.Services[0].ServiceIdentifier
		}

		// Record in history
		updatedWRP.Certificates = append(updatedWRP.Certificates, model.CertificateHistoryEntry{
			ID:        fmt.Sprintf("wrpac-%s", activeWRPACSerial),
			Type:      "WRPAC",
			ServiceID: primarySrvID,
			SerialHex: activeWRPACSerial,
			IssuedAt:  activeWRPACCert.NotBefore,
			ExpiresAt: activeWRPACCert.NotAfter,
			Status:    "VALID",
		})
	}

	type stagedToken struct {
		wrprcID string
		token   string
		idx     int
		srvID   string
		iUseID  string
	}
	var stagedTokens []stagedToken
	nextIdx := s.statusRegistry.LastIndex

	// Phase (a) 2: Issue the WRPRCs remotely/in-memory
	for _, t := range toIssue {
		digest, derr := crypto.WRPRCContentDigest(&updatedWRP, &t.service, t.use, t.intermediary)
		var issued *issuedWRPRC
		if derr == nil {
			issued = in.issued.reusableWRPRC(t.key, digest, activeWRPACSerial)
		}
		if issued == nil {
			idx, err := s.allocateStatusIndex(context.Background(), listSize)
			if err != nil {
				return err
			}
			allocated = append(allocated, idx)
			wrprcID := crypto.GenerateUUIDv4()
			jwtToken, err := s.issuer.SignWRPRC(context.Background(), &updatedWRP, &t.service, t.use, idx, publicURL, activeWRPACCert, t.intermediary, wrprcID)
			if err != nil {
				if !nothingSigned(err) {
					// The signer may have signed (a timeout, an answer that was refused after the
					// call): the position is not given back. It is revoked with the other
					// certificates the application leaves unrecorded, and audited.
					allocated = allocated[:len(allocated)-1]
					in.issued.wrprcs = append(in.issued.wrprcs, &issuedWRPRC{key: t.key, wrpacSerial: activeWRPACSerial, id: wrprcID, idx: idx, signed: true})
				}
				return fmt.Errorf("issuing WRPRC for %s: %w", t.key.describe(), err)
			}
			// The position now belongs to a signed certificate: it is not given back, it is used
			// by this application or revoked when the application ends without it (an empty
			// digest, when none could be computed, keeps a retry from using the certificate).
			allocated = allocated[:len(allocated)-1]
			issued = &issuedWRPRC{key: t.key, digest: digest, wrpacSerial: activeWRPACSerial, id: wrprcID, token: jwtToken, idx: idx, signed: true}
			in.issued.wrprcs = append(in.issued.wrprcs, issued)
		}
		idx, wrprcID, jwtToken := issued.idx, issued.id, issued.token
		if idx >= nextIdx {
			nextIdx = idx + 1
		}

		stagedTokens = append(stagedTokens, stagedToken{
			wrprcID: wrprcID,
			token:   jwtToken,
			idx:     idx,
			srvID:   t.key.ServiceID,
			iUseID:  t.key.IntendedUseID,
		})
		stagedStatusEntries = append(stagedStatusEntries, StatusListRecord{
			Idx:            idx,
			WRPID:          updatedWRP.Identifier,
			ServiceID:      t.key.ServiceID,
			IntendedUseID:  t.key.IntendedUseID,
			IntermediaryID: t.key.IntermediaryID,
			WRPRCID:        wrprcID,
			IssuedAt:       now,
			ExpiresAt:      now.AddDate(1, 0, 0),
			Revoked:        false,
		})
		updatedWRP.Certificates = append(updatedWRP.Certificates, model.CertificateHistoryEntry{
			ID:                   wrprcID,
			Type:                 "WRPRC",
			ServiceID:            t.key.ServiceID,
			IUseID:               t.key.IntendedUseID,
			IntermediaryID:       t.key.IntermediaryID,
			IssuedAt:             now,
			ExpiresAt:            now.AddDate(1, 0, 0),
			Status:               "VALID",
			IssuedWithoutReview:  in.auto,
			ContentDigest:        digest,
			ContentDigestVersion: crypto.WRPRCContentDigestVersion,
		})
	}

	// Phase (a) 3: Generate Token Status List monotonically
	slJWT, err := s.buildStatusList(context.Background(), stagedStatusEntries)
	if err != nil {
		return fmt.Errorf("generating Token Status List: %w", err)
	}

	// Generate CRL in-memory if WRPAC was superseded/revoked
	var stagedCRLDER []byte
	var stagedCRLPEM []byte
	stagedCRLNumber := s.crlRegistry.CRLNumber
	if s.repo != nil {
		if dbCRL, err := s.repo.GetCRL("WRPAC"); err == nil && dbCRL != nil {
			if dbCRL.CRLNumber >= stagedCRLNumber {
				stagedCRLNumber = dbCRL.CRLNumber
			}
		}
	}
	if len(stagedWRPACRevocations) > 0 {
		stagedCRLNumber++
		var extraCRLEntries []crypto.RevokedCertRecord
		for _, rev := range stagedWRPACRevocations {
			serial := new(big.Int)
			serial.SetString(rev.SerialHex, 16)
			extraCRLEntries = append(extraCRLEntries, crypto.RevokedCertRecord{
				SerialNumber:   serial,
				RevocationTime: rev.RevokedAt,
				ReasonCode:     rev.Reason,
				ExpiresAt:      rev.ExpiresAt,
			})
		}
		crlEntries, err := s.buildMonotonicCRLEntries(context.Background(), now, extraCRLEntries)
		if err != nil {
			return fmt.Errorf("generating CRL entries: %w", err)
		}
		if s.caLoader.WRPACCA != nil && s.caLoader.WRPACCA.PrivateKey != nil {
			crlRes, err := crypto.GenerateWRPACCRLAt(s.caLoader.WRPACCA, crlEntries, stagedCRLNumber, now)
			if err != nil {
				return fmt.Errorf("generating CRL: %w", err)
			}
			stagedCRLDER = crlRes.DER
			stagedCRLPEM = crlRes.PEM
		} else {
			crlPath := filepath.Join(s.cfg.Paths.CADir, "crl", "ca-wrpac.crl")
			if data, err := os.ReadFile(crlPath); err == nil {
				stagedCRLDER = data
				stagedCRLPEM = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: data})
			}
		}
	}

	// Phase (b): All writes in ONE transaction, ordered by foreign keys:
	// wrp_entities -> wrp_versions -> certificates -> encrypted_keys -> wrprc_tokens -> status_lists -> request status
	var outcome *model.Request
	err = s.repo.WithTx(context.Background(), func(txRepo repository.Repository) error {
		// 0. Final lock on request to guarantee decision idempotency across pods. The request is
		// read again under the lock: its outcome is written onto the stored copy.
		if req != nil && req.RequestID != "" {
			locked, err := txRepo.LockRequestForReview(context.Background(), req.RequestID)
			switch {
			case err == nil:
				if !sameProposal(locked, req) {
					return ErrRequestChanged
				}
				// Checked again on the copy that is locked: a validation withdrawn since the
				// first reading is seen here.
				if !o.skipDomainValidation {
					if missing := unvalidatedNewDomains(existingWRP, locked); len(missing) > 0 {
						return fmt.Errorf("%w: %s", ErrDomainsNotValidated, strings.Join(missing, ", "))
					}
				}
				outcome = withOutcome(locked, req, now, in.auto)
				noteConfirmedMeasures(outcome, confirmedMeasures, in.actor, now)
			case errors.Is(err, repository.ErrRequestAlreadyProcessed):
				return err
			case errors.Is(err, repository.ErrNotFound):
			default:
				return err
			}
		}
		if req != nil && outcome == nil {
			outcome = withOutcome(req, req, now, in.auto)
			noteConfirmedMeasures(outcome, confirmedMeasures, in.actor, now)
		}

		// 1. wrp_entities & wrp_versions
		if err := txRepo.SaveWRP(&updatedWRP); err != nil {
			return fmt.Errorf("saving updated WRP: %w", err)
		}

		// 2. certificates
		if wrpacRes != nil {
			if err := txRepo.SaveWRPACCert(updatedWRP.Identifier, wrpacRes.SerialHex, wrpacRes.CertPEM, wrpacRes.ChainPEM); err != nil {
				return fmt.Errorf("saving WRPAC cert: %w", err)
			}
			// 3. encrypted_keys (none when the client supplied a CSR)
			if encKey != nil {
				if err := txRepo.SaveWRPACKeyEnc(updatedWRP.Identifier, wrpacRes.SerialHex, encKey); err != nil {
					return fmt.Errorf("saving encrypted private key: %w", err)
				}
			}
		}

		// 4. wrprc_tokens
		for _, tok := range stagedTokens {
			if err := txRepo.SaveWRPRCJWS(updatedWRP.Identifier, tok.wrprcID, []byte(tok.token)); err != nil {
				return fmt.Errorf("saving WRPRC token: %w", err)
			}
		}

		// Revocations in DB: a failed write fails the whole application, which would otherwise
		// publish a list and a CRL that the stored state does not back.
		for _, rev := range stagedWRPACRevocations {
			if err := txRepo.RevokeSingleCertificate(context.Background(), rev.SerialHex, "superseded"); err != nil {
				return fmt.Errorf("revoking superseded WRPAC %s: %w", rev.SerialHex, err)
			}
			// The key of a superseded certificate must not stay downloadable.
			if err := purgeRevokedKey(txRepo, updatedWRP.Identifier, rev.SerialHex, now); err != nil {
				return err
			}
		}
		for _, entry := range stagedStatusEntries {
			if entry.Revoked && entry.WRPID == updatedWRP.Identifier {
				if err := txRepo.RevokeWRPRCToken(context.Background(), entry.WRPRCID, entry.Reason); err != nil {
					return fmt.Errorf("revoking WRPRC %s: %w", entry.WRPRCID, err)
				}
			}
		}

		// 5. status_lists
		if err := txRepo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: slJWT,
			UpdatedAt:  now,
		}); err != nil {
			return fmt.Errorf("saving status list: %w", err)
		}
		if len(stagedCRLDER) > 0 {
			recThisUpdate := now.Truncate(time.Second)
			recNextUpdate := recThisUpdate.Add(24 * time.Hour)
			if err := txRepo.SaveCRL(&model.CRLRecord{
				ID:         "crl-wrpac",
				CAID:       "WRPAC",
				CRLNumber:  stagedCRLNumber,
				CRLBytes:   stagedCRLDER,
				CRLPEM:     string(stagedCRLPEM),
				ThisUpdate: recThisUpdate,
				NextUpdate: recNextUpdate,
				UpdatedAt:  now,
			}); err != nil {
				return fmt.Errorf("saving CRL: %w", err)
			}
		}

		// 6. request status
		if outcome != nil {
			if err := txRepo.SaveRequest(outcome); err != nil {
				return fmt.Errorf("updating request status: %w", err)
			}
		}

		// 6b. The declarant who filed the CREATE request is linked to the
		// organisation when the request is applied, in the same transaction,
		// not when it is filed.
		if isNew && req != nil && req.Type == model.ReqTypeCreate {
			if err := linkSubmitterToWRP(txRepo, req, updatedWRP.Identifier, now); err != nil {
				return err
			}
		}

		// 7. Audit log in same transaction
		reqID := ""
		if req != nil {
			reqID = req.RequestID
		}
		details := map[string]string{
			"requestId": reqID,
			"version":   fmt.Sprintf("%d", updatedWRP.Version),
			"wrpac":     activeWRPACSerial,
			// What this application issued, for the page that tells the declarant.
			"wrpacIssued": fmt.Sprint(wrpacRes != nil),
			"wrprcIssued": fmt.Sprint(len(stagedTokens)),
		}
		if len(confirmedMeasures) > 0 {
			details["measureConfirmedBy"] = in.actor
			details["measureConfirmedUses"] = describeMeasures(confirmedMeasures)
		}
		if in.lift != nil && in.lift.digest != "" {
			details["contentDigest"] = in.lift.digest
		}
		if err := repository.RecordAudit(txRepo, &model.AuditEntry{
			Timestamp:  now,
			Actor:      in.actor,
			Role:       in.role,
			Action:     in.action,
			TargetType: "WRP",
			TargetID:   updatedWRP.Identifier,
			Details:    details,
		}); err != nil {
			return err
		}
		if in.lift != nil {
			var issuedIDs []string
			for _, tok := range stagedTokens {
				issuedIDs = append(issuedIDs, tok.wrprcID)
			}
			newAccess := ""
			if wrpacRes != nil {
				newAccess = wrpacRes.SerialHex
			}
			for _, h := range liftedAll {
				if err := repository.RecordAudit(txRepo, liftAuditRow(now, updatedWRP.Identifier, h, in.lift.reason, in.actor, in.role, in.lift.digest, issuedIDs, newAccess)); err != nil {
					return err
				}
			}
		}

		bodyOK = true
		return nil
	})
	if err != nil {
		if bodyOK {
			// The commit failed and may have succeeded: what was issued is not revoked.
			in.issued.outcomeUnknown = true
		}
		if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
			return repository.ErrRequestAlreadyProcessed
		}
		if errors.Is(err, repository.ErrConflict) && !errors.Is(err, ErrRequestChanged) && !errors.Is(err, ErrStaleRequest) {
			// A write lost against a concurrent one: the state is read again.
			return &writeConflict{err: err}
		}
		return fmt.Errorf("transaction failed: %w", err)
	}
	committed = true
	in.issued.committed = true
	in.issued.recordedWRPRCs = make(map[string]bool, len(stagedTokens))
	for _, tok := range stagedTokens {
		in.issued.recordedWRPRCs[tok.wrprcID] = true
		if in.lift != nil {
			in.lift.issued = append(in.lift.issued, tok.wrprcID)
		}
	}
	if wrpacRes != nil {
		in.issued.recordedWRPAC = wrpacRes.SerialHex
	}

	// The caller's copy carries the outcome too.
	if req != nil && outcome != nil {
		req.Status, req.UpdatedAt, req.Decision, req.History = outcome.Status, outcome.UpdatedAt, outcome.Decision, outcome.History
	}

	// Post-commit: Update in-memory registries & caches ONLY after successful commit
	s.setCachedStatusList(slJWT, now)
	if len(stagedCRLDER) > 0 {
		s.setCachedCRL(stagedCRLDER, stagedCRLPEM, time.Time{})
	}
	s.statusRegistry.Entries = stagedStatusEntries
	s.statusRegistry.LastIndex = nextIdx
	for _, rev := range stagedWRPACRevocations {
		s.crlRegistry.Revoked = append(s.crlRegistry.Revoked, rev)
	}
	s.crlRegistry.CRLNumber = stagedCRLNumber

	// Save to disk only if running in legacy file-repo mode
	s.saveDiskRegistries()

	return nil
}

// sameProposal reports whether the stored request proposes the same record as the caller's copy.
func sameProposal(stored, caller *model.Request) bool {
	a, errA := json.Marshal(stored.Proposed)
	b, errB := json.Marshal(caller.Proposed)
	return errA == nil && errB == nil && string(a) == string(b)
}

// withOutcome returns the stored request with the outcome of its application: it is applied, and
// the decision and the history entries that the caller recorded and the stored copy does not hold
// yet are added. Everything else (comments, assignment, evidence, validations) stays as stored.
//
// A change applied without review gets its history entry here, when it is applied: the workflow
// files the request without it, so that a change that is held instead never claims to have been
// applied.
func withOutcome(stored, caller *model.Request, now time.Time, auto bool) *model.Request {
	out := *stored
	out.Status = model.ReqStatusApplied
	out.UpdatedAt = now
	if caller.Decision != nil {
		d := *caller.Decision
		out.Decision = &d
	}
	out.History = append([]model.RequestHistoryEntry(nil), stored.History...)
	if caller != stored {
		for _, h := range caller.History {
			if !hasHistoryEntry(stored.History, h) {
				out.History = append(out.History, h)
			}
		}
	}
	if auto && !hasHistoryTo(out.History, model.ReqStatusApplied) {
		out.History = append(out.History, model.RequestHistoryEntry{
			At: now, By: "system", From: model.ReqStatusAccepted, To: model.ReqStatusApplied,
			Comment: "Immediate automatic application to the register",
		})
	}
	return &out
}

// describeMeasures lists the uses under a measure for the audit log and the history.
func describeMeasures(uses []MeasuredUse) string {
	parts := make([]string, len(uses))
	for i, m := range uses {
		parts[i] = m.describe()
	}
	return strings.Join(parts, "; ")
}

// noteConfirmedMeasures records in the history of the request that the operator accepted a change
// to intended uses under a measure. The line says nothing of what was issued: the declarant's page
// tells it from the record of the application. The text is translated by pkg/ui (history lines).
func noteConfirmedMeasures(out *model.Request, uses []MeasuredUse, actor string, now time.Time) {
	if out == nil || len(uses) == 0 {
		return
	}
	out.History = append(out.History, model.RequestHistoryEntry{
		At: now, By: actor, From: model.ReqStatusApplied, To: model.ReqStatusApplied,
		Comment: "Operator accepted a change to uses under a measure: " + describeMeasures(uses),
	})
}

func hasHistoryTo(entries []model.RequestHistoryEntry, to string) bool {
	for _, e := range entries {
		if e.To == to {
			return true
		}
	}
	return false
}

func hasHistoryEntry(entries []model.RequestHistoryEntry, h model.RequestHistoryEntry) bool {
	for _, e := range entries {
		if e.At.Equal(h.At) && e.By == h.By && e.From == h.From && e.To == h.To && e.Comment == h.Comment {
			return true
		}
	}
	return false
}

// revokedAny reports whether staging revoked an entry that the registry holds as active.
func revokedAny(before, after []StatusListRecord) bool {
	was := make(map[string]bool, len(before))
	for _, e := range before {
		was[e.WRPRCID] = e.Revoked
	}
	for _, e := range after {
		if e.Revoked && !was[e.WRPRCID] {
			return true
		}
	}
	return false
}

// releaseStatusIndices keeps status list positions that were taken for a change that did not reach
// the register, so that the next issuance uses them instead of taking new ones. A position that was
// never written into a stored token has never been published. Positions are kept in memory: after a
// restart they stay unused.
func (s *Service) releaseStatusIndices(idx []int) {
	if len(idx) == 0 {
		return
	}
	s.freeStatusIdx = append(s.freeStatusIdx, idx...)
	sort.Ints(s.freeStatusIdx)
}

// unvalidatedNewDomains lists the DNS names of the proposed WRP that are neither
// registered already nor validated on the request (DNS TXT challenge or
// operator override). A "previously registered" mark does not count for a name
// the registered WRP does not hold.
func unvalidatedNewDomains(existing *model.WalletRelyingParty, req *model.Request) []string {
	registered := make(map[string]bool)
	if existing != nil {
		for _, srv := range existing.Services {
			for _, d := range srv.DNSNames {
				registered[strings.ToLower(strings.TrimSpace(d))] = true
			}
		}
	}
	seen := make(map[string]bool)
	var missing []string
	for _, srv := range req.Proposed.Services {
		for _, d := range srv.DNSNames {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" || registered[d] || seen[d] {
				continue
			}
			seen[d] = true
			entry := req.DomainValidations[d]
			validated := entry != nil && entry.VerifiedBy != "previously_registered" &&
				(entry.Status == "verified" || entry.Status == "manual_override")
			if !validated {
				missing = append(missing, d)
			}
		}
	}
	sort.Strings(missing)
	return missing
}

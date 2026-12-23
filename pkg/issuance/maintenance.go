// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// ErrNoHold is returned when the certificate is not held by an operator measure.
var ErrNoHold = errors.New("the certificate is not held by an operator measure")

// ErrLiftNeedsAccessCertificate is returned when a measure on a registration certificate is lifted
// while the organisation has no valid access certificate: no registration certificate can be signed
// without one, and a new access certificate is delivered to the declarant, never issued by a lift.
// Nothing changed and the measure stays.
var ErrLiftNeedsAccessCertificate = errors.New("the organisation has no valid access certificate: the registration certificate cannot be issued, so the measure stays")

// ErrLiftNotRegistered is returned when a measure on a registration certificate is lifted while the
// organisation is suspended or cancelled: what is signed when the suspension ends is not what the
// operator saw now. The measure stays; the suspension is lifted first (the measure still holds the
// certificate back), and the measure is lifted after it, on the content that is then shown.
var ErrLiftNotRegistered = errors.New("the organisation is not registered (suspended or cancelled): the measure on a registration certificate is lifted once the suspension is over")

// ErrLiftNotIssued is returned when the certificate to be issued in place of the one under a measure
// could not be issued (the signer failed, the status list is full, a write was lost). Nothing was
// changed: the measure stays and the lift can be done again.
var ErrLiftNotIssued = errors.New("the certificate could not be issued: the measure was not lifted")

// LiftOutcome says what a lift did.
type LiftOutcome struct {
	// Issued lists the identifiers of the registration certificates issued by the lift. It is empty
	// when the lift issued no registration certificate (the use is no longer in the record, or a
	// valid certificate already covers it).
	Issued []string
	// IssuedAccess is the serial number of the access certificate that the lift issued, empty when
	// it issued none. The private key of that certificate waits for its single download.
	IssuedAccess string
}

// LiftCertificateHold lifts the measure that an operator took when they revoked a certificate on its
// own (see RevokeSingleCertificate): from then on a change of the organisation issues a certificate
// in its place again, and one is issued now. The lift, the certificate it issues and the audit rows
// are written in one transaction: when the certificate cannot be issued, nothing is written and the
// measure stays.
//
// Lifting the measure on a registration certificate signs the content the record has now, so the
// lift is bound to a content: contentDigest is the digest that PreviewCertificateHoldLift gave for
// the content the operator was shown. When the content to sign is another one, nothing is issued
// and the measure stays (ErrLiftContentChanged). The digest is not used for an access certificate.
func (s *Service) LiftCertificateHold(wrpID, certID, reason, actor, contentDigest string) error {
	return s.LiftCertificateHoldAs(wrpID, certID, reason, actor, model.RoleOperator, contentDigest)
}

// LiftCertificateHoldAs is LiftCertificateHold for an actor whose role is recorded in the audit rows
// (an administrator lifts a measure too). A certificate that the organisation does not have wraps
// repository.ErrNotFound.
func (s *Service) LiftCertificateHoldAs(wrpID, certID, reason, actor, role, contentDigest string) error {
	_, err := s.LiftCertificateHoldOutcome(wrpID, certID, reason, actor, role, contentDigest)
	return err
}

// LiftCertificateHoldOutcome is LiftCertificateHoldAs that also says what the lift issued.
//
// The lift is refused, and the measure stays, when the certificate it would issue cannot be signed
// now: the organisation has no valid access certificate (ErrLiftNeedsAccessCertificate), is
// suspended or cancelled (ErrLiftNotRegistered: what is signed at the end of the suspension is not
// what the operator saw), or the issuing failed (ErrLiftNotIssued). The measure on an access
// certificate is lifted while the organisation is suspended, since the resumption is refused as long
// as it stands.
func (s *Service) LiftCertificateHoldOutcome(wrpID, certID, reason, actor, role, contentDigest string) (LiftOutcome, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return LiftOutcome{}, err
	}
	wrp = s.certificateRecord(wrp)
	var held *model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		c := &wrp.Certificates[i]
		if c.ID == certID || (c.SerialHex != "" && c.SerialHex == certID) {
			cp := *c
			held = &cp
			break
		}
	}
	if held == nil {
		return LiftOutcome{}, fmt.Errorf("certificate %s not found for WRP %s: %w", certID, wrpID, repository.ErrNotFound)
	}
	if !held.OperatorHold {
		return LiftOutcome{}, ErrNoHold
	}
	registered := model.CanonicalWRPStatus(wrp.Status) == model.WRPStatusRegistered
	digest := strings.TrimSpace(contentDigest)
	nothingToSign := false
	if held.Type == "WRPRC" {
		if digest == "" {
			return LiftOutcome{}, ErrLiftDigestRequired
		}
		if !registered {
			return LiftOutcome{}, ErrLiftNotRegistered
		}
		targets, err := s.liftTargets(wrp, *held)
		if err != nil {
			return LiftOutcome{}, err
		}
		now, err := liftDigest(wrp, targets, liftSet(wrp, *held))
		if err != nil {
			return LiftOutcome{}, err
		}
		if now != digest {
			return LiftOutcome{}, liftDigestChange(digest, now)
		}
		nothingToSign = len(targets) == 0
	}
	if nothingToSign || !registered {
		// Nothing is issued by this lift: the use is no longer in the record, or it is an access
		// certificate of an organisation that is suspended (the resumption issues it).
		return LiftOutcome{}, s.clearHold(wrp, *held, reason, actor, role, digest)
	}

	in := &applyInput{
		proposed:    *wrp,
		actor:       actor,
		role:        role,
		action:      "ISSUE_AFTER_HOLD_LIFTED",
		renewBefore: s.now(),
		maintenance: true,
		allowWRPAC:  held.Type == "WRPAC",
		// The operator who lifts the measure on a certificate consents to the certificate issued in its
		// place, although another measure may remain on the organisation.
		opts: &applyOptions{lifted: held.Type == "WRPRC", liftedService: held.ServiceID, liftedUse: held.IUseID},
		lift: &liftInput{certID: held.ID, reason: reason, digest: digest},
	}
	switch err := s.applyWithRetry(in); {
	case err == nil:
		return LiftOutcome{Issued: in.lift.issued, IssuedAccess: in.issued.recordedWRPAC}, nil
	case errors.Is(err, ErrLiftContentChanged), errors.Is(err, ErrLiftNeedsAccessCertificate), errors.Is(err, ErrNoHold),
		errors.Is(err, repository.ErrNotFound):
		return LiftOutcome{}, err
	case errors.Is(err, ErrWRPNotActive):
		return LiftOutcome{}, ErrLiftNotRegistered
	default:
		log.Printf("[WARN] %s: the measure on %s was not lifted, issuing failed: %v", wrpID, certID, err)
		return LiftOutcome{}, fmt.Errorf("%w: %v", ErrLiftNotIssued, err)
	}
}

// clearHold lifts a measure that issues nothing, and writes the audit row in the same transaction.
func (s *Service) clearHold(wrp *model.WalletRelyingParty, held model.CertificateHistoryEntry, reason, actor, role, digest string) error {
	now := time.Now().UTC()
	wrp.Certificates = append([]model.CertificateHistoryEntry{}, wrp.Certificates...)
	cleared := liftSet(wrp, held)
	for i := range wrp.Certificates {
		for _, c := range cleared {
			if wrp.Certificates[i].ID == c.ID {
				wrp.Certificates[i].OperatorHold = false
			}
		}
	}
	wrp.UpdatedAt = now
	return s.repo.WithTx(context.Background(), func(tx repository.Repository) error {
		if err := tx.SaveWRP(wrp); err != nil {
			return err
		}
		for _, c := range cleared {
			if err := repository.RecordAudit(tx, liftAuditRow(now, wrp.Identifier, c, reason, actor, role, digest, nil, "")); err != nil {
				return err
			}
		}
		return nil
	})
}

// liftAuditRow is the audit row of a lift: it keeps the content digest the operator approved and the
// identifiers of what the lift issued.
func liftAuditRow(now time.Time, wrpID string, held model.CertificateHistoryEntry, reason, actor, role, digest string, issued []string, accessCertificate string) *model.AuditEntry {
	details := map[string]string{
		"wrpId":  wrpID,
		"type":   held.Type,
		"reason": reason,
	}
	if digest != "" {
		details["contentDigest"] = digest
	}
	if len(issued) > 0 {
		details["issuedCertificateIds"] = strings.Join(issued, ",")
	}
	if accessCertificate != "" {
		details["issuedAccessCertificate"] = accessCertificate
	}
	return &model.AuditEntry{
		Timestamp:  now,
		Actor:      actor,
		Role:       role,
		Action:     "CERTIFICATE_HOLD_LIFTED",
		TargetType: "CERTIFICATE",
		TargetID:   held.ID,
		Details:    details,
	}
}

// OperatorHolds lists the certificates of an organisation that an operator revoked on its own and
// whose measure has not been lifted.
func OperatorHolds(wrp *model.WalletRelyingParty) []model.CertificateHistoryEntry {
	var out []model.CertificateHistoryEntry
	if wrp == nil {
		return out
	}
	for _, c := range wrp.Certificates {
		if c.OperatorHold {
			out = append(out, c)
		}
	}
	return out
}

// RenewRegistrationCertificates replaces the registration certificates of registered organisations
// that have expired or expire within 30 days, with certificates of the same content: the old one is
// revoked and a new one is issued (docs/WORKFLOW.md §8). An organisation that is suspended or
// cancelled, or has no valid access certificate, is left alone: a new access certificate is
// delivered to the declarant, never issued in the background. It returns the number of
// organisations that were renewed.
func (s *Service) RenewRegistrationCertificates(ctx context.Context) (int, error) {
	due, err := s.organisationsDueForRenewal(s.now().Add(renewalWindow))
	if err != nil {
		return 0, fmt.Errorf("listing the registration certificates to renew: %w", err)
	}

	renewed := 0
	var failures []string
	for _, id := range due {
		if err := ctx.Err(); err != nil {
			return renewed, err
		}
		s.mu.Lock()
		err := s.renewOne(id)
		s.mu.Unlock()
		switch {
		case err == nil:
			renewed++
		case errors.Is(err, ErrWRPNotActive):
		case errors.Is(err, ErrRenewalNeedsAccessCertificate):
			s.noteRenewalBlocked(id)
		default:
			failures = append(failures, fmt.Sprintf("%s: %v", id, err))
		}
	}
	if len(failures) > 0 {
		return renewed, fmt.Errorf("renewing registration certificates failed for %s", strings.Join(failures, "; "))
	}
	return renewed, nil
}

// organisationsDueForRenewal lists the registered organisations that hold a registration
// certificate, not revoked, that expires before the given time. The list comes from the stored
// certificate histories, not from the memory of this replica; a certificate that was never issued
// (it has no stored token, as in sample records) is not counted.
func (s *Service) organisationsDueForRenewal(before time.Time) ([]string, error) {
	wrps, _, err := s.repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, wrp := range wrps {
		if model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusRegistered {
			continue
		}
		candidate := false
		for _, c := range wrp.Certificates {
			if c.Type == "WRPRC" && !certificateRevoked(c) && !c.ExpiresAt.IsZero() && c.ExpiresAt.Before(before) {
				candidate = true
				break
			}
		}
		if !candidate {
			continue
		}
		if err := s.syncOrganisationEntries(wrp); err != nil {
			return nil, err
		}
		for _, e := range s.statusRegistry.Entries {
			if e.WRPID == wrp.Identifier && !e.Revoked && !e.ExpiresAt.IsZero() && e.ExpiresAt.Before(before) {
				ids = append(ids, wrp.Identifier)
				break
			}
		}
	}
	return ids, nil
}

func (s *Service) renewOne(wrpID string) error {
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return err
	}
	return s.applyWithRetry(&applyInput{
		proposed:    *wrp,
		actor:       "system",
		role:        "system",
		action:      "RENEW_REGISTRATION_CERTIFICATES",
		renewBefore: s.now().Add(renewalWindow),
		maintenance: true,
		opts:        &applyOptions{},
	})
}

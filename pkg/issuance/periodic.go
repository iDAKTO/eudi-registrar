// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"fmt"
	"log"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

const (
	// renewalJobName is the name under which the renewal job is claimed by one replica at a time.
	renewalJobName = "registration-certificate-renewal"
	// renewalJobInterval is how often the periodic job renews registration certificates and checks
	// access certificates. A certificate is renewed 30 days before it expires: a check every few
	// hours is early enough, and reading every organisation at each 15-minute tick would be waste.
	renewalJobInterval = 6 * time.Hour
	// renewalJobTimeout bounds one run of the renewal job.
	renewalJobTimeout = 10 * time.Minute
)

// Audit actions written when an access certificate is close to its end or has ended.
const (
	AuditAccessCertificateExpiring = "ACCESS_CERTIFICATE_EXPIRING"
	AuditAccessCertificateExpired  = "ACCESS_CERTIFICATE_EXPIRED"
	// AuditRenewalHeld is written when the periodic renewal leaves a registration certificate as it
	// is, because the new one would not have the content of the old one while an operator measure
	// is in force: an operator decides. Details: certificateId (the certificate that was not
	// renewed, empty when there is none), serviceId, intendedUseId, intermediaryId, expiresAt.
	AuditRenewalHeld = "RENEWAL_HELD"
	// AuditRenewalBlocked is written when the periodic renewal cannot renew the registration
	// certificates of an organisation because no access certificate can sign them. Details: reason,
	// serial (the access certificate, empty when there is none).
	AuditRenewalBlocked = "RENEWAL_BLOCKED"
)

// runRenewalJob renews the registration certificates that expire within 30 days and reports the
// access certificates that expire or have expired. One replica runs it at a time (a database
// advisory lock), under its own time limit; a replica that finds it running does nothing.
func (s *Service) runRenewalJob(ctx context.Context) {
	jobCtx, cancel := context.WithTimeout(ctx, renewalJobTimeout)
	defer cancel()
	ran, err := s.repo.RunExclusive(jobCtx, renewalJobName, func(ctx context.Context) error {
		if err := s.warnExpiringAccessCertificates(ctx); err != nil {
			log.Printf("[ERROR] Periodic check of the access certificates failed: %v", err)
		}
		renewed, err := s.RenewRegistrationCertificates(ctx)
		if renewed > 0 {
			log.Printf("[INFO] Periodic renewal: registration certificates of %d organisation(s) renewed", renewed)
		}
		return err
	})
	switch {
	case err != nil:
		log.Printf("[ERROR] Periodic renewal of registration certificates failed: %v", err)
	case !ran:
		log.Printf("[INFO] Periodic renewal: another replica is running it")
	}
}

// warnExpiringAccessCertificates writes a warning to the log and an audit row for each registered
// organisation whose access certificate expires within 30 days or has expired: such an
// organisation cannot have its registration certificates renewed, because the registrar never
// issues an access certificate in the background (the holder asks for one). The audit row is
// written once for each access certificate and state. No message is sent to the holder.
func (s *Service) warnExpiringAccessCertificates(ctx context.Context) error {
	wrps, _, err := s.repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return err
	}
	now := s.now()
	for _, wrp := range wrps {
		if err := ctx.Err(); err != nil {
			return err
		}
		if model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusRegistered {
			continue
		}
		cert, ok := latestAccessCertificate(wrp)
		if !ok || !cert.ExpiresAt.Before(now.Add(renewalWindow)) {
			continue
		}
		action, state := AuditAccessCertificateExpiring, "expires"
		if !cert.ExpiresAt.After(now) {
			action, state = AuditAccessCertificateExpired, "has expired"
		}
		log.Printf("[WARN] %s: the access certificate %s %s (%s): its registration certificates cannot be renewed until a new one is issued", wrp.Identifier, cert.SerialHex, state, cert.ExpiresAt.Format(time.RFC3339))
		done, err := s.accessCertificateWarned(wrp.Identifier, action, cert.SerialHex)
		if err != nil {
			return err
		}
		if done {
			continue
		}
		if err := repository.RecordAudit(s.repo, &model.AuditEntry{
			Timestamp:  now,
			Actor:      "system",
			Role:       "system",
			Action:     action,
			TargetType: "WRP",
			TargetID:   wrp.Identifier,
			Result:     "SUCCESS",
			Details: map[string]string{
				"serial":    cert.SerialHex,
				"expiresAt": cert.ExpiresAt.Format(time.RFC3339),
			},
		}); err != nil {
			return fmt.Errorf("recording the warning for %s: %w", wrp.Identifier, err)
		}
	}
	return nil
}

// latestAccessCertificate returns the access certificate of the organisation, not revoked, that
// ends last.
func latestAccessCertificate(wrp *model.WalletRelyingParty) (model.CertificateHistoryEntry, bool) {
	var best model.CertificateHistoryEntry
	found := false
	for _, c := range wrp.Certificates {
		if c.Type != "WRPAC" || certificateRevoked(c) {
			continue
		}
		if !found || c.ExpiresAt.After(best.ExpiresAt) {
			best, found = c, true
		}
	}
	return best, found
}

// accessCertificateWarned reports whether the audit log already holds the warning for this access
// certificate and state.
func (s *Service) accessCertificateWarned(wrpID, action, serial string) (bool, error) {
	rows, err := s.repo.ListAudit(repository.AuditFilter{Action: action, TargetID: wrpID})
	if err != nil {
		return false, fmt.Errorf("reading the audit log: %w", err)
	}
	for _, r := range rows {
		if r.Details["serial"] == serial {
			return true, nil
		}
	}
	return false, nil
}

// noteRenewalHeld records, once for each certificate, that a renewal was left to an operator.
func (s *Service) noteRenewalHeld(wrp *model.WalletRelyingParty, m MeasuredUse, now time.Time) {
	var cert *StatusListRecord
	for i := range s.statusRegistry.Entries {
		e := &s.statusRegistry.Entries[i]
		if e.WRPID == wrp.Identifier && !e.Revoked && e.key() == (certKey{m.ServiceID, m.IntendedUseID, m.IntermediaryID}) {
			cert = e
			break
		}
	}
	id, expires := "", ""
	if cert != nil {
		id, expires = cert.WRPRCID, cert.ExpiresAt.Format(time.RFC3339)
	}
	log.Printf("[WARN] %s: the registration certificate for %s is not renewed: its content is not the one it certified and an operator measure is in force; an operator must confirm it", wrp.Identifier, m.describe())
	rows, err := s.repo.ListAudit(repository.AuditFilter{Action: AuditRenewalHeld, TargetID: wrp.Identifier})
	if err != nil {
		log.Printf("[ERROR] reading the audit log: %v", err)
		return
	}
	for _, r := range rows {
		if r.Details["certificateId"] == id && r.Details["serviceId"] == m.ServiceID && r.Details["intendedUseId"] == m.IntendedUseID && r.Details["intermediaryId"] == m.IntermediaryID {
			return
		}
	}
	repository.TryAudit(s.repo, &model.AuditEntry{
		Timestamp:  now,
		Actor:      "system",
		Role:       "system",
		Action:     AuditRenewalHeld,
		TargetType: "WRP",
		TargetID:   wrp.Identifier,
		Result:     "SUCCESS",
		Details: map[string]string{
			"certificateId":  id,
			"serviceId":      m.ServiceID,
			"intendedUseId":  m.IntendedUseID,
			"intermediaryId": m.IntermediaryID,
			"expiresAt":      expires,
		},
	})
}

// Reasons recorded with AuditRenewalBlocked.
const (
	renewalBlockedNoAccessCertificate = "no_valid_access_certificate"
	renewalBlockedOtherIdentifier     = "does_not_name_organisation"
)

// noteRenewalBlocked records that the renewal left the registration certificates of an organisation
// as they are because no access certificate can sign the new ones: it has none that is valid, or the
// one it has does not name the organisation as its record does. Nothing is issued in the background
// in either case; a change that an operator accepts issues an access certificate. The log line is
// written at each run, the audit row once for each access certificate and reason, so that the
// certificates do not expire without a trace.
func (s *Service) noteRenewalBlocked(wrpID string) {
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		log.Printf("[ERROR] %s: renewal blocked, the organisation cannot be read: %v", wrpID, err)
		return
	}
	reason, serial := renewalBlockedNoAccessCertificate, ""
	if cert := s.usableAccessCertificate(wrp); cert != nil {
		reason, serial = renewalBlockedOtherIdentifier, s.getActiveWRPACSerial(*wrp)
	}
	log.Printf("[WARN] %s: its registration certificates are due but cannot be renewed (%s): they will expire unless an operator accepts a change of the organisation, which issues a new access certificate", wrpID, reason)
	rows, err := s.repo.ListAudit(repository.AuditFilter{Action: AuditRenewalBlocked, TargetID: wrpID})
	if err != nil {
		log.Printf("[ERROR] reading the audit log: %v", err)
		return
	}
	for _, r := range rows {
		if r.Details["reason"] == reason && r.Details["serial"] == serial {
			return
		}
	}
	repository.TryAudit(s.repo, &model.AuditEntry{
		Timestamp:  s.now(),
		Actor:      "system",
		Role:       "system",
		Action:     AuditRenewalBlocked,
		TargetType: "WRP",
		TargetID:   wrpID,
		Result:     "SUCCESS",
		Details:    map[string]string{"reason": reason, "serial": serial},
	})
}

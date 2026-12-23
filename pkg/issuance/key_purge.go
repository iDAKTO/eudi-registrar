// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Reasons recorded in the audit log when a stored private key is purged.
const (
	KeyPurgeReasonRetention = "retention_period_elapsed"
	KeyPurgeReasonNotValid  = "certificate_no_longer_valid"
)

// keyPurgeInterval is the period of the background purge of stored private keys.
const keyPurgeInterval = time.Hour

// PurgeStoredKeys deletes the WRPAC private keys the registrar still holds for
// delivery when they must not be delivered any more:
//
//   - the certificate is revoked or expired, whatever its age;
//   - the key was not downloaded within the retention period (security.keyRetentionDays,
//     counted from the issuance of the certificate). A retention of zero or less disables
//     this rule only.
//
// A key is delivered once and deleted on delivery, so only the certificates whose key was
// never delivered are examined. It returns the number of keys deleted.
func (s *Service) PurgeStoredKeys(now time.Time) (int, error) {
	if s.repo == nil {
		return 0, nil
	}
	var retention time.Duration
	if s.cfg != nil && s.cfg.Security.KeyRetentionDays > 0 {
		retention = time.Duration(s.cfg.Security.KeyRetentionDays) * 24 * time.Hour
	}

	wrps, _, err := s.repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return 0, err
	}

	purged := 0
	var firstErr error
	for _, wrp := range wrps {
		for _, cert := range wrp.Certificates {
			if cert.Type != "WRPAC" || cert.SerialHex == "" || cert.KeyDeliveredAt != nil {
				continue
			}
			reason := keyPurgeReason(cert, now, retention)
			if reason == "" {
				continue
			}
			// Atomic read-and-delete: a download in progress and the purge cannot both win.
			if _, err := s.repo.TakeWRPACKeyEnc(wrp.Identifier, cert.SerialHex); err != nil {
				if !errors.Is(err, repository.ErrNotFound) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			purged++
			if err := s.repo.LogAudit(&model.AuditEntry{
				Timestamp:  now.UTC(),
				Actor:      "system",
				Role:       "system",
				Action:     "WRPAC_KEY_PURGED",
				TargetType: "CERTIFICATE",
				TargetID:   cert.SerialHex,
				Details: map[string]string{
					"wrp":    wrp.Identifier,
					"reason": reason,
				},
			}); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return purged, firstErr
}

// keyPurgeReason says why the stored key of a certificate must be deleted, or "" to keep it.
func keyPurgeReason(cert model.CertificateHistoryEntry, now time.Time, retention time.Duration) string {
	if cert.Status == "REVOKED" || cert.Status == "EXPIRED" || cert.RevokedAt != nil ||
		(!cert.ExpiresAt.IsZero() && !cert.ExpiresAt.After(now)) {
		return KeyPurgeReasonNotValid
	}
	if retention > 0 && !cert.IssuedAt.IsZero() && now.Sub(cert.IssuedAt) > retention {
		return KeyPurgeReasonRetention
	}
	return ""
}

// StartKeyPurger purges the stored private keys once at start-up, then every hour, until
// ctx is cancelled. The returned channel is closed when the background worker has stopped,
// after the purge it was running, if any, has finished: the caller waits on it at shutdown,
// before it closes the storage the purge uses.
func (s *Service) StartKeyPurger(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	run := func() {
		n, err := s.PurgeStoredKeys(time.Now())
		if err != nil {
			log.Printf("[ERROR] Purge of stored private keys: %v", err)
		}
		if n > 0 {
			log.Printf("Purged %d stored private key(s) that can no longer be delivered", n)
		}
	}
	go func() {
		defer close(done)
		run()
		ticker := time.NewTicker(keyPurgeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
	return done
}

// purgeRevokedKey deletes the stored private key of a certificate that has just been revoked, so
// that it cannot be downloaded in the time before the periodic purge. A key already delivered or
// deleted is not an error. The deletion is audited like the periodic one.
func purgeRevokedKey(repo repository.Repository, wrpID, serialHex string, at time.Time) error {
	if _, err := repo.TakeWRPACKeyEnc(wrpID, serialHex); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("deleting the stored key of revoked WRPAC %s: %w", serialHex, err)
	}
	if err := repo.LogAudit(&model.AuditEntry{
		Timestamp:  at.UTC(),
		Actor:      "system",
		Role:       "system",
		Action:     "WRPAC_KEY_PURGED",
		TargetType: "CERTIFICATE",
		TargetID:   serialHex,
		Details: map[string]string{
			"wrp":    wrpID,
			"reason": KeyPurgeReasonNotValid,
		},
	}); err != nil {
		log.Printf("[ERROR] Audit of the deletion of the key of WRPAC %s: %v", serialHex, err)
	}
	return nil
}

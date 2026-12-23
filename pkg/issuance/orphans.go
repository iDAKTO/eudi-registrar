// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"fmt"
	"log"
	"math/big"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// issuedInApplication holds the certificates that one application issued before its transaction.
// The signer may be remote and cannot take a certificate back: when the transaction fails and the
// application is started again, the certificates that are still right are used again instead of
// issuing new ones, and what never reaches the register is revoked once the application ends.
type issuedInApplication struct {
	wrpac  *issuedWRPAC
	wrprcs []*issuedWRPRC
	// committedAt is set when a transaction wrote the application: nothing issued is lost then
	// except what that transaction did not record.
	committed bool
	// recorded lists the certificates the committed transaction wrote.
	recordedWRPAC  string
	recordedWRPRCs map[string]bool
	// outcomeUnknown is set when a commit failed and may have succeeded: nothing is revoked then.
	outcomeUnknown bool
}

type issuedWRPAC struct {
	res    *crypto.WRPACCertificateResult
	digest string
	csr    string
	encKey []byte
}

type issuedWRPRC struct {
	key         certKey
	digest      string
	wrpacSerial string
	id          string
	token       string
	idx         int
	// signed is false while the position is taken and the token is not signed yet.
	signed bool
}

// reusableWRPAC returns the access certificate issued earlier in this application when it certifies
// the same content and the same key (the same CSR, or none).
func (c *issuedInApplication) reusableWRPAC(digest, csr string) *issuedWRPAC {
	if c.wrpac != nil && c.wrpac.digest == digest && c.wrpac.csr == csr {
		return c.wrpac
	}
	return nil
}

// reusableWRPRC returns the registration certificate issued earlier in this application for the
// same target, with the same content, under the same access certificate.
func (c *issuedInApplication) reusableWRPRC(key certKey, digest, wrpacSerial string) *issuedWRPRC {
	for _, w := range c.wrprcs {
		if w.signed && w.key == key && w.digest == digest && w.wrpacSerial == wrpacSerial {
			return w
		}
	}
	return nil
}

// settleOrphans revokes the certificates an application issued that its register write does not
// hold: the application ended in an error after it signed, or a retry no longer needed a
// certificate it had signed. A registration certificate is revoked in the status list (a position
// that was published as revoked is never used again). An access certificate is put on the CRL when
// this registrar signs it; with a remote signer, which signs the CRL itself, the serial is logged
// and audited so that an operator has it revoked there. The caller holds s.mu.
func (s *Service) settleOrphans(in *applyInput, wrpID string) {
	c := in.issued
	if c == nil || c.outcomeUnknown {
		if c != nil && (c.wrpac != nil || len(c.wrprcs) > 0) {
			log.Printf("[ERROR] %s: the outcome of the write is unknown: the certificates issued by this application were not revoked, check the register", wrpID)
		}
		return
	}
	var staged []StatusListRecord
	for _, w := range c.wrprcs {
		if !w.signed || (c.committed && c.recordedWRPRCs[w.id]) {
			continue
		}
		staged = append(staged, StatusListRecord{Idx: w.idx, WRPID: wrpID, ServiceID: w.key.ServiceID, IntendedUseID: w.key.IntendedUseID, IntermediaryID: w.key.IntermediaryID, WRPRCID: w.id, Revoked: true})
	}
	var orphanWRPAC *issuedWRPAC
	if c.wrpac != nil && !(c.committed && c.recordedWRPAC == c.wrpac.res.SerialHex) {
		orphanWRPAC = c.wrpac
	}
	if len(staged) == 0 && orphanWRPAC == nil {
		return
	}
	now := s.now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if len(staged) > 0 {
		result := "revoked in the status list"
		if err := s.revokeOrphanTokens(ctx, staged, now); err != nil {
			result = "not revoked"
			for _, e := range staged {
				log.Printf("[ERROR] %s: the registration certificate %s (status list position %d) was signed and not recorded, and could not be revoked: %v", wrpID, e.WRPRCID, e.Idx, err)
			}
		}
		for _, e := range staged {
			s.auditOrphan(wrpID, "WRPRC", e.WRPRCID, fmt.Sprintf("status list position %d", e.Idx), result, now)
		}
	}
	if orphanWRPAC != nil {
		serial := orphanWRPAC.res.SerialHex
		revoked := false
		if s.caLoader != nil && s.caLoader.WRPACCA != nil && s.caLoader.WRPACCA.PrivateKey != nil {
			if err := s.revokeOrphanWRPAC(ctx, wrpID, orphanWRPAC.res, now); err != nil {
				log.Printf("[ERROR] %s: the access certificate %s was signed and not recorded, and could not be revoked: %v", wrpID, serial, err)
			} else {
				revoked = true
			}
		} else {
			log.Printf("[ERROR] %s: the access certificate %s was signed and not recorded: have it revoked at the signer", wrpID, serial)
		}
		result := "not revoked: revoke it at the signer"
		if revoked {
			result = "revoked on the CRL"
		}
		s.auditOrphan(wrpID, "WRPAC", serial, "", result, now)
	}
}

// revokeOrphanTokens publishes a status list in which the given positions are revoked.
func (s *Service) revokeOrphanTokens(ctx context.Context, staged []StatusListRecord, now time.Time) error {
	jwt, err := s.buildStatusList(ctx, staged)
	if err != nil {
		return err
	}
	if err := s.repo.SaveStatusList(&model.StatusListRecord{ID: "wrprc", CurrentJWT: jwt, UpdatedAt: now}); err != nil {
		return err
	}
	s.setCachedStatusList(jwt, now)
	for _, e := range staged {
		e.RevokedAt = &now
		e.Reason = "Signed and not recorded"
		s.statusRegistry.Entries = append(s.statusRegistry.Entries, e)
	}
	return nil
}

// revokeOrphanWRPAC puts the serial of an access certificate that was signed and not recorded on
// the CRL.
func (s *Service) revokeOrphanWRPAC(ctx context.Context, wrpID string, res *crypto.WRPACCertificateResult, now time.Time) error {
	number := s.crlRegistry.CRLNumber
	if dbCRL, err := s.repo.GetCRL("WRPAC"); err == nil && dbCRL != nil && dbCRL.CRLNumber > number {
		number = dbCRL.CRLNumber
	}
	number++
	serial := new(big.Int)
	serial.SetString(res.SerialHex, 16)
	entries, err := s.buildMonotonicCRLEntries(ctx, now, []crypto.RevokedCertRecord{{
		SerialNumber: serial, RevocationTime: now, ReasonCode: 4, ExpiresAt: res.Certificate.NotAfter,
	}})
	if err != nil {
		return err
	}
	crl, err := crypto.GenerateWRPACCRLAt(s.caLoader.WRPACCA, entries, number, now)
	if err != nil {
		return err
	}
	this := now.Truncate(time.Second)
	if err := s.repo.SaveCRL(&model.CRLRecord{
		ID: "crl-wrpac", CAID: "WRPAC", CRLNumber: number, CRLBytes: crl.DER, CRLPEM: string(crl.PEM),
		ThisUpdate: this, NextUpdate: this.Add(24 * time.Hour), UpdatedAt: now,
	}); err != nil {
		return err
	}
	s.setCachedCRL(crl.DER, crl.PEM, time.Time{})
	s.crlRegistry.Revoked = append(s.crlRegistry.Revoked, RevokedWRPAC{WRPID: wrpID, SerialHex: res.SerialHex, RevokedAt: now, ExpiresAt: res.Certificate.NotAfter, Reason: 4})
	s.crlRegistry.CRLNumber = number
	return nil
}

func (s *Service) auditOrphan(wrpID, certType, id, detail, result string, now time.Time) {
	repository.TryAudit(s.repo, &model.AuditEntry{
		Timestamp:  now,
		Actor:      "system",
		Role:       "system",
		Action:     "ORPHAN_CERTIFICATE",
		TargetType: "WRP",
		TargetID:   wrpID,
		Result:     "FAILURE",
		Details:    map[string]string{"type": certType, "id": id, "detail": detail, "outcome": result},
	})
}

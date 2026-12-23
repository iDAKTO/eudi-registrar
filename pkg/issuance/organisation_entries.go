// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"errors"
	"fmt"
	"log"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// recordFromCertificate builds the status registry entry of a registration certificate recorded in
// the certificate history of an organisation: the status index and the intermediary come from the
// stored token, the rest from the history entry. resolveIntermediary maps the organisation
// identifier that the token carries to the registry identifier of the intermediary. ok is false when
// the certificate has no usable stored token (nothing can be revoked later without its index: this
// is the case of sample records that list a certificate that was never issued). An error is returned
// only when the storage failed, which must not look like a missing token.
func (s *Service) recordFromCertificate(wrp *model.WalletRelyingParty, cert model.CertificateHistoryEntry, resolveIntermediary func(sub string) string) (rec StatusListRecord, ok bool, err error) {
	jws, err := s.repo.GetWRPRCJWS(wrp.Identifier, cert.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return rec, false, fmt.Errorf("reading the stored WRPRC %s of %s: %w", cert.ID, wrp.Identifier, err)
	}
	if err != nil || len(jws) == 0 {
		return rec, false, nil
	}
	idx, intermediarySub, err := parseStoredWRPRC(jws)
	if err != nil {
		log.Printf("[WARN] status registry: WRPRC %s of %s: %v, skipped", cert.ID, wrp.Identifier, err)
		return rec, false, nil
	}
	rec = StatusListRecord{
		Idx:            idx,
		WRPID:          wrp.Identifier,
		ServiceID:      cert.ServiceID,
		IntendedUseID:  cert.IUseID,
		IntermediaryID: cert.IntermediaryID,
		WRPRCID:        cert.ID,
		IssuedAt:       cert.IssuedAt,
		ExpiresAt:      cert.ExpiresAt,
	}
	if rec.IntermediaryID == "" && intermediarySub != "" {
		rec.IntermediaryID = resolveIntermediary(intermediarySub)
		if rec.IntermediaryID == "" {
			rec.IntermediaryID = intermediarySub
		}
	}
	if certificateRevoked(cert) {
		rec.Revoked = true
		rec.RevokedAt = cert.RevokedAt
		rec.Reason = "Revoked (restored from the certificate history)"
	}
	return rec, true, nil
}

func certificateRevoked(c model.CertificateHistoryEntry) bool {
	return c.Status == "REVOKED" || c.RevokedAt != nil
}

// syncOrganisationEntries brings the registry entries of one organisation in line with its
// certificate history, which is stored with the record and written in the same transaction as every
// issuance and revocation. Several replicas (or several services on one store) each hold a registry
// in memory; the registry of a replica does not know what another one issued or revoked. The
// certificates to revoke and to issue are therefore worked out from the record that is about to be
// written, and the write is refused when that record is no longer the stored one (the version
// check of SaveWRP): no change is ever based on a list that is older than the record it saves.
//
// An entry that the history holds and the registry does not is added; an entry the history
// records as revoked is marked revoked. The caller holds s.mu.
func (s *Service) syncOrganisationEntries(wrp *model.WalletRelyingParty) error {
	if wrp == nil || s.repo == nil || s.statusRegistry == nil {
		return nil
	}
	known := make(map[string]int)
	for i, e := range s.statusRegistry.Entries {
		if e.WRPID == wrp.Identifier {
			known[e.WRPRCID] = i
		}
	}
	var intermediaries map[string]string
	resolve := func(sub string) string {
		if intermediaries == nil {
			intermediaries = make(map[string]string)
			if wrps, _, err := s.repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true}); err == nil {
				for _, w := range wrps {
					if w.IsIntermediary {
						intermediaries[w.ComputeOrganizationIdentifier()] = w.Identifier
					}
				}
			}
		}
		return intermediaries[sub]
	}
	for _, cert := range wrp.Certificates {
		if cert.Type != "WRPRC" || cert.ID == "" {
			continue
		}
		if i, ok := known[cert.ID]; ok {
			e := &s.statusRegistry.Entries[i]
			if !e.Revoked && certificateRevoked(cert) {
				e.Revoked = true
				e.RevokedAt = cert.RevokedAt
				e.Reason = "Revoked (read from the certificate history)"
			}
			continue
		}
		rec, ok, err := s.recordFromCertificate(wrp, cert, resolve)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		s.statusRegistry.Entries = append(s.statusRegistry.Entries, rec)
		if rec.Idx >= s.statusRegistry.LastIndex {
			s.statusRegistry.LastIndex = rec.Idx + 1
		}
	}
	return nil
}

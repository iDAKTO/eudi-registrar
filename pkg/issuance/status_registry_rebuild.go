// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"strings"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/repository"
)

// rebuildStatusRegistry completes the in-memory status registry with every WRPRC recorded
// in the registry of relying parties that it does not know yet.
//
// The registry drives the revocation of replaced and removed WRPRCs. It is persisted in a
// file only with the file repository: with PostgreSQL it would be empty after a restart, and
// the next accepted change would issue new WRPRCs while leaving the previous ones valid.
// The durable source is the same in both modes: the certificate history of each relying
// party and the signed WRPRC, which carries its status index.
//
// The caller holds s.mu. It returns the number of entries added.
func (s *Service) rebuildStatusRegistry() (int, error) {
	if s.repo == nil || s.statusRegistry == nil {
		return 0, nil
	}
	known := make(map[string]bool, len(s.statusRegistry.Entries))
	for _, e := range s.statusRegistry.Entries {
		known[e.WRPRCID] = true
	}

	wrps, _, err := s.repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return 0, err
	}

	// The intermediary of a certificate is recorded in the token by its organisation identifier.
	intermediaryByOrgID := make(map[string]string)
	for _, wrp := range wrps {
		if wrp.IsIntermediary {
			intermediaryByOrgID[wrp.ComputeOrganizationIdentifier()] = wrp.Identifier
		}
	}

	added, unreadable := 0, 0
	for _, wrp := range wrps {
		for _, cert := range wrp.Certificates {
			if cert.Type != "WRPRC" || cert.ID == "" || known[cert.ID] {
				continue
			}
			rec, ok, err := s.recordFromCertificate(wrp, cert, func(sub string) string { return intermediaryByOrgID[sub] })
			if err != nil {
				// A transient error must not look like a missing token: entries would be lost
				// without anyone noticing. Start-up stops instead.
				return added, err
			}
			if !ok {
				unreadable++
				continue
			}
			s.statusRegistry.Entries = append(s.statusRegistry.Entries, rec)
			known[cert.ID] = true
			if rec.Idx >= s.statusRegistry.LastIndex {
				s.statusRegistry.LastIndex = rec.Idx + 1
			}
			added++
		}
	}
	if unreadable > 0 {
		// Information, not a fault: the sample organisations of the demonstration data list
		// certificates that were never issued, so they have no token and no status entry.
		log.Printf("Status registry: %d WRPRC(s) listed in the certificate history have no stored token, so no status entry. Sample records of the demonstration data list certificates that were never issued; on any other data, check that the tokens are in the storage", unreadable)
	}
	return added, nil
}

// parseStoredWRPRC reads the status-list index and the intermediary (organisation identifier, empty
// when there is none) from the payload of a signed WRPRC. The token comes from the registrar's own
// storage: its signature is not checked here.
func parseStoredWRPRC(jws []byte) (idx int, intermediarySub string, err error) {
	parts := strings.Split(strings.TrimSpace(string(jws)), ".")
	if len(parts) != 3 {
		return 0, "", errors.New("stored WRPRC is not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, "", errors.New("stored WRPRC has an invalid payload encoding")
	}
	var claims struct {
		Status       any `json:"status"`
		Intermediary *struct {
			Sub string `json:"sub"`
		} `json:"intermediary"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return 0, "", errors.New("stored WRPRC has an invalid payload")
	}
	idx, _, err = crypto.ParseWRPRCStatus(claims.Status)
	if err != nil {
		return 0, "", err
	}
	if claims.Intermediary != nil {
		intermediarySub = claims.Intermediary.Sub
	}
	return idx, intermediarySub, nil
}

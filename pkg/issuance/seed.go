// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"strings"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// SeedRealCertificates inspects all WRPs in the repository.
// If any WRP contains fictive certificates (e.g. serialHex starting with "wrprc-token" or demo hexes),
// it re-issues real WRPAC X.509 certificates and WRPRC JAdES tokens signed by the actual CA/signers.
func SeedRealCertificates(svc *Service, repo repository.Repository, caLoader *crypto.CALoader, cfg *config.Config) error {
	wrps, _, err := repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return fmt.Errorf("listing WRPs for seed: %w", err)
	}

	publicURL := cfg.Server.PublicURL
	now := time.Now().UTC()

	for _, wrp := range wrps {
		// Rule: Startup must NEVER re-issue certificates or generate keys for registered WRPs (WORKFLOW.md §5).
		// If a WRP already has valid real WRPAC certificates stored on disk, skip it unconditionally.
		hasRealCerts := false
		for _, cert := range wrp.Certificates {
			if cert.Type == "WRPAC" && cert.SerialHex != "" && !isFictiveSerial(cert.SerialHex) {
				if _, err := repo.GetWRPACCert(wrp.Identifier, cert.SerialHex); err == nil {
					hasRealCerts = true
					break
				}
			}
		}
		if hasRealCerts {
			continue
		}

		// The seed starts the certificate history again: an organisation under an operator measure is
		// not seeded, so that a withdrawn certificate is never issued again by it.
		if len(OperatorHolds(wrp)) > 0 {
			log.Printf("Seeding skipped for WRP %s: an operator measure is recorded on its certificates", wrp.Identifier)
			continue
		}

		needsRegen := false

		// Check if certificates are missing or contain fictive serials
		if len(wrp.Certificates) == 0 {
			needsRegen = true
		} else {
			for _, cert := range wrp.Certificates {
				if cert.Type == "WRPAC" {
					if isFictiveSerial(cert.SerialHex) || isFictiveSerial(cert.ID) {
						needsRegen = true
						break
					}
					if _, err := repo.GetWRPACCert(wrp.Identifier, cert.SerialHex); err != nil {
						needsRegen = true
						break
					}
				}
				if cert.Type == "WRPRC" {
					if isFictiveSerial(cert.ID) {
						needsRegen = true
						break
					}
					if _, err := repo.GetWRPRCJWS(wrp.Identifier, cert.ID); err != nil {
						needsRegen = true
						break
					}
				}
			}
		}

		if !needsRegen {
			continue
		}

		log.Printf("Seeding real cryptographic certificates for WRP %s (%s)...", wrp.Identifier, wrp.LegalName)

		// 1. Issue WRPAC in memory
		wrp.RegistryURI = fmt.Sprintf("%s/wrp/%s", publicURL, wrp.Identifier)
		wrpacRes, err := svc.issuer.IssueWRPAC(context.Background(), wrp, publicURL, 365)
		if err != nil {
			return fmt.Errorf("seeding WRPAC for %s: %w", wrp.Identifier, err)
		}

		kek := cfg.Security.KEKSecret
		encKey, err := crypto.EncryptKeyAESGCM(wrpacRes.PrivateKey, kek, wrp.Identifier, wrpacRes.SerialHex)
		if err != nil {
			return fmt.Errorf("encrypting seed WRPAC key: %w", err)
		}

		primarySrvID := ""
		if len(wrp.Services) > 0 {
			primarySrvID = wrp.Services[0].ServiceIdentifier
		}

		// Reset certificates list with real WRPAC
		wrp.Certificates = []model.CertificateHistoryEntry{
			{
				ID:        fmt.Sprintf("wrpac-%s", wrpacRes.SerialHex),
				Type:      "WRPAC",
				ServiceID: primarySrvID,
				SerialHex: wrpacRes.SerialHex,
				IssuedAt:  now,
				ExpiresAt: now.AddDate(1, 0, 0),
				Status:    "VALID",
			},
		}

		var wrpacOld *crypto.WRPACCertificateResult
		if wrp.Identifier == "FR-SIREN-000000018" {
			caNotBefore := caLoader.WRPACCA.Certificate.NotBefore
			// Dates must be strictly after CA notBefore: emit at seed loading, then revoke superseded right after
			tIssuedOld := caNotBefore.Add(1 * time.Minute)
			if now.After(caNotBefore.Add(2 * time.Minute)) {
				tIssuedOld = now.Add(-2 * time.Minute)
				if tIssuedOld.Before(caNotBefore) {
					tIssuedOld = caNotBefore.Add(1 * time.Minute)
				}
			}
			tRev := tIssuedOld.Add(1 * time.Minute)

			// Real previous WRPAC certificate issued by the real CA
			resOld, err := svc.issuer.IssueWRPAC(context.Background(), wrp, publicURL, 365)
			if err == nil {
				wrpacOld = resOld
				wrp.Certificates = append(wrp.Certificates, model.CertificateHistoryEntry{
					ID:        fmt.Sprintf("wrpac-%s", wrpacOld.SerialHex),
					Type:      "WRPAC",
					ServiceID: primarySrvID,
					SerialHex: wrpacOld.SerialHex,
					IssuedAt:  tIssuedOld,
					ExpiresAt: tIssuedOld.AddDate(1, 0, 0),
					Status:    "REVOKED",
					RevokedAt: &tRev,
				})
				// Revocation with reason code 4 (superseded) per RFC 5280
				svc.crlRegistry.Revoked = append(svc.crlRegistry.Revoked, RevokedWRPAC{
					WRPID:     wrp.Identifier,
					SerialHex: wrpacOld.SerialHex,
					RevokedAt: tRev,
					ExpiresAt: tIssuedOld.AddDate(1, 0, 0),
					Reason:    4, // 4 = superseded
				})
			}
		}

		type seedToken struct {
			wrprcID string
			jwt     string
		}
		var stagedTokens []seedToken
		var stagedStatusList []StatusListRecord

		targets, err := svc.wrprcTargets(wrp)
		if err != nil {
			return fmt.Errorf("listing the seed registration certificates of %s: %w", wrp.Identifier, err)
		}
		listSize, err := svc.statusListSize()
		if err != nil {
			return err
		}
		for _, t := range targets {
			// Indices come from the repository's allocator, like any other issuance.
			idx, err := svc.allocateStatusIndex(context.Background(), listSize)
			if err != nil {
				return fmt.Errorf("seeding WRPRC for %s: %w", wrp.Identifier, err)
			}
			if idx >= svc.statusRegistry.LastIndex {
				svc.statusRegistry.LastIndex = idx + 1
			}

			wrprcID := crypto.GenerateUUIDv4()
			jwtToken, err := svc.issuer.SignWRPRC(context.Background(), wrp, &t.service, t.use, idx, publicURL, wrpacRes.Certificate, t.intermediary, wrprcID)
			if err != nil {
				return fmt.Errorf("seeding WRPRC for %s/%s: %w", wrp.Identifier, t.key.describe(), err)
			}

			stagedTokens = append(stagedTokens, seedToken{wrprcID: wrprcID, jwt: jwtToken})
			stagedStatusList = append(stagedStatusList, StatusListRecord{
				Idx:            idx,
				WRPID:          wrp.Identifier,
				ServiceID:      t.key.ServiceID,
				IntendedUseID:  t.key.IntendedUseID,
				IntermediaryID: t.key.IntermediaryID,
				WRPRCID:        wrprcID,
				IssuedAt:       now,
				ExpiresAt:      now.AddDate(1, 0, 0),
				Revoked:        false,
			})
			wrp.Certificates = append(wrp.Certificates, model.CertificateHistoryEntry{
				ID:        wrprcID,
				Type:      "WRPRC",
				ServiceID: t.key.ServiceID,
				IUseID:    t.key.IntendedUseID,
				IssuedAt:  now,
				ExpiresAt: now.AddDate(1, 0, 0),
				Status:    "VALID",
			})
		}

		wrp.UpdatedAt = now

		// Atomic write in foreign-key order: wrp_entities -> certificates -> encrypted_keys -> wrprc_tokens
		err = repo.WithTx(context.Background(), func(txRepo repository.Repository) error {
			// 1. wrp_entities & wrp_versions
			if err := txRepo.SaveWRP(wrp); err != nil {
				return fmt.Errorf("saving seed WRP %s: %w", wrp.Identifier, err)
			}
			// 2. certificates
			if err := txRepo.SaveWRPACCert(wrp.Identifier, wrpacRes.SerialHex, wrpacRes.CertPEM, wrpacRes.ChainPEM); err != nil {
				return fmt.Errorf("saving seed WRPAC for %s: %w", wrp.Identifier, err)
			}
			if wrpacOld != nil {
				_ = txRepo.SaveWRPACCert(wrp.Identifier, wrpacOld.SerialHex, wrpacOld.CertPEM, wrpacOld.ChainPEM)
			}
			// 3. encrypted_keys
			if err := txRepo.SaveWRPACKeyEnc(wrp.Identifier, wrpacRes.SerialHex, encKey); err != nil {
				return fmt.Errorf("saving encrypted seed WRPAC key: %w", err)
			}
			// 4. wrprc_tokens
			for _, tok := range stagedTokens {
				if err := txRepo.SaveWRPRCJWS(wrp.Identifier, tok.wrprcID, []byte(tok.jwt)); err != nil {
					return fmt.Errorf("saving seed WRPRC token: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}

		svc.statusRegistry.Entries = append(svc.statusRegistry.Entries, stagedStatusList...)

		// A sample organisation that is suspended or cancelled has its certificates revoked like a
		// real one: its access certificate is on the CRL and its registration certificates are
		// revoked in the status list.
		switch model.CanonicalWRPStatus(wrp.Status) {
		case model.WRPStatusSuspended, model.WRPStatusCancelled:
			if err := svc.RevokeAllForWRP(wrp.Identifier, "Sample organisation that is not registered", "system"); err != nil {
				return fmt.Errorf("revoking the certificates of the seed organisation %s: %w", wrp.Identifier, err)
			}
		}
	}

	if err := svc.saveRegistries(); err != nil {
		return fmt.Errorf("saving seed registries: %w", err)
	}
	if err := svc.regenerateAllPublished(); err != nil {
		return fmt.Errorf("regenerating seed published lists: %w", err)
	}

	return nil
}

// CheckIssuedCertificatesPublicURL inspects existing certificates and logs a warning
// if any certificate was issued with an URL not starting with REGISTRAR_PUBLIC_URL.
func CheckIssuedCertificatesPublicURL(repo repository.Repository, publicURL string) {
	wrps, _, err := repo.ListWRPs(repository.WRPFilter{SkipUnreadable: true})
	if err != nil {
		return
	}

	for _, wrp := range wrps {
		for _, cert := range wrp.Certificates {
			if cert.Type == "WRPAC" && cert.Status == "VALID" {
				certBytes, err := repo.GetWRPACCert(wrp.Identifier, cert.SerialHex)
				if err == nil {
					block, _ := pem.Decode(certBytes)
					if block != nil {
						parsed, err := x509.ParseCertificate(block.Bytes)
						if err == nil {
							for _, dp := range parsed.CRLDistributionPoints {
								if !strings.HasPrefix(dp, publicURL) {
									log.Printf("WARNING: Certificate %s in WRP %s contains CRL DP (%s) that does not start with REGISTRAR_PUBLIC_URL (%s). With the file storage, starting again from an empty data directory issues them again with the current address.", cert.SerialHex, wrp.Identifier, dp, publicURL)
								}
							}
						}
					}
				}
			}
		}
	}
}

func isFictiveSerial(s string) bool {
	if s == "" {
		return false
	}
	fictives := []string{
		"wrprc-token-01",
		"wrprc-token-02",
		"4a2b1c8f",
		"10023a4b",
		"cert-wrpac-current",
		"cert-wrpac-revoked-01",
		"cert-wrprc-01",
	}
	for _, f := range fictives {
		if strings.EqualFold(s, f) {
			return true
		}
	}
	return false
}

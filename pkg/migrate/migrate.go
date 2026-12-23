// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// MigrationReport holds metrics and checksums before and after file-to-db migration.
type MigrationReport struct {
	WRPCountBefore         int               `json:"wrp_count_before"`
	WRPCountAfter          int               `json:"wrp_count_after"`
	WRPVersionsBefore      int               `json:"wrp_versions_before"`
	WRPVersionsAfter       int               `json:"wrp_versions_after"`
	RequestsBefore         int               `json:"requests_before"`
	RequestsAfter          int               `json:"requests_after"`
	UsersByRoleBefore      map[string]int    `json:"users_by_role_before"`
	UsersByRoleAfter       map[string]int    `json:"users_by_role_after"`
	CertificatesBefore     int               `json:"certificates_before"`
	CertificatesAfter      int               `json:"certificates_after"`
	CertificatesSHA256     map[string]string `json:"certificates_sha256"` // serial -> sha256
	WRPRCTokensBefore      int               `json:"wrprc_tokens_before"`
	WRPRCTokensAfter       int               `json:"wrprc_tokens_after"`
	WRPRCSHA256            map[string]string `json:"wrprc_sha256"` // id -> sha256
	StatusListSHA256Before string            `json:"status_list_sha256_before"`
	StatusListSHA256After  string            `json:"status_list_sha256_after"`
	CRLSHA256Before        string            `json:"crl_sha256_before"`
	CRLSHA256After         string            `json:"crl_sha256_after"`
}

// RunFileMigration migrates all data from dataDir into the PostgreSQL repository idempotently.
func RunFileMigration(ctx context.Context, dataDir string, repo *repository.PostgresRepository, out io.Writer) (*MigrationReport, error) {
	if repo == nil {
		return nil, fmt.Errorf("postgres repository is required")
	}

	report := &MigrationReport{
		UsersByRoleBefore:  make(map[string]int),
		UsersByRoleAfter:   make(map[string]int),
		CertificatesSHA256: make(map[string]string),
		WRPRCSHA256:        make(map[string]string),
	}

	// 1. Scan WRPs & Versions
	wrpDir := filepath.Join(dataDir, "wrp")
	if entries, err := os.ReadDir(wrpDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				report.WRPCountBefore++
				wrpPath := filepath.Join(wrpDir, e.Name())
				data, err := os.ReadFile(wrpPath)
				if err != nil {
					continue
				}
				var wrp model.WalletRelyingParty
				if err := json.Unmarshal(data, &wrp); err == nil {
					if err := repo.SaveWRP(&wrp); err != nil {
						return nil, fmt.Errorf("saving WRP %s: %w", wrp.Identifier, err)
					}
				}
			} else if e.IsDir() {
				// Scan versions
				versionsDir := filepath.Join(wrpDir, e.Name(), "versions")
				if vEntries, vErr := os.ReadDir(versionsDir); vErr == nil {
					for _, ve := range vEntries {
						if strings.HasSuffix(ve.Name(), ".json") {
							report.WRPVersionsBefore++
							vData, vReadErr := os.ReadFile(filepath.Join(versionsDir, ve.Name()))
							if vReadErr != nil {
								continue
							}
							var vWRP model.WalletRelyingParty
							if err := json.Unmarshal(vData, &vWRP); err == nil {
								_ = repo.ArchiveWRPVersion(vWRP.Identifier, vWRP.Version, &vWRP)
							}
						}
					}
				}
			}
		}
	}

	// 2. Scan Requests & Mandate attachments
	reqDir := filepath.Join(dataDir, "requests")
	if entries, err := os.ReadDir(reqDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				report.RequestsBefore++
				data, err := os.ReadFile(filepath.Join(reqDir, e.Name()))
				if err != nil {
					continue
				}
				var req model.RegistrationRequest
				if err := json.Unmarshal(data, &req); err == nil {
					if err := repo.SaveRequest(&req); err != nil {
						return nil, fmt.Errorf("saving request %s: %w", req.RequestID, err)
					}

					// Check for mandate attachment in mandates/{reqID}/
					mandatesSubDir := filepath.Join(dataDir, "mandates", req.RequestID)
					if mEntries, mErr := os.ReadDir(mandatesSubDir); mErr == nil {
						for _, me := range mEntries {
							if !me.IsDir() {
								mData, mReadErr := os.ReadFile(filepath.Join(mandatesSubDir, me.Name()))
								if mReadErr == nil {
									mimeType := http.DetectContentType(mData)
									if strings.HasSuffix(strings.ToLower(me.Name()), ".pdf") {
										mimeType = "application/pdf"
									}
									hsh := sha256.Sum256(mData)
									att := &model.Attachment{
										ID:        fmt.Sprintf("att-%s-%x", req.RequestID, hsh[:8]),
										RequestID: req.RequestID,
										Filename:  me.Name(),
										MIMEType:  mimeType,
										SizeBytes: int64(len(mData)),
										SHA256:    hex.EncodeToString(hsh[:]),
										Data:      mData,
										CreatedAt: time.Now().UTC(),
									}
									_ = repo.SaveAttachment(att)
								}
							}
						}
					}
				}
			}
		}
	}

	// 3. Scan Users
	usersPath := filepath.Join(dataDir, "users.json")
	if data, err := os.ReadFile(usersPath); err == nil {
		var users []*model.User
		if err := json.Unmarshal(data, &users); err == nil {
			for _, u := range users {
				role := string(u.Role)
				if role == "" {
					role = model.RoleDeclarant
				}
				report.UsersByRoleBefore[role]++
				if u.ID == "" {
					u.ID = fmt.Sprintf("usr-%s", u.Username)
				}
				if u.Status == "" {
					u.Status = model.UserStatusActive
				}
				if err := repo.SaveUser(u); err != nil {
					return nil, fmt.Errorf("saving user %s: %w", u.Username, err)
				}
			}
		}
	}

	// 4. Scan Certificates & Keys
	certsBaseDir := filepath.Join(dataDir, "certs")
	if entries, err := os.ReadDir(certsBaseDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			wrpID := e.Name()

			// 4a. WRPAC certs
			wrpacDir := filepath.Join(certsBaseDir, wrpID, "wrpac")
			if cEntries, cErr := os.ReadDir(wrpacDir); cErr == nil {
				for _, ce := range cEntries {
					name := ce.Name()
					if strings.HasSuffix(name, ".crt") && !strings.HasSuffix(name, ".chain.crt") {
						serial := strings.TrimSuffix(name, ".crt")
						certData, cReadErr := os.ReadFile(filepath.Join(wrpacDir, name))
						if cReadErr != nil {
							continue
						}
						report.CertificatesBefore++
						hsh := sha256.Sum256(certData)
						report.CertificatesSHA256[serial] = hex.EncodeToString(hsh[:])

						chainData, _ := os.ReadFile(filepath.Join(wrpacDir, fmt.Sprintf("%s.chain.crt", serial)))
						_ = repo.SaveWRPACCert(wrpID, serial, certData, chainData)

						// Private key
						keyData, kErr := os.ReadFile(filepath.Join(wrpacDir, fmt.Sprintf("%s.key.enc", serial)))
						if kErr == nil && len(keyData) > 0 {
							_ = repo.SaveWRPACKeyEnc(wrpID, serial, keyData)
						}
					}
				}
			}

			// 4b. WRPRC tokens
			wrprcDir := filepath.Join(certsBaseDir, wrpID, "wrprc")
			if tEntries, tErr := os.ReadDir(wrprcDir); tErr == nil {
				for _, te := range tEntries {
					if strings.HasSuffix(te.Name(), ".jwt") {
						tokenID := strings.TrimSuffix(te.Name(), ".jwt")
						tokenData, tReadErr := os.ReadFile(filepath.Join(wrprcDir, te.Name()))
						if tReadErr != nil {
							continue
						}
						report.WRPRCTokensBefore++
						hsh := sha256.Sum256(tokenData)
						report.WRPRCSHA256[tokenID] = hex.EncodeToString(hsh[:])
						_ = repo.SaveWRPRCJWS(wrpID, tokenID, tokenData)
					}
				}
			}
		}
	}

	// 5. Scan Status List
	slJWTPath := filepath.Join(dataDir, "status", "wrprc.jwt")
	if slData, err := os.ReadFile(slJWTPath); err == nil {
		hsh := sha256.Sum256(slData)
		report.StatusListSHA256Before = hex.EncodeToString(hsh[:])
		_ = repo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: string(slData),
			UpdatedAt:  time.Now().UTC(),
		})
	}

	// 6. Scan CRL
	crlDERPath := filepath.Join(dataDir, "crl", "ca-wrpac.crl")
	if crlData, err := os.ReadFile(crlDERPath); err == nil {
		hsh := sha256.Sum256(crlData)
		report.CRLSHA256Before = hex.EncodeToString(hsh[:])
		_ = repo.SaveCRL(&model.CRLRecord{
			ID:        "crl-wrpac",
			CAID:      "WRPAC",
			CRLNumber: 1,
			CRLBytes:  crlData,
			UpdatedAt: time.Now().UTC(),
		})
	}

	// 7. Verify counts & checksums from PostgreSQL
	allWRPs, _, _ := repo.ListWRPs(repository.WRPFilter{})
	report.WRPCountAfter = len(allWRPs)

	_, requestsTotal, _ := repo.ListRequests(repository.RequestFilter{Limit: 1})
	report.RequestsAfter = requestsTotal

	allUsers, _ := repo.ListUsers()
	for _, u := range allUsers {
		report.UsersByRoleAfter[string(u.Role)]++
	}

	// Check status list in DB
	if dbSL, err := repo.GetStatusList("wrprc"); err == nil && dbSL != nil {
		hsh := sha256.Sum256([]byte(dbSL.CurrentJWT))
		report.StatusListSHA256After = hex.EncodeToString(hsh[:])
	}

	// Check CRL in DB
	if dbCRL, err := repo.GetCRL("WRPAC"); err == nil && dbCRL != nil {
		hsh := sha256.Sum256(dbCRL.CRLBytes)
		report.CRLSHA256After = hex.EncodeToString(hsh[:])
	}

	// Query version count and certificate count from DB
	_ = repo.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM wrp_versions").Scan(&report.WRPVersionsAfter)
	_ = repo.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM certificates").Scan(&report.CertificatesAfter)
	_ = repo.Pool().QueryRow(ctx, "SELECT COUNT(*) FROM wrprc_tokens").Scan(&report.WRPRCTokensAfter)

	// Print formatted report to out
	if out != nil {
		fmt.Fprintf(out, "================================================================================\n")
		fmt.Fprintf(out, "               FILE -> POSTGRESQL MIGRATION REPORT                            \n")
		fmt.Fprintf(out, "================================================================================\n")
		fmt.Fprintf(out, "• WRP entities       : %d before | %d after\n", report.WRPCountBefore, report.WRPCountAfter)
		fmt.Fprintf(out, "• WRP versions      : %d before | %d after\n", report.WRPVersionsBefore, report.WRPVersionsAfter)
		fmt.Fprintf(out, "• Requests          : %d before | %d after\n", report.RequestsBefore, report.RequestsAfter)
		fmt.Fprintf(out, "• User accounts :\n")
		roles := []string{model.RoleAdmin, model.RoleOperator, model.RoleDeclarant}
		for _, r := range roles {
			fmt.Fprintf(out, "    - %-12s : %d before | %d after\n", r, report.UsersByRoleBefore[r], report.UsersByRoleAfter[r])
		}
		fmt.Fprintf(out, "• WRPAC certificates: %d before | %d after\n", report.CertificatesBefore, report.CertificatesAfter)
		fmt.Fprintf(out, "• WRPRC tokens      : %d before | %d after\n", report.WRPRCTokensBefore, report.WRPRCTokensAfter)
		fmt.Fprintf(out, "• Status list SHA256: %s (before)\n", report.StatusListSHA256Before)
		fmt.Fprintf(out, "                      %s (after)\n", report.StatusListSHA256After)
		fmt.Fprintf(out, "• CRL DER SHA256    : %s (before)\n", report.CRLSHA256Before)
		fmt.Fprintf(out, "                      %s (after)\n", report.CRLSHA256After)

		if report.StatusListSHA256Before != "" && report.StatusListSHA256Before == report.StatusListSHA256After {
			fmt.Fprintf(out, "=> SHA-256 status list IDENTICAL [OK]\n")
		}
		if report.CRLSHA256Before != "" && report.CRLSHA256Before == report.CRLSHA256After {
			fmt.Fprintf(out, "=> SHA-256 CRL DER IDENTICAL [OK]\n")
		}
		fmt.Fprintf(out, "================================================================================\n")
	}

	return report, nil
}

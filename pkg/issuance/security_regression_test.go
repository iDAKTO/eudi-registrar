// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// regressionWRP builds a relying party with one service. With issuer set, the
// service provides an attestation and has no intended use, so its WRPRC has an
// empty intended-use identifier.
func regressionWRP(siren, name string, issuer bool, dnsNames ...string) model.WalletRelyingParty {
	srv := model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-01",
		ServiceTradeName:  name + " service",
		SupportURI:        "https://support.example/" + siren,
		DNSNames:          dnsNames,
		Status:            "ACTIVE",
	}
	if issuer {
		srv.Entitlements = []string{"PID_Provider"}
		srv.ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}}
	} else {
		srv.Entitlements = []string{"Service_Provider"}
		srv.IntendedUses = []model.IntendedUse{{
			IntendedUseID: "shared-use",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Identity verification"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://support.example/privacy"},
			Credentials: []model.Credential{{
				Format: "dc+sd-jwt",
				Type:   "urn:eudi:pid:1",
				Claims: []model.Claim{{Path: []any{"family_name"}}},
			}},
			Status: "ACTIVE",
		}}
	}
	id := "FR-SIREN-" + siren
	return model.WalletRelyingParty{
		Identifier:  id,
		Identifiers: []model.Identifier{{Type: "SIREN", Value: siren}},
		LegalName:   name,
		TradeName:   name,
		Country:     "FR",
		URL:         "https://www.example.org/" + siren,
		Contact:     &model.ElectronicAddress{Email: "contact@example.org"},
		RegistryURI: "https://registrar.example.test/wrp/" + id,
		Services:    []model.WalletRelyingPartyService{srv},
	}
}

func regressionRequest(t *testing.T, repo repository.Repository, id string, wrp model.WalletRelyingParty) *model.Request {
	t.Helper()
	now := time.Now().UTC()
	req := &model.Request{
		RequestID:     id,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant1",
		SubmittedAt:   &now,
		Proposed:      wrp,
	}
	req.InitDomainValidations()
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}
	return req
}

// saveValidated stores the request with its validated domains: the application reads the
// validations from the stored request, not from the caller's copy.
func saveValidated(t *testing.T, repo repository.Repository, req *model.Request) {
	t.Helper()
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}
}

func validateAllDomains(req *model.Request) {
	now := time.Now().UTC()
	for _, entry := range req.DomainValidations {
		entry.Status = "verified"
		entry.VerifiedAt = &now
		entry.VerifiedBy = "operator1"
	}
}

// wrprcOf returns the certificate entry and the status-list index of the only
// WRPRC of a relying party.
func wrprcOf(t *testing.T, repo repository.Repository, dataDir, wrpID string) (model.CertificateHistoryEntry, int) {
	t.Helper()
	wrp, err := repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		t.Fatalf("GetWRP(%s): %v", wrpID, err)
	}
	var entry *model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		if wrp.Certificates[i].Type == "WRPRC" {
			if entry != nil {
				t.Fatalf("%s: expected a single WRPRC", wrpID)
			}
			entry = &wrp.Certificates[i]
		}
	}
	if entry == nil {
		t.Fatalf("%s: no WRPRC issued", wrpID)
	}
	dir := filepath.Join(dataDir, "certs", wrpID, "wrprc")
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("%s: expected one WRPRC file, got %d (%v)", wrpID, len(files), err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if err != nil {
		t.Fatalf("reading WRPRC: %v", err)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	if len(parts) != 3 {
		t.Fatalf("%s: WRPRC is not a compact JWT", wrpID)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decoding WRPRC payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("parsing WRPRC payload: %v", err)
	}
	statusObj, ok := payload["status"].(map[string]any)
	if !ok {
		t.Fatalf("%s: WRPRC has no status claim", wrpID)
	}
	idx, _, err := crypto.ParseWRPRCStatus(statusObj)
	if err != nil {
		t.Fatalf("%s: invalid status claim: %v", wrpID, err)
	}
	return *entry, idx
}

func revokedIndices(t *testing.T, svc *issuance.Service) map[int]bool {
	t.Helper()
	indices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(svc.GetStatusList())
	if err != nil {
		t.Fatalf("decoding status list: %v", err)
	}
	set := make(map[int]bool, len(indices))
	for _, i := range indices {
		set[i] = true
	}
	return set
}

// Revoking one WRPRC must not touch the WRPRC of another relying party, even
// when both use the same intended-use identifier (chosen by declarants) or an
// empty one (issuer services).
func TestRevokeSingleCertificate_DoesNotRevokeOtherRelyingParties(t *testing.T) {
	for _, tc := range []struct {
		name   string
		issuer bool
	}{
		{"same intended-use identifier", false},
		{"issuer services (empty intended-use identifier)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo, _, _, tempDir := setupTestEnvironment(t)
			defer os.RemoveAll(tempDir)

			sirens := []string{"000000109", "000000117", "000000125"}
			var orgs []model.WalletRelyingParty
			for i, siren := range sirens {
				wrp := regressionWRP(siren, "Organisation "+siren, tc.issuer)
				orgs = append(orgs, wrp)
				req := regressionRequest(t, repo, "req-"+siren, wrp)
				if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
					t.Fatalf("ApplyAcceptedRequest(%s) #%d: %v", wrp.Identifier, i, err)
				}
			}

			certs := make([]model.CertificateHistoryEntry, len(orgs))
			indices := make([]int, len(orgs))
			seen := map[int]string{}
			for i, wrp := range orgs {
				certs[i], indices[i] = wrprcOf(t, repo, tempDir, wrp.Identifier)
				if other, dup := seen[indices[i]]; dup {
					t.Fatalf("%s and %s share status index %d", wrp.Identifier, other, indices[i])
				}
				seen[indices[i]] = wrp.Identifier
			}

			// Revoke the middle one: the first and the last must stay valid.
			if err := svc.RevokeSingleCertificate(orgs[1].Identifier, certs[1].ID, "test", "operator1"); err != nil {
				t.Fatalf("RevokeSingleCertificate: %v", err)
			}

			revoked := revokedIndices(t, svc)
			if !revoked[indices[1]] {
				t.Errorf("the revoked WRPRC (index %d) is not marked in the status list", indices[1])
			}
			for _, i := range []int{0, 2} {
				if revoked[indices[i]] {
					t.Errorf("the WRPRC of %s (index %d) was revoked too", orgs[i].Identifier, indices[i])
				}
				other, err := repo.GetWRP(orgs[i].Identifier)
				if err != nil {
					t.Fatalf("GetWRP: %v", err)
				}
				for _, c := range other.Certificates {
					if c.Status == "REVOKED" {
						t.Errorf("certificate %s of %s is marked REVOKED", c.ID, orgs[i].Identifier)
					}
				}
			}
		})
	}
}

// A DNS name is certified in the WRPAC: the issuance service itself refuses a
// request whose new names were not validated, whoever calls it.
func TestApplyAcceptedRequest_RequiresValidatedDomains(t *testing.T) {
	t.Run("new relying party, domain not validated", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)

		wrp := regressionWRP("000000109", "First Organisation", false, "victim-bank.example")
		req := regressionRequest(t, repo, "req-unvalidated", wrp)

		err := svc.ApplyAcceptedRequest(req, "operator1")
		if !errors.Is(err, issuance.ErrDomainsNotValidated) {
			t.Fatalf("expected ErrDomainsNotValidated, got %v", err)
		}
		if !strings.Contains(err.Error(), "victim-bank.example") {
			t.Errorf("the error must name the domain, got %q", err)
		}
		if got, _ := repo.GetWRP(wrp.Identifier); got != nil {
			t.Errorf("the relying party was registered although the request was refused")
		}
	})

	t.Run("new relying party, domain validated", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)

		wrp := regressionWRP("000000109", "First Organisation", false, "auth.first.example")
		req := regressionRequest(t, repo, "req-validated", wrp)
		validateAllDomains(req)
		saveValidated(t, repo, req)

		if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
			t.Fatalf("ApplyAcceptedRequest: %v", err)
		}
		if names := wrpacDNSNames(t, tempDir, wrp.Identifier); len(names) != 1 || names[0] != "auth.first.example" {
			t.Errorf("unexpected SAN DNS names: %v", names)
		}
	})

	t.Run("existing relying party, new domain marked as previously registered", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)

		wrp := regressionWRP("000000109", "First Organisation", false, "auth.first.example")
		create := regressionRequest(t, repo, "req-create", wrp)
		validateAllDomains(create)
		saveValidated(t, repo, create)
		if err := svc.ApplyAcceptedRequest(create, "operator1"); err != nil {
			t.Fatalf("ApplyAcceptedRequest: %v", err)
		}

		updated := wrp
		updated.Services = []model.WalletRelyingPartyService{wrp.Services[0]}
		updated.Services[0].DNSNames = []string{"auth.first.example", "victim-bank.example"}
		update := regressionRequest(t, repo, "req-update", updated)
		update.Type = model.ReqTypeUpdateIdentity
		for _, entry := range update.DomainValidations {
			entry.Status = "verified"
			entry.VerifiedBy = "previously_registered"
		}

		err := svc.ApplyAcceptedRequest(update, "operator1")
		if !errors.Is(err, issuance.ErrDomainsNotValidated) {
			t.Fatalf("expected ErrDomainsNotValidated, got %v", err)
		}
		if strings.Contains(err.Error(), "auth.first.example") {
			t.Errorf("a registered domain must not be reported, got %q", err)
		}
	})

	t.Run("explicit opt-out for fixtures", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)

		wrp := regressionWRP("000000109", "First Organisation", false, "fixture.example")
		req := regressionRequest(t, repo, "req-fixture", wrp)
		if err := svc.ApplyAcceptedRequestWithOptions(req, "operator1", issuance.WithoutDomainValidation()); err != nil {
			t.Fatalf("ApplyAcceptedRequestWithOptions: %v", err)
		}
	})
}

func wrpacDNSNames(t *testing.T, dataDir, wrpID string) []string {
	t.Helper()
	dir := filepath.Join(dataDir, "certs", wrpID, "wrpac")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".crt") || strings.HasSuffix(f.Name(), ".chain.crt") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatalf("reading WRPAC: %v", err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatalf("%s is not PEM", f.Name())
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parsing WRPAC: %v", err)
		}
		return cert.DNSNames
	}
	t.Fatalf("no WRPAC found for %s", wrpID)
	return nil
}

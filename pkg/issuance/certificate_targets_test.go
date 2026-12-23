// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// wrprcPayloads returns the decoded payload of every stored WRPRC of an organisation, by token id.
func wrprcPayloads(t *testing.T, dataDir, wrpID string) map[string]map[string]any {
	t.Helper()
	dir := filepath.Join(dataDir, "certs", wrpID, "wrprc")
	files, _ := os.ReadDir(dir)
	out := make(map[string]map[string]any)
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(strings.TrimSpace(string(raw)), ".")
		if len(parts) != 3 {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		id, _ := m["id"].(string)
		out[id] = m
	}
	return out
}

// validWRPRCs returns the history entries of the registration certificates that are still valid.
func validWRPRCs(t *testing.T, repo repository.Repository, wrpID string) []model.CertificateHistoryEntry {
	t.Helper()
	wrp, err := repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		t.Fatalf("GetWRP(%s): %v", wrpID, err)
	}
	var out []model.CertificateHistoryEntry
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.Status != "REVOKED" && c.Status != "EXPIRED" {
			out = append(out, c)
		}
	}
	return out
}

func validWRPACs(t *testing.T, repo repository.Repository, wrpID string) []model.CertificateHistoryEntry {
	t.Helper()
	wrp, err := repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		t.Fatalf("GetWRP(%s): %v", wrpID, err)
	}
	var out []model.CertificateHistoryEntry
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status != "REVOKED" && c.Status != "EXPIRED" {
			out = append(out, c)
		}
	}
	return out
}

func register(t *testing.T, svc *issuance.Service, repo repository.Repository, id string, wrp model.WalletRelyingParty) {
	t.Helper()
	req := regressionRequest(t, repo, id, wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest(%s): %v", id, err)
	}
}

// update applies a change to the registered record as an accepted request.
func update(t *testing.T, svc *issuance.Service, repo repository.Repository, id, wrpID string, reqType string, mutate func(*model.WalletRelyingParty)) error {
	t.Helper()
	return updateWith(t, svc, repo, id, wrpID, reqType, mutate, false)
}

// updateConfirming is update as an operator who confirms every intended use under a measure.
func updateConfirming(t *testing.T, svc *issuance.Service, repo repository.Repository, id, wrpID string, reqType string, mutate func(*model.WalletRelyingParty)) error {
	t.Helper()
	return updateWith(t, svc, repo, id, wrpID, reqType, mutate, true)
}

func updateWith(t *testing.T, svc *issuance.Service, repo repository.Repository, id, wrpID string, reqType string, mutate func(*model.WalletRelyingParty), confirm bool) error {
	t.Helper()
	reg, err := repo.GetWRP(wrpID)
	if err != nil || reg == nil {
		t.Fatalf("GetWRP(%s): %v", wrpID, err)
	}
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	for i := range prop.Services {
		prop.Services[i].IntendedUses = append([]model.IntendedUse{}, reg.Services[i].IntendedUses...)
		prop.Services[i].Entitlements = append([]string{}, reg.Services[i].Entitlements...)
	}
	mutate(&prop)
	req := regressionRequest(t, repo, id, prop)
	req.Type = reqType
	req.InitDomainValidationsWithExisting(reg)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	var opts []issuance.ApplyOption
	if confirm {
		measured, err := svc.UsesUnderMeasure(req)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, m := range measured {
			ids = append(ids, m.ID())
		}
		opts = append(opts, issuance.ConfirmUsesUnderMeasure(ids...))
	}
	return svc.ApplyAcceptedRequestWithOptions(req, "operator1", opts...)
}

// Only a service that holds Service_Provider gets verifier certificates. An already
// issued verifier certificate is revoked when the service stops holding the entitlement.
func TestVerifierCertificates_OnlyForServiceProviders(t *testing.T) {
	t.Run("intended use added to a provider-only service", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)
		wrp := regressionWRP("000000109", "Provider Org", true, "auth.provider.example")
		register(t, svc, repo, "req-create", wrp)

		err := update(t, svc, repo, "req-update", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses = []model.IntendedUse{{
				IntendedUseID: "iuse-x", Status: "ACTIVE",
				Purpose:       []model.LanguageString{{Lang: "en", Value: "x"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://x.example/p"},
			}}
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		for id, p := range wrprcPayloads(t, tempDir, wrp.Identifier) {
			if p["intended_use_id"] == "iuse-x" {
				t.Errorf("token %s is a verifier certificate for a service without Service_Provider: %v", id, p["entitlements"])
			}
		}
		for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
			if c.IUseID != "" {
				t.Errorf("a verifier certificate is valid for intended use %s", c.IUseID)
			}
		}
	})

	t.Run("entitlement withdrawn", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)
		wrp := regressionWRP("000000109", "Verifier Org", false, "auth.verifier.example")
		register(t, svc, repo, "req-create", wrp)
		if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 1 {
			t.Fatalf("expected one verifier certificate after registration, got %d", n)
		}

		err := update(t, svc, repo, "req-update", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
			w.Services[0].Entitlements = []string{"PID_Provider"}
			w.Services[0].ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}}
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
			if c.IUseID != "" {
				t.Errorf("the verifier certificate for %s was not revoked", c.IUseID)
			}
		}
	})
}

// Every field that a registration certificate carries triggers a new certificate and the
// revocation of the old one.
func TestWRPRC_ReissuedWhenACertifiedFieldChanges(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Old Name", false, "auth.old.example")
	register(t, svc, repo, "req-create", wrp)
	before := validWRPRCs(t, repo, wrp.Identifier)
	if len(before) != 1 {
		t.Fatalf("expected one WRPRC, got %d", len(before))
	}

	err := update(t, svc, repo, "req-update", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "New Name"
		w.IsPSB = true
		w.SupervisoryAuthority = model.SupervisoryAuthority{Name: "Authority", Country: "FR", URI: "https://dpa.example"}
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	after := validWRPRCs(t, repo, wrp.Identifier)
	if len(after) != 1 || after[0].ID == before[0].ID {
		t.Fatalf("the WRPRC must be replaced: before %s, after %+v", before[0].ID, after)
	}
	payloads := wrprcPayloads(t, tempDir, wrp.Identifier)
	p := payloads[after[0].ID]
	if p == nil {
		t.Fatalf("no stored token for the new WRPRC")
	}
	if p["sub_ln"] != "New Name" || p["public_body"] != true {
		t.Errorf("the new WRPRC does not carry the changed values: sub_ln=%v public_body=%v", p["sub_ln"], p["public_body"])
	}
	if p["supervisory_authority"] == nil {
		t.Errorf("the new WRPRC does not carry the supervisory authority")
	}
}

// An accepted change of identifiers, together with a change of the certified content,
// is applied end to end: the WRPAC and the WRPRC are replaced.
func TestIdentifiersChange_AppliedEndToEnd(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.old.example")
	register(t, svc, repo, "req-create", wrp)
	oldWRPAC := validWRPACs(t, repo, wrp.Identifier)
	oldWRPRC := validWRPRCs(t, repo, wrp.Identifier)

	err := update(t, svc, repo, "req-update", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.Identifiers = []model.Identifier{{Type: "SIREN", Value: "000000117"}}
		w.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "changed"}}
	})
	if err != nil {
		t.Fatalf("an accepted identifier change must be applied: %v", err)
	}
	got, err := repo.GetWRP(wrp.Identifier)
	if err != nil || got == nil {
		t.Fatalf("GetWRP: %v", err)
	}
	if len(got.Identifiers) != 1 || got.Identifiers[0].Value != "000000117" {
		t.Errorf("identifiers not updated: %+v", got.Identifiers)
	}
	newWRPAC := validWRPACs(t, repo, wrp.Identifier)
	if len(newWRPAC) != 1 || newWRPAC[0].SerialHex == oldWRPAC[0].SerialHex {
		t.Errorf("the WRPAC must be replaced after an identifier change: %+v", newWRPAC)
	}
	newWRPRC := validWRPRCs(t, repo, wrp.Identifier)
	if len(newWRPRC) != 1 || newWRPRC[0].ID == oldWRPRC[0].ID {
		t.Errorf("the WRPRC must be replaced after a change of the purpose: %+v", newWRPRC)
	}
}

func registerIntermediaries(t *testing.T, svc *issuance.Service, repo repository.Repository, sirens ...string) []string {
	t.Helper()
	var ids []string
	for _, s := range sirens {
		w := regressionWRP(s, "Intermediary "+s, false)
		w.IsIntermediary = true
		register(t, svc, repo, "req-i"+s, w)
		ids = append(ids, w.Identifier)
	}
	return ids
}

// An organisation that uses two intermediaries holds one certificate per intended use and
// intermediary. Changing the use replaces all of them and leaves none stale.
func TestMultipleIntermediaries_OneCertificateEachAndNoneStale(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	a := regressionWRP("000000109", "A", false)
	a.UsesIntermediaries = ids
	register(t, svc, repo, "req-a", a)

	first := validWRPRCs(t, repo, a.Identifier)
	if len(first) != 2 {
		t.Fatalf("expected one WRPRC per intermediary, got %d", len(first))
	}

	err := update(t, svc, repo, "req-a2", a.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.Credentials = append(append([]model.Credential{}, u.Credentials...),
			model.Credential{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"birth_date"}}}})
		w.Services[0].IntendedUses[0] = u
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	second := validWRPRCs(t, repo, a.Identifier)
	if len(second) != 2 {
		t.Fatalf("expected two valid WRPRCs after the change, got %d", len(second))
	}
	old := map[string]bool{}
	for _, c := range first {
		old[c.ID] = true
	}
	for _, c := range second {
		if old[c.ID] {
			t.Errorf("WRPRC %s still carries the content from before the change", c.ID)
		}
	}
}

func TestIntermediaries_AddedAndRemoved(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	a := regressionWRP("000000109", "A", false)
	a.UsesIntermediaries = ids[:1]
	register(t, svc, repo, "req-a", a)
	if n := len(validWRPRCs(t, repo, a.Identifier)); n != 1 {
		t.Fatalf("expected one WRPRC, got %d", n)
	}

	if err := update(t, svc, repo, "req-add", a.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = ids
	}); err != nil {
		t.Fatalf("adding an intermediary: %v", err)
	}
	if n := len(validWRPRCs(t, repo, a.Identifier)); n != 2 {
		t.Fatalf("expected two WRPRCs after adding an intermediary, got %d", n)
	}

	if err := update(t, svc, repo, "req-remove", a.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = ids[1:]
	}); err != nil {
		t.Fatalf("removing an intermediary: %v", err)
	}
	if n := len(validWRPRCs(t, repo, a.Identifier)); n != 1 {
		t.Fatalf("expected one WRPRC after removing an intermediary, got %d", n)
	}
}

// Two services that use the same intended-use identifier each get their own certificate.
func TestSameIntendedUseIdentifierOnTwoServices_OneCertificateEach(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	a := regressionWRP("000000109", "A", false)
	second := a.Services[0]
	second.ServiceIdentifier = "srv-02"
	a.Services = append(a.Services, second)
	register(t, svc, repo, "req-a", a)

	got := validWRPRCs(t, repo, a.Identifier)
	if len(got) != 2 {
		t.Fatalf("expected one WRPRC per service, got %d", len(got))
	}
	if got[0].ServiceID == got[1].ServiceID {
		t.Errorf("both certificates belong to service %s", got[0].ServiceID)
	}
}

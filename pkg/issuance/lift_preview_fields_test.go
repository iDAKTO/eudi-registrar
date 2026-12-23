// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// What a provider certificate certifies (the attestations the service may issue) is on the page of
// the lift, and a change of it is marked: an operator who reads the page sees what they approve.
func TestLiftPreview_ProviderCertificateShowsTheAttestationsAndMarksAChange(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", true, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "" {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatal("no provider certificate")
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	if err := updateConfirming(t, svc, repo, "req-attestations", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.Services[0].ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:evil:everything:1"}}
	}); err != nil {
		t.Fatalf("the change of the attestations, confirmed: %v", err)
	}
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Targets) != 1 {
		t.Fatalf("one certificate to sign, got %d", len(p.Targets))
	}
	var shown *issuance.LiftField
	for i, f := range p.Targets[0].Fields {
		if f.Key == "provides_attestations" {
			shown = &p.Targets[0].Fields[i]
		}
	}
	if shown == nil {
		t.Fatalf("the page does not show provides_attestations: %+v", p.Targets[0].Fields)
	}
	if !strings.Contains(shown.ToSign, "urn:evil:everything:1") || !strings.Contains(shown.Withdrawn, "urn:eudi:pid:1") || !shown.Changed {
		t.Errorf("the new attestation is shown against the withdrawn one and marked as changed: %+v", *shown)
	}
	if p.SameAsWithdrawn {
		t.Error("the content is not the withdrawn one")
	}
}

// The identifier of the organisation, its country and its public-body flag are signed, so they are
// shown, with the other fields of the page.
func TestLiftPreview_ShowsTheOrganisationClaimsOfTheToken(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range p.Targets[0].Fields {
		got[f.Key] = f.ToSign
	}
	reg, _ := repo.GetWRP(id)
	if v := got["sub"]; !strings.Contains(v, reg.ComputeOrganizationIdentifier()) {
		t.Errorf("sub: %q", v)
	}
	if got["country"] != "FR" {
		t.Errorf("country: %q", got["country"])
	}
	if _, ok := got["public_body"]; !ok {
		t.Errorf("public_body is not shown: %v", got)
	}
}

// Every claim of a registration certificate that the registrar does not write itself has a field on
// the page of a lift, and each field has its name in the three catalogues: a claim added to the
// token later cannot be signed without being shown.
func TestLiftPreview_EveryClaimOfThePayloadHasAFieldAndALabel(t *testing.T) {
	var labels = map[string]map[string]json.RawMessage{}
	for _, lang := range []string{"en", "fr", "el"} {
		raw, err := os.ReadFile("../i18n/locales/" + lang + "/operator.json")
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		labels[lang] = m
	}
	typ := reflect.TypeOf(crypto.WRPRCPayload{})
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || tag == "-" {
			continue
		}
		key := issuance.LiftFieldKeyOfClaim(tag)
		if _, byRegistrar := signedButNotByDeclaration[tag]; byRegistrar {
			if key != "" {
				t.Errorf("claim %q is written by the registrar: it has no field, got %q", tag, key)
			}
			continue
		}
		if key == "" {
			t.Errorf("claim %q has no field on the page of a lift", tag)
			continue
		}
		for lang, m := range labels {
			if _, ok := m["operator.wrp.lift_field."+key]; !ok {
				t.Errorf("field %q (claim %q) has no name in the %s catalogue", key, tag, lang)
			}
		}
	}
}

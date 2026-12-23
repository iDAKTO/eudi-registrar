// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"errors"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

func containsField(fields []string, want string) bool {
	for _, f := range fields {
		if strings.Contains(f, want) {
			return true
		}
	}
	return false
}

func TestClassifyDiff_ContactAndSupportURIAreIdentityChanges(t *testing.T) {
	registered := splitTestRegisteredWRP()

	t.Run("organisation contact", func(t *testing.T) {
		proposed := splitTestProposal(registered)
		proposed.Contact = &model.ElectronicAddress{Email: "elsewhere@acme.example"}
		if d := workflow.ClassifyDiff(registered, proposed); !d.HasIdentityDiff {
			t.Errorf("the contact is certified in the access certificate: expected an identity change, got %+v", d)
		}
	})
	t.Run("service support URI", func(t *testing.T) {
		proposed := splitTestProposal(registered)
		proposed.Services[0].SupportURI = "https://support.acme.example"
		if d := workflow.ClassifyDiff(registered, proposed); !d.HasIdentityDiff {
			t.Errorf("the support URI is certified in the access certificate: expected an identity change, got %+v", d)
		}
	})
	t.Run("service contact", func(t *testing.T) {
		proposed := splitTestProposal(registered)
		proposed.Services[0].Contact = &model.ElectronicAddress{Email: "service@acme.example"}
		if d := workflow.ClassifyDiff(registered, proposed); !d.HasIdentityDiff {
			t.Errorf("the service contact is certified in the access certificate: expected an identity change, got %+v", d)
		}
	})
}

// A service that is repeated under the same identifier must not hide a change from the classification.
func TestClassifyDiff_DuplicateServiceIdentifiersAreNotHidden(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	duplicate := proposed.Services[0]
	duplicate.Entitlements = []string{"Service_Provider", "QEAA_Provider"}
	proposed.Services = append(proposed.Services, duplicate)

	d := workflow.ClassifyDiff(registered, proposed)
	if !d.HasIdentityDiff {
		t.Fatalf("a repeated service identifier must be an identity change, got %+v", d)
	}
	if !containsField(d.IdentityFields, "duplicateServiceIdentifier") {
		t.Errorf("the duplicate must be named, got %v", d.IdentityFields)
	}
}

func blockingFailures(reqs ...*model.Request) map[string]bool {
	out := map[string]bool{}
	for _, r := range reqs {
		if r == nil {
			continue
		}
		for _, c := range r.Checks {
			if c.Result == "FAIL" && c.Blocking {
				out[c.ID] = true
			}
		}
	}
	return out
}

func TestProcessSubmission_AppliesTheEmbeddedSchemaAndInputRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.WalletRelyingParty)
		check  string
	}{
		{"credential without claims", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].Credentials[0].Claims = nil }, "ts5_schema_valid"},
		{"markup in a claim path", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].Credentials[0].Claims = []model.Claim{{Path: []any{"<script>"}}}
		}, "claim_path_valid"},
		{"privacy policy over http", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].PrivacyPolicy.PolicyURI = "http://acme.example/privacy"
		}, "certified_values_valid"},
		{"duplicate intended-use identifier", func(w *model.WalletRelyingParty) {
			second := w.Services[0]
			second.ServiceIdentifier = "srv-02"
			second.DNSNames = nil
			w.Services = append(w.Services, second)
		}, "service_identifiers_unique"},
		{"intended use on a provider service", func(w *model.WalletRelyingParty) { w.Services[0].Entitlements = []string{"PID_Provider"} }, "intended_uses_entitlement"},
		{"invalid domain name", func(w *model.WalletRelyingParty) { w.Services[0].DNSNames = []string{"not a domain"} }, "service_dns_names_srv-01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			registered := splitTestRegisteredWRP()
			proposed := splitTestProposal(registered)
			proposed.Services[0].IntendedUses = append([]model.IntendedUse{}, registered.Services[0].IntendedUses...)
			proposed.Services[0].IntendedUses[0].Credentials = append([]model.Credential{}, registered.Services[0].IntendedUses[0].Credentials...)
			tc.mutate(proposed)
			applied, pending, _, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
			if err != nil {
				t.Fatalf("ProcessSubmission: %v", err)
			}
			if !blockingFailures(applied, pending)[tc.check] {
				t.Fatalf("expected the blocking check %s to fail", tc.check)
			}
		})
	}
}

func TestProcessSubmission_NormalisesDomainNamesOnACopy(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services[0].DNSNames = []string{"AUTH.Acme.Example", "auth.acme.example"}

	_, _, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if got := proposed.Services[0].DNSNames; len(got) != 2 || got[0] != "AUTH.Acme.Example" {
		t.Errorf("the caller's value was modified: %v", got)
	}
	for _, s := range resulting.Services {
		for _, name := range s.DNSNames {
			if name != strings.ToLower(name) {
				t.Errorf("domain name %q was not normalised", name)
			}
		}
	}
}

type fakeRegistry map[string]*model.WalletRelyingParty

func (f fakeRegistry) GetWRP(id string) (*model.WalletRelyingParty, error) {
	if w, ok := f[id]; ok {
		return w, nil
	}
	return nil, errors.New("entity not found")
}

func TestProcessSubmission_ChecksDeclaredIntermediaries(t *testing.T) {
	registered := splitTestRegisteredWRP()
	submit := func(reg workflow.Registry, ids ...string) map[string]bool {
		proposed := splitTestProposal(registered)
		proposed.UsesIntermediaries = ids
		applied, pending, _, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen(), workflow.WithRegistry(reg))
		if err != nil {
			t.Fatalf("ProcessSubmission: %v", err)
		}
		return blockingFailures(applied, pending)
	}

	reg := fakeRegistry{"FR-SIREN-000000042": {Identifier: "FR-SIREN-000000042", IsIntermediary: true}}
	if f := submit(reg, "FR-SIREN-000000042"); len(f) != 0 {
		t.Errorf("a registered intermediary must be accepted, got failures %v", f)
	}
	if f := submit(reg, "FR-SIREN-000000999"); len(f) == 0 {
		t.Errorf("an unknown intermediary must block")
	}
	reg["FR-SIREN-000000042"].IsIntermediary = false
	if f := submit(reg, "FR-SIREN-000000042"); len(f) == 0 {
		t.Errorf("an organisation that is not an intermediary must block")
	}
}

// A purpose or a description typed on several lines is accepted: the line breaks become spaces, on
// a copy, and the stored request carries the single-line text.
func TestProcessSubmission_AcceptsTextTypedOnSeveralLines(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	uses := append([]model.IntendedUse{}, proposed.Services[0].IntendedUses...)
	uses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Open an account\r\nand verify the holder\n"}}
	proposed.Services[0].IntendedUses = uses
	proposed.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Line one\n\nLine two"}}

	applied, pending, _, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatal(err)
	}
	if pending != nil || applied == nil {
		t.Fatalf("a text on several lines must not block the request: applied=%v pending=%v", applied != nil, blockingFailures(pending))
	}
	got := applied.Proposed.Services[0]
	if v := got.IntendedUses[0].Purpose[0].Value; v != "Open an account and verify the holder" {
		t.Errorf("purpose = %q", v)
	}
	if v := got.ServiceDescription[0].Value; v != "Line one Line two" {
		t.Errorf("description = %q", v)
	}
	if strings.Contains(proposed.Services[0].IntendedUses[0].Purpose[0].Value, "\n") == false {
		t.Error("the caller's value must not be modified")
	}
}

// The status of a service is compared like the other fields of the identity block.
func TestClassifyDiff_ServiceStatusIsCompared(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services[0].Status = "REVOKED"
	if d := workflow.ClassifyDiff(registered, proposed); !d.HasIdentityDiff || !containsField(d.IdentityFields, "status") {
		t.Errorf("a change of service status must be reviewed, got %+v", d)
	}
	proposed.Services[0].Status = ""
	if d := workflow.ClassifyDiff(registered, proposed); d.HasIdentityDiff {
		t.Errorf("an empty status means active and is not a change, got %+v", d)
	}
}

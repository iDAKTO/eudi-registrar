// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

// registeredWithCatalogVersions is the registered record of the tests with a second service, whose
// intended uses all carry the catalogue version they were registered with.
func registeredWithCatalogVersions() *model.WalletRelyingParty {
	base := splitTestRegisteredWRP()
	second := base.Services[0]
	second.ServiceIdentifier = "srv-02"
	second.DNSNames = []string{"auth2.acme.example"}
	second.IntendedUses = append([]model.IntendedUse{}, base.Services[0].IntendedUses...)
	second.IntendedUses[0].IntendedUseID = "iuse-02"
	base.Services = []model.WalletRelyingPartyService{base.Services[0], second}
	for i := range base.Services {
		uses := append([]model.IntendedUse{}, base.Services[i].IntendedUses...)
		for j := range uses {
			uses[j].CatalogVersion = "cat-2026.1"
		}
		base.Services[i].IntendedUses = uses
	}
	return base
}

// With a catalogue, the intended uses carry its version. A rebase never alters the stored record
// that it works from (its arrays are shared with the patched copy that the checks run on), and the
// request it produces is based on that record as stored: it is current and can be accepted.
func TestRebase_WithCatalogVersionsTheRebasedRequestIsCurrent(t *testing.T) {
	base := registeredWithCatalogVersions()
	req := heldTransparencyRequest(base)
	current := *base // shares the arrays of services and intended uses with base, as a stored record read twice does
	current.LegalName = "Acme Renamed Meanwhile"
	current.Version = base.Version + 1
	wantDigest := current.ContentDigest()

	if err := workflow.Rebase(base, &current, req, "operator"); err != nil {
		t.Fatalf("a held request that went stale must be rebased: %v", err)
	}
	for _, srv := range current.Services {
		for _, u := range srv.IntendedUses {
			if u.CatalogVersion != "cat-2026.1" {
				t.Fatalf("the rebase altered the stored record: use %s of %s has version %q", u.IntendedUseID, srv.ServiceIdentifier, u.CatalogVersion)
			}
		}
	}
	if current.ContentDigest() != wantDigest {
		t.Error("the stored record changed during the rebase")
	}
	if !req.BaseIsCurrent(&current) {
		t.Fatal("the rebased request must be based on the record as it is stored")
	}
	if got := req.Proposed.Services[1].IntendedUses[0].CatalogVersion; got != "cat-2026.1" {
		t.Errorf("a use that the request does not touch keeps its catalogue version, got %q", got)
	}
	if _, err := workflow.CheckAcceptance(&current, req, "operator2", func(string) bool { return true }); err != nil {
		t.Errorf("the rebased request must be acceptable: %v", err)
	}
}

// An identity request rebased onto a record that carries catalogue versions is current too.
func TestRebase_IdentityRequestWithCatalogVersionsIsCurrent(t *testing.T) {
	base := registeredWithCatalogVersions()
	req := identityRequest(base, func(w *model.WalletRelyingParty) { w.TradeName = "New trade name" })
	current := *base
	current.URL = "https://other.example"
	current.Version = base.Version + 1

	if err := workflow.Rebase(base, &current, req, "operator"); err != nil {
		t.Fatal(err)
	}
	if !req.BaseIsCurrent(&current) {
		t.Fatal("the rebased request must be current")
	}
	if _, err := workflow.CheckAcceptance(&current, req, "operator2", func(string) bool { return true }); err != nil {
		t.Errorf("the rebased request must be acceptable: %v", err)
	}
}

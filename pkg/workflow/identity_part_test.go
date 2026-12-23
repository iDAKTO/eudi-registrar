// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

// The identity part of a mixed submission whose transparency part is held carries the identity
// attributes of the proposal on the transparency block of the registered record.
func TestIdentityPartOnRegisteredBlock(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.LegalName = "Acme Renamed"
	proposed.Services = append([]model.WalletRelyingPartyService{}, registered.Services...)
	s := proposed.Services[0]
	s.SubEntitlements = []string{"sub-entitlement-test"}
	s.ServiceTradeName = "Renamed service"
	s.IntendedUses = append(append([]model.IntendedUse{}, s.IntendedUses...), model.IntendedUse{IntendedUseID: "iuse-new"})
	proposed.Services[0] = s
	// A new service with no identity attribute belongs to the transparency part; one with identity
	// attributes does not.
	proposed.Services = append(proposed.Services,
		model.WalletRelyingPartyService{ServiceIdentifier: "srv-plain", ServiceTradeName: "Plain"},
		model.WalletRelyingPartyService{ServiceIdentifier: "srv-dns", DNSNames: []string{"new.acme.example"}},
	)

	got := workflow.IdentityPartOnRegisteredBlock(registered, proposed)
	if got.LegalName != "Acme Renamed" {
		t.Errorf("the identity block of the proposal is kept, got %q", got.LegalName)
	}
	if len(got.Services) != 2 || got.Services[0].ServiceIdentifier != "srv-01" || got.Services[1].ServiceIdentifier != "srv-dns" {
		t.Fatalf("services: %+v", got.Services)
	}
	if len(got.Services[0].SubEntitlements) != 1 {
		t.Error("the identity attributes of the service are kept")
	}
	if got.Services[0].ServiceTradeName != registered.Services[0].ServiceTradeName || len(got.Services[0].IntendedUses) != 1 {
		t.Errorf("the transparency block of the service stays as registered: %+v", got.Services[0])
	}
	// The proposal and the registered record are not changed.
	if len(proposed.Services[0].IntendedUses) != 2 || registered.Services[0].SubEntitlements != nil {
		t.Error("the inputs were modified")
	}
}

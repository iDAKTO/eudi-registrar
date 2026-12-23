// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func TestClearServerManagedFields(t *testing.T) {
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	wrp := model.WalletRelyingParty{
		Identifier:             "FR-SIREN-000000109",
		LegalName:              "First Organisation",
		Country:                "FR",
		OrganizationIdentifier: "NTRFR-999999999",
		RegistryURI:            "https://elsewhere.example/wrp/x",
		Status:                 model.WRPStatusRegistered,
		Version:                42,
		RegisteredAt:           past,
		UpdatedAt:              past,
		Certificates:           []model.CertificateHistoryEntry{{ID: "forged", Type: "WRPAC", Status: "VALID"}},
		StatusHistory:          []model.StatusHistoryEntry{{}},
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-01",
			Entitlements:      []string{"Service_Provider"},
			Status:            "REVOKED",
			IntendedUses: []model.IntendedUse{{
				IntendedUseID: "use-01",
				Status:        "REVOKED",
				CreatedAt:     past,
				RevokedAt:     &past,
			}},
		}},
	}

	wrp.ClearServerManagedFields(now)

	if len(wrp.Certificates) != 0 || len(wrp.StatusHistory) != 0 {
		t.Errorf("histories kept: %d certificate(s), %d status entr(ies)", len(wrp.Certificates), len(wrp.StatusHistory))
	}
	if wrp.Status != "" || wrp.Version != 0 || !wrp.RegisteredAt.IsZero() || !wrp.UpdatedAt.IsZero() {
		t.Errorf("status, version or dates kept: %q, %d, %v, %v", wrp.Status, wrp.Version, wrp.RegisteredAt, wrp.UpdatedAt)
	}
	if wrp.RegistryURI != "" || wrp.OrganizationIdentifier != "" {
		t.Errorf("registry URI or organisation identifier kept: %q, %q", wrp.RegistryURI, wrp.OrganizationIdentifier)
	}
	srv := wrp.Services[0]
	if srv.Status != "ACTIVE" || srv.IntendedUses[0].Status != "ACTIVE" {
		t.Errorf("service or intended use not active: %q, %q", srv.Status, srv.IntendedUses[0].Status)
	}
	if use := srv.IntendedUses[0]; !use.CreatedAt.Equal(now) || use.RevokedAt != nil {
		t.Errorf("intended use dates kept: %v, %v", use.CreatedAt, use.RevokedAt)
	}
	// What the declarant declares is untouched.
	if wrp.Identifier != "FR-SIREN-000000109" || wrp.LegalName != "First Organisation" || srv.ServiceIdentifier != "srv-01" || srv.IntendedUses[0].IntendedUseID != "use-01" {
		t.Errorf("declared fields were modified: %+v", wrp)
	}

	var none *model.WalletRelyingParty
	none.ClearServerManagedFields(now) // must not panic
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"reflect"
	"testing"
	"time"
)

func TestClone_IsDeepAndEqual(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	orig := &WalletRelyingParty{
		Identifier: "X", RegisteredAt: now, Contact: &ElectronicAddress{Email: "a@example.org"},
		Services: []WalletRelyingPartyService{{
			ServiceIdentifier: "s", Entitlements: []string{"Service_Provider"},
			IntendedUses: []IntendedUse{{IntendedUseID: "u", RevokedAt: &now, Credentials: []Credential{{Claims: []Claim{{Path: []any{"a", 1}}}}}}},
		}},
		Certificates: []CertificateHistoryEntry{{ID: "c", RevokedAt: &now}},
	}
	cp := orig.Clone()
	if !reflect.DeepEqual(orig, cp) {
		t.Fatal("the clone must equal the original")
	}
	cp.Services[0].Entitlements[0] = "x"
	cp.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path[0] = "b"
	*cp.Services[0].IntendedUses[0].RevokedAt = now.Add(time.Hour)
	cp.Contact.Email = "b@example.org"
	cp.Certificates[0].ID = "d"
	if orig.Services[0].Entitlements[0] != "Service_Provider" || orig.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path[0] != "a" ||
		!orig.Services[0].IntendedUses[0].RevokedAt.Equal(now) || orig.Contact.Email != "a@example.org" || orig.Certificates[0].ID != "c" {
		t.Fatal("writing into the clone changed the original")
	}
	var nilWRP *WalletRelyingParty
	if nilWRP.Clone() != nil {
		t.Error("the clone of nil is nil")
	}
}

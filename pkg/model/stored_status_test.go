// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// The counters of valid certificates count them for an organisation that is registered, whatever
// the spelling of the stored status, and for none other: a status that is not one of the known
// ones counts nothing.
func TestActiveCertificateCounters_ReadTheStoredStatus(t *testing.T) {
	for _, c := range []struct {
		stored string
		want   int
	}{
		{"REGISTERED", 1}, {"ACTIVE", 1}, {"", 1}, {" registered ", 1},
		{"SUSPENDED", 0}, {"suspended", 0}, {" CANCELLED ", 0}, {"revoked", 0},
		{"Canceled", 0}, {"unknown", 0},
	} {
		wrp := &model.WalletRelyingParty{Status: c.stored, Certificates: []model.CertificateHistoryEntry{
			{Type: "WRPAC", Status: "VALID"}, {Type: "WRPRC", Status: "VALID"},
		}}
		if got := wrp.ActiveWRPACCount(); got != c.want {
			t.Errorf("status %q: %d access certificates, want %d", c.stored, got, c.want)
		}
		if got := wrp.ActiveWRPRCCount(); got != c.want {
			t.Errorf("status %q: %d registration certificates, want %d", c.stored, got, c.want)
		}
	}
}

func TestPublicRecord_PublishesTheStatusInItsNormalisedForm(t *testing.T) {
	for stored, want := range map[string]string{
		"": "REGISTERED", "ACTIVE": "REGISTERED", " registered ": "REGISTERED",
		"suspended": "SUSPENDED", "revoked": "CANCELLED", " CANCELLED ": "CANCELLED",
	} {
		pub := model.ProjectToPublic(&model.WalletRelyingParty{Identifier: "x", Status: stored})
		if pub == nil || pub.Status != want {
			t.Errorf("status %q: published %+v, want %q", stored, pub, want)
		}
	}
	for _, stored := range []string{"Canceled", "unknown", "ACTIVE " + "\u200b"} {
		if pub := model.ProjectToPublic(&model.WalletRelyingParty{Identifier: "x", Status: stored}); pub != nil {
			t.Errorf("status %q: a record is published (%q), want none", stored, pub.Status)
		}
	}
}

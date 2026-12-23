// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/model"
)

// A use whose registration certificate an operator withdrew is not reported as valid by the public
// check, as long as the measure stands; a lifted measure, or a measure on another use, changes
// nothing; a suspended or cancelled organisation is still refused.
func TestAPI_IntendedUseCheckFollowsTheOperatorMeasure(t *testing.T) {
	const use = "ouverture-compte"
	withdraw := func(w *model.WalletRelyingParty, svc, iuse, intermediary string) {
		now := time.Now().UTC()
		for i := range w.Certificates {
			c := &w.Certificates[i]
			if c.Type == "WRPRC" && c.ServiceID == svc && c.IUseID == use && (c.Status == "VALID" || c.Status == "EXPIRING") {
				c.Status, c.RevokedAt, c.OperatorHold = "REVOKED", &now, true
				c.IUseID, c.IntermediaryID = iuse, intermediary
				c.RevokedBy, c.RevocationReasonCode = "claire", "privilegeWithdrawn"
			}
		}
	}
	cases := []struct {
		name      string
		change    func(w *model.WalletRelyingParty)
		wantValid bool
	}{
		{"no measure", func(w *model.WalletRelyingParty) {}, true},
		{"registration certificate withdrawn", func(w *model.WalletRelyingParty) { withdraw(w, "srv-acme-onboarding", use, "") }, false},
		{"withdrawn through an intermediary", func(w *model.WalletRelyingParty) { withdraw(w, "srv-acme-onboarding", use, "FR-SIREN-000000042") }, false},
		{"measure lifted, certificate issued again", func(w *model.WalletRelyingParty) {
			withdraw(w, "srv-acme-onboarding", use, "")
			for i := range w.Certificates {
				if w.Certificates[i].Status == "REVOKED" && w.Certificates[i].Type == "WRPRC" {
					w.Certificates[i].OperatorHold = false
				}
			}
			w.Certificates = append(w.Certificates, model.CertificateHistoryEntry{ID: "again", Type: "WRPRC", ServiceID: "srv-acme-onboarding", IUseID: use, Status: "VALID", ExpiresAt: time.Now().Add(24 * time.Hour)})
		}, true},
		{"measure on another use", func(w *model.WalletRelyingParty) {
			w.Certificates = append(w.Certificates, model.CertificateHistoryEntry{ID: "other", Type: "WRPRC", ServiceID: "srv-acme-onboarding", IUseID: "another-use", Status: "REVOKED", OperatorHold: true})
		}, true},
		{"measure on another service", func(w *model.WalletRelyingParty) {
			w.Certificates = append(w.Certificates, model.CertificateHistoryEntry{ID: "other", Type: "WRPRC", ServiceID: "another-service", IUseID: use, Status: "REVOKED", OperatorHold: true})
		}, true},
		{"organisation suspended", func(w *model.WalletRelyingParty) { w.Status = model.WRPStatusSuspended }, false},
		{"organisation cancelled", func(w *model.WalletRelyingParty) { w.Status = model.WRPStatusCancelled }, false},
		// The status is read as the issuance side reads it: an alias, another case or spaces in the stored
		// value change nothing, so an organisation that is cancelled or suspended is never reported valid.
		{"organisation stored as revoked", func(w *model.WalletRelyingParty) { w.Status = "revoked" }, false},
		{"organisation stored as REVOKED", func(w *model.WalletRelyingParty) { w.Status = "REVOKED" }, false},
		{"organisation stored as Suspended", func(w *model.WalletRelyingParty) { w.Status = "Suspended" }, false},
		{"organisation stored as ' CANCELLED '", func(w *model.WalletRelyingParty) { w.Status = " CANCELLED " }, false},
		// A value that is none of the known statuses grants nothing either.
		{"organisation stored as an unknown status", func(w *model.WalletRelyingParty) { w.Status = "Canceled" }, false},
		{"organisation stored as ACTIVE", func(w *model.WalletRelyingParty) { w.Status = "ACTIVE" }, true},
		{"organisation stored with no status", func(w *model.WalletRelyingParty) { w.Status = "" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := newSignInRegister(t, "mock")
			w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
			if err != nil {
				t.Fatal(err)
			}
			tc.change(w)
			if err := reg.Repo.SaveWRP(w); err != nil {
				t.Fatal(err)
			}
			q := url.Values{"identifier": {reg.IDs.OwnWRP}, "serviceidentifier": {"srv-acme-onboarding"}, "intendeduseidentifier": {use}}
			rec := reg.Do("anonymous", http.MethodGet, "/wrp/check-intended-use?"+q.Encode(), nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("%d %s", rec.Code, rec.Body.String())
			}
			parsed, err := api.VerifyJWS(rec.Body.String())
			if err != nil {
				t.Fatal(err)
			}
			data := parsed.PayloadRaw["data"].(map[string]any)
			if data["valid"] != tc.wantValid || data["isRegistered"] != tc.wantValid {
				t.Fatalf("isRegistered=%v valid=%v, want both %v (details %q)", data["isRegistered"], data["valid"], tc.wantValid, data["details"])
			}
			if tc.name == "registration certificate withdrawn" && !strings.Contains(strings.ToLower(data["details"].(string)), "withdrawn") {
				t.Errorf("details = %q, want it to say the certificate was withdrawn", data["details"])
			}
		})
	}
}

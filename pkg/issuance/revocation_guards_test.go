// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// TestGuard_ApplyRefusedOnSuspendedOrCancelledWRP checks that applying a request
// never lifts a suspension nor takes a WRP out of the terminal CANCELLED state.
// Only the operator lifting the suspension (ResumeWRPAndIssueNewCertificates)
// moves a WRP from SUSPENDED to REGISTERED.
func TestGuard_ApplyRefusedOnSuspendedOrCancelledWRP(t *testing.T) {
	cases := []struct {
		wrpID  string
		status string
	}{
		{"FR-SIREN-000000059", model.WRPStatusSuspended}, // suspended in the demonstration data
		{"FR-SIREN-000000018", model.WRPStatusCancelled},
		{"FR-SIREN-000000018", "SUSPENDED"}, // alias found in the data
	}
	for _, c := range cases {
		t.Run(c.wrpID+"_"+c.status, func(t *testing.T) {
			svc, repo, _, _, tempDir := setupTestEnvironment(t)
			defer os.RemoveAll(tempDir)

			wrp, err := repo.GetWRP(c.wrpID)
			if err != nil {
				t.Fatalf("GetWRP: %v", err)
			}
			wrp.Status = c.status
			if err := repo.SaveWRP(wrp); err != nil {
				t.Fatalf("SaveWRP: %v", err)
			}
			certsBefore := len(wrp.Certificates)

			proposed := *wrp
			proposed.Services = append([]model.WalletRelyingPartyService{}, wrp.Services...)
			srv := proposed.Services[0]
			srv.IntendedUses = append(append([]model.IntendedUse{}, srv.IntendedUses...), model.IntendedUse{
				IntendedUseID: "iuse-during-suspension",
				Purpose:       []model.LanguageString{{Lang: "en", Value: "Intended use filed during the suspension"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://example.test/privacy"},
				Credentials: []model.Credential{{
					Format: "dc+sd-jwt",
					Type:   "urn:eudi:pid:1",
					Claims: []model.Claim{{Path: []any{"family_name"}}},
				}},
			})
			proposed.Services[0] = srv

			now := time.Now().UTC()
			req := &model.Request{
				RequestID:     "req-during-suspension",
				Type:          model.ReqTypeUpdateTransparency,
				WRPIdentifier: c.wrpID,
				Status:        model.ReqStatusUnderReview,
				SubmittedBy:   "declarant1",
				SubmittedAt:   &now,
				BaseVersion:   wrp.Version,
				Proposed:      proposed,
			}
			if err := repo.SaveRequest(req); err != nil {
				t.Fatalf("SaveRequest: %v", err)
			}

			err = svc.ApplyAcceptedRequest(req, "operator1")
			if !errors.Is(err, issuance.ErrWRPNotActive) {
				t.Errorf("ApplyAcceptedRequest on a %s WRP: error %v, expected ErrWRPNotActive", c.status, err)
			}
			after, _ := repo.GetWRP(c.wrpID)
			if after.Status != c.status {
				t.Errorf("status %s → %s after applying a request", c.status, after.Status)
			}
			if len(after.Certificates) != certsBefore {
				t.Errorf("certificates issued on a %s WRP: %d → %d", c.status, certsBefore, len(after.Certificates))
			}
			if r, _ := repo.GetRequest(req.RequestID); r == nil || r.Status != model.ReqStatusUnderReview {
				t.Errorf("the request changed status although it was not applied")
			}
		})
	}
}

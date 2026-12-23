// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"context"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// recordApplication writes the audit row that the application of a request leaves: whether an
// access certificate was issued, how many registration certificates, and who confirmed it under a
// measure (empty when nobody did).
func recordApplication(t *testing.T, repo repository.Repository, wrpID, requestID, wrpac, wrprc, confirmedBy string) {
	t.Helper()
	details := map[string]string{"requestId": requestID, "wrpacIssued": wrpac, "wrprcIssued": wrprc}
	if confirmedBy != "" {
		details["measureConfirmedBy"] = confirmedBy
	}
	if err := repository.RecordAudit(repo, &model.AuditEntry{
		Actor: "operator", Role: model.RoleOperator, Action: "APPLY_REQUEST", TargetType: "WRP", TargetID: wrpID, Details: details,
	}); err != nil {
		t.Fatal(err)
	}
}

// The notice of an acceptance is chosen from what the application recorded that it issued: a notice
// that certificates are available is queued only when one was issued, and the message of the status
// notice says what was issued, in the language of the notifications.
func TestNotifyDecision_AcceptanceNoticeFollowsWhatWasIssued(t *testing.T) {
	cases := []struct {
		name          string
		record        bool
		wrpac, wrprc  string
		confirmedBy   string
		lang          string
		wantCertsMail bool
		wantInMessage string
	}{
		{"both", true, "true", "2", "", "en", true, "Issued by this decision: the access certificate and the registration certificates."},
		{"access certificate only", true, "true", "0", "", "en", true, "Issued by this decision: a new access certificate."},
		{"registration certificates only", true, "false", "1", "", "en", true, "Issued by this decision: the registration certificates."},
		{"nothing, a measure withholds it", true, "false", "0", "claire", "en", false, "No certificate was issued by this decision: a measure of an operator withholds the certificate"},
		{"nothing, the change calls for none", true, "false", "0", "", "en", false, "No certificate was issued by this decision: the change calls for none."},
		{"nothing, in French", true, "false", "0", "", "fr", false, "Aucun certificat n'a été délivré par cette décision"},
		{"nothing, in Greek", true, "false", "0", "", "el", false, "Δεν εκδόθηκε κανένα πιστοποιητικό"},
		{"no record of the application", false, "", "", "", "en", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo, err := repository.NewFileRepository(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.SaveUser(&model.User{ID: "u", Username: "u", Email: "u@account.example", Role: "declarant", Status: "active"}); err != nil {
				t.Fatal(err)
			}
			if c.record {
				recordApplication(t, repo, "FR-SIREN-000000018", "req-1", c.wrpac, c.wrprc, c.confirmedBy)
			}
			// A record of another request must not be read for this one.
			recordApplication(t, repo, "FR-SIREN-000000018", "req-other", "true", "3", "")
			req := &model.RegistrationRequest{RequestID: "req-1", WRPIdentifier: "FR-SIREN-000000018", SubmittedBy: "u", Status: model.ReqStatusApplied}
			n := &recordingNotifier{}
			workflow.NotifyDecision(context.Background(), repo, n, req, model.ReqStatusUnderReview, c.lang, workflow.AcceptedDecisionReason)
			if len(n.status) != 1 {
				t.Fatalf("%d status notices, want 1", len(n.status))
			}
			if got := len(n.certs) == 1; got != c.wantCertsMail || len(n.certs) > 1 {
				t.Errorf("certificates-ready notices: %d, want %v", len(n.certs), c.wantCertsMail)
			}
			if c.wantInMessage == "" {
				if n.comments[0] != workflow.AcceptedDecisionReason {
					t.Errorf("without a record the message must stay the reason alone, got %q", n.comments[0])
				}
			} else if !strings.Contains(n.comments[0], c.wantInMessage) {
				t.Errorf("the message of the notice is %q, want it to hold %q", n.comments[0], c.wantInMessage)
			}
			if !strings.HasPrefix(n.comments[0], workflow.AcceptedDecisionReason) {
				t.Errorf("the message must begin with the reason: %q", n.comments[0])
			}
		})
	}
}

// A refusal never queues a notice of certificates and its message is the reason alone.
func TestNotifyDecision_RefusalCarriesNoStatementOnCertificates(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(&model.User{ID: "u", Username: "u", Email: "u@account.example", Role: "declarant", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	recordApplication(t, repo, "FR-SIREN-000000018", "req-1", "true", "1", "")
	req := &model.RegistrationRequest{RequestID: "req-1", WRPIdentifier: "FR-SIREN-000000018", SubmittedBy: "u", Status: model.ReqStatusRefused}
	n := &recordingNotifier{}
	workflow.NotifyDecision(context.Background(), repo, n, req, model.ReqStatusUnderReview, "en", "mandate unreadable")
	if len(n.certs) != 0 || len(n.comments) != 1 || n.comments[0] != "mandate unreadable" {
		t.Errorf("refusal: certificates notices %v, comments %q", n.certs, n.comments)
	}
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

type recordingNotifier struct {
	status, certs []string
	comments      []string
}

func (n *recordingNotifier) NotifyRequestStatus(_ context.Context, _ *model.RegistrationRequest, _, _ model.RequestStatus, comment string, to string) error {
	n.status = append(n.status, to)
	n.comments = append(n.comments, comment)
	return nil
}

func (n *recordingNotifier) NotifyCertificatesReady(_ context.Context, _ *model.WRP, to string) error {
	n.certs = append(n.certs, to)
	return nil
}

// The notices on the status of a request and on its certificates carry the operator's message, so
// they go to the address of the account that filed the request, which was verified at sign-in.
// The contact of the declaration is typed by the declarant and nobody verified it: when the
// account has no address, nothing is queued and the case is logged.
func TestNotifyDecision_NeverFallsBackToTheDeclaredContact(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []*model.User{
		{ID: "u-with", Username: "with", Email: "with@account.example", Role: "declarant", Status: "active"},
		{ID: "u-without", Username: "without", Email: "", Role: "declarant", Status: "active"},
	} {
		if err := repo.SaveUser(u); err != nil {
			t.Fatal(err)
		}
	}
	recordApplication(t, repo, "FR-SIREN-000000018", "req-1", "true", "1", "")
	newRequest := func(user string) *model.RegistrationRequest {
		req := &model.RegistrationRequest{RequestID: "req-1", WRPIdentifier: "FR-SIREN-000000018", SubmittedBy: user, Status: model.ReqStatusApplied}
		req.Proposed.Identifier = "FR-SIREN-000000018"
		req.Proposed.Contact = &model.ElectronicAddress{Email: "typed-contact@declared.example"}
		return req
	}

	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	n := &recordingNotifier{}
	workflow.NotifyDecision(context.Background(), repo, n, newRequest("with"), model.ReqStatusUnderReview, "en", "ok")
	if len(n.status) != 1 || n.status[0] != "with@account.example" || len(n.certs) != 1 || n.certs[0] != "with@account.example" {
		t.Fatalf("an account with an address gets both notices at that address: status %v, certificates %v", n.status, n.certs)
	}

	n = &recordingNotifier{}
	logged.Reset()
	workflow.NotifyDecision(context.Background(), repo, n, newRequest("without"), model.ReqStatusUnderReview, "en", "ok")
	if len(n.status)+len(n.certs) != 0 {
		t.Errorf("an account without an address must not trigger a notice to the declared contact: status %v, certificates %v", n.status, n.certs)
	}
	if !strings.Contains(logged.String(), "req-1") {
		t.Errorf("the notice that is not queued must be logged with the request number, got %q", logged.String())
	}
	if got := workflow.DeclarantEmail(repo, newRequest("without")); got != "" {
		t.Errorf("DeclarantEmail = %q, want none", got)
	}
}

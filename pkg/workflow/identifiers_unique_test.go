// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// An identifier names one legal person. A declaration under another Identifier that carries
// an identifier (type and value) of a registered organisation is refused as soon as it is filed.
func TestProcessSubmission_RefusesAnIdentifierOfAnotherOrganisation(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registered := splitTestRegisteredWRP() // FR-SIREN-000000018, SIREN 000000018
	if err := repo.SaveWRP(registered); err != nil {
		t.Fatal(err)
	}

	newcomer := splitTestRegisteredWRP()
	newcomer.Identifier = "FR-LEI-969500ACMEBANK000001"
	newcomer.Identifiers = []model.Identifier{{Type: "LEI", Value: "969500ACMEBANK000001"}, {Type: "siren", Value: " 000 000 018 "}}
	_, pending, _, err := workflow.ProcessSubmission(nil, newcomer, "mallory", nil, splitTestIDGen(), workflow.WithRegistry(repo))
	if err != nil {
		t.Fatal(err)
	}
	if f := blockingFailures(nil, pending); !f["identifiers_unique"] {
		t.Fatalf("an identifier of another organisation must be a blocking failure, got %v", f)
	}
	if pending.Status != model.ReqStatusAutoRejected {
		t.Errorf("the declaration is not rejected: %s", pending.Status)
	}

	// Its own identifiers, and a declaration that does not touch them, are not in the way.
	own := splitTestProposal(registered)
	own.LegalName = "Acme Renamed"
	_, pending, _, err = workflow.ProcessSubmission(registered, own, "alice", nil, splitTestIDGen(), workflow.WithRegistry(repo))
	if err != nil {
		t.Fatal(err)
	}
	if f := blockingFailures(nil, pending); f["identifiers_unique"] {
		t.Errorf("the organisation's own identifiers were refused: %v", f)
	}
}

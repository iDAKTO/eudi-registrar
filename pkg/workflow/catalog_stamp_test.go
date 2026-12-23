// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"context"
	"testing"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

// stampingCatalog accepts every attestation and answers with a fixed catalogue version.
type stampingCatalog struct{ version string }

func (c stampingCatalog) Validate(_ context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
	resp := &catalogclient.ValidateResponse{Valid: true, CatalogVersion: c.version}
	for _, c := range req.Credentials {
		vc := catalogclient.ValidatedCredential{KnownDoctype: true, FormatMatches: true}
		for _, cl := range c.Claims { // one answer per claim asked, with its path
			vc.Claims = append(vc.Claims, catalogclient.ValidatedClaim{Path: cl.Path, Status: "ok"})
		}
		resp.Credentials = append(resp.Credentials, vc)
	}
	return resp, nil
}

func (c stampingCatalog) ListAttestations(context.Context) (*catalogclient.AttestationListResponse, error) {
	return nil, nil
}

// A request that only changes the domain names of a service stays an identity request: the
// catalogue version stamped on an intended use the declarant did not touch is not a change, and
// nothing is applied at once.
func TestSubmission_ANewCatalogueStampAloneIsNotAChange(t *testing.T) {
	registered := splitTestRegisteredWRP()
	registered.Services[0].IntendedUses[0].CatalogVersion = "catalogue-v1"
	proposed := splitTestProposal(registered)
	proposed.Services[0].DNSNames = []string{"new.acme.example"}

	applied, pending, _, err := workflow.ProcessSubmission(registered, proposed, "declarant@acme.example", nil, splitTestIDGen(),
		workflow.WithCatalogValidator(stampingCatalog{version: "catalogue-v2"}))
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied != nil {
		t.Fatalf("a domain change produced a part applied at once (%s): %+v", applied.Type, workflow.ClassifyDiff(registered, &applied.Proposed))
	}
	if pending == nil || pending.Type != model.ReqTypeUpdateIdentity || pending.Status != model.ReqStatusUnderReview {
		t.Fatalf("expected an identity request under review, got %+v", pending)
	}
	if got := pending.Proposed.Services[0].IntendedUses[0].CatalogVersion; got != "catalogue-v1" {
		t.Errorf("untouched intended use: catalogue version %q, want the registered one", got)
	}
	if got := registered.Services[0].IntendedUses[0].CatalogVersion; got != "catalogue-v1" {
		t.Errorf("the registered record was modified: catalogue version %q", got)
	}
}

// An intended use the declarant changes is stamped with the catalogue version it was checked against.
func TestSubmission_AChangedIntendedUseIsStamped(t *testing.T) {
	registered := splitTestRegisteredWRP()
	registered.Services[0].IntendedUses[0].CatalogVersion = "catalogue-v1"
	proposed := splitTestProposal(registered)
	proposed.Services[0].IntendedUses = changedPurpose(registered.Services[0].IntendedUses)

	applied, _, _, err := workflow.ProcessSubmission(registered, proposed, "declarant@acme.example", nil, splitTestIDGen(),
		workflow.WithCatalogValidator(stampingCatalog{version: "catalogue-v2"}))
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied == nil {
		t.Fatal("a changed purpose must be applied at once")
	}
	if got := applied.Proposed.Services[0].IntendedUses[0].CatalogVersion; got != "catalogue-v2" {
		t.Errorf("changed intended use: catalogue version %q, want catalogue-v2", got)
	}
}

// downCatalog cannot be reached.
type downCatalog struct{}

func (downCatalog) Validate(context.Context, *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
	return nil, catalogclient.ErrCatalogUnavailable
}

func (downCatalog) ListAttestations(context.Context) (*catalogclient.AttestationListResponse, error) {
	return nil, catalogclient.ErrCatalogUnavailable
}

// A domain change does not touch intended uses: an unreachable catalogue does not reject it.
func TestSubmission_ADomainChangeDoesNotNeedTheCatalogue(t *testing.T) {
	registered := splitTestRegisteredWRP()
	registered.Services[0].IntendedUses[0].CatalogVersion = "catalogue-v1"
	proposed := splitTestProposal(registered)
	proposed.Services[0].DNSNames = []string{"new.acme.example"}

	_, pending, _, err := workflow.ProcessSubmission(registered, proposed, "declarant@acme.example", nil, splitTestIDGen(),
		workflow.WithCatalogValidator(downCatalog{}))
	if err != nil {
		t.Fatal(err)
	}
	if pending == nil || pending.Status != model.ReqStatusUnderReview {
		t.Fatalf("the domain change must reach the operator, got %+v", pending)
	}
	if got := pending.Proposed.Services[0].IntendedUses[0].CatalogVersion; got != "catalogue-v1" {
		t.Errorf("catalogue version %q, want the registered one", got)
	}
}

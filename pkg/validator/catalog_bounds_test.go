// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

// bareValidator has no JSON schema: the tests of this file are about the catalogue and the bounds.
func bareValidator(t *testing.T) *validator.Validator {
	t.Helper()
	v, err := validator.NewValidator("")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// catalogWRP is a verifier with one intended use and no provided attestation.
func catalogWRP() *model.WalletRelyingParty {
	wrp := fieldFormatWRP()
	wrp.Services[0].ProvidesAttestations = nil
	return wrp
}

func catalogDown() *mockCatalogValidator {
	return &mockCatalogValidator{
		fn: func(context.Context, *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
			return nil, errors.New("down")
		},
		listFn: func(context.Context) (*catalogclient.AttestationListResponse, error) { return nil, errors.New("down") },
	}
}

func hasBlockingFailure(checks []model.CheckResult) bool {
	for _, c := range checks {
		if c.Blocking && c.Result == "FAIL" {
			return true
		}
	}
	return false
}

func catalogOK(version string) *mockCatalogValidator {
	return &mockCatalogValidator{fn: func(_ context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
		resp := &catalogclient.ValidateResponse{CatalogVersion: version, Valid: true}
		for _, c := range req.Credentials {
			resp.Credentials = append(resp.Credentials, answerFor(c, "ok"))
		}
		return resp, nil
	}}
}

// answerFor is the catalogue's answer for a credential: one entry per claim asked, with its path.
func answerFor(c catalogclient.DCQLCredential, status string) catalogclient.ValidatedCredential {
	vc := catalogclient.ValidatedCredential{ID: c.ID, KnownDoctype: true, FormatMatches: true}
	for _, cl := range c.Claims {
		vc.Claims = append(vc.Claims, catalogclient.ValidatedClaim{Path: cl.Path, Status: status})
	}
	return vc
}

// A catalogue version typed by the declarant on an intended use that the catalogue did not check
// is cleared: only the registrar stamps a version.
func TestCatalogVersion_OfAnUncheckedIntendedUseIsCleared(t *testing.T) {
	v := bareValidator(t)
	wrp := catalogWRP()
	wrp.Services[0].IntendedUses[0].Credentials = nil // nothing to check against the catalogue
	wrp.Services[0].IntendedUses[0].CatalogVersion = "declared-by-the-declarant"
	v.SetCatalogValidator(catalogOK("cat-1"))
	v.ValidateWRP(wrp)
	if got := wrp.Services[0].IntendedUses[0].CatalogVersion; got != "" {
		t.Errorf("the version must be cleared, got %q", got)
	}

	// Without any catalogue configured too.
	plain := bareValidator(t)
	wrp = catalogWRP()
	wrp.Services[0].IntendedUses[0].CatalogVersion = "declared-by-the-declarant"
	plain.ValidateWRP(wrp)
	if got := wrp.Services[0].IntendedUses[0].CatalogVersion; got != "" {
		t.Errorf("the version must be cleared without a catalogue, got %q", got)
	}
}

// A declaration that leaves the intended uses and the provided attestations as registered is not
// refused because the catalogue cannot be reached, and the registered stamp is kept.
func TestCatalogDown_DoesNotRefuseADeclarationThatDoesNotTouchIntendedUses(t *testing.T) {
	v := bareValidator(t)
	v.SetCatalogValidator(catalogDown())
	registered := catalogWRP()
	registered.Services[0].IntendedUses[0].CatalogVersion = "cat-1"
	proposed := catalogWRP()
	proposed.Services[0].IntendedUses[0].CatalogVersion = "tampered"
	proposed.Services[0].ServiceTradeName = "Acme Service renamed"

	checks := v.ValidateWRPAgainst(registered, proposed)
	if hasBlockingFailure(checks) {
		t.Fatalf("an unreachable catalogue refused a declaration that does not touch intended uses: %+v", checks)
	}
	if got := proposed.Services[0].IntendedUses[0].CatalogVersion; got != "cat-1" {
		t.Errorf("the registered stamp must be kept, got %q", got)
	}

	// A changed intended use does need the catalogue.
	proposed.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Another purpose"}}
	if !hasBlockingFailure(v.ValidateWRPAgainst(registered, proposed)) {
		t.Error("a changed intended use must still be refused while the catalogue is down")
	}
}

// What the catalogue answers is bounded and checked before it is stored.
func TestCatalogAnswer_IsBoundedAndChecked(t *testing.T) {
	cases := map[string]func(req *catalogclient.ValidateRequest, resp *catalogclient.ValidateResponse){
		"version too long": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.CatalogVersion = strings.Repeat("v", 1000)
		},
		"version with markup": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.CatalogVersion = "<script>"
		},
		"more credentials than asked": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.Credentials = append(r.Credentials, r.Credentials[0], r.Credentials[0], r.Credentials[0])
		},
		"identifier that was not sent": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.Credentials[0].ID = "someone-else"
		},
		"claim path too long": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			path := make([]any, 40)
			for i := range path {
				path[i] = "a"
			}
			r.Credentials[0].Claims = []catalogclient.ValidatedClaim{{Path: path, Status: "ok"}}
		},
		"claim path element too long": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.Credentials[0].Claims = []catalogclient.ValidatedClaim{{Path: []any{strings.Repeat("a", 5000)}, Status: "ok"}}
		},
		"claim path element of another kind": func(_ *catalogclient.ValidateRequest, r *catalogclient.ValidateResponse) {
			r.Credentials[0].Claims = []catalogclient.ValidatedClaim{{Path: []any{map[string]any{"x": 1}}, Status: "ok"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := bareValidator(t)
			v.SetCatalogValidator(&mockCatalogValidator{fn: func(_ context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				resp := &catalogclient.ValidateResponse{CatalogVersion: "cat-1", Valid: true}
				for _, c := range req.Credentials {
					resp.Credentials = append(resp.Credentials, answerFor(c, "ok"))
				}
				mutate(req, resp)
				return resp, nil
			}})
			wrp := catalogWRP()
			checks := v.ValidateWRP(wrp)
			if !hasBlockingFailure(checks) {
				t.Error("an answer out of bounds must be refused")
			}
			if got := wrp.Services[0].IntendedUses[0].CatalogVersion; got != "" {
				t.Errorf("nothing of a refused answer may be stored, got version %q", got)
			}
		})
	}
	// A regular answer is accepted and stamped.
	v := bareValidator(t)
	v.SetCatalogValidator(catalogOK("2026.10.15-v1"))
	wrp := catalogWRP()
	if hasBlockingFailure(v.ValidateWRP(wrp)) {
		t.Fatal("a regular answer must be accepted")
	}
	if got := wrp.Services[0].IntendedUses[0].CatalogVersion; got != "2026.10.15-v1" {
		t.Errorf("version %q", got)
	}
}

// The number of services and intended uses of a declaration is capped.
func TestDeclarationSize_IsCapped(t *testing.T) {
	v := bareValidator(t)
	many := catalogWRP()
	use := many.Services[0].IntendedUses[0]
	many.Services[0].IntendedUses = nil
	for i := 0; i < 600; i++ {
		u := use
		u.IntendedUseID = fmt.Sprintf("iuse-%d", i)
		many.Services[0].IntendedUses = append(many.Services[0].IntendedUses, u)
	}
	calls := 0
	v.SetCatalogValidator(&mockCatalogValidator{fn: func(context.Context, *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
		calls++
		return nil, errors.New("down")
	}})
	checks := v.ValidateWRP(many)
	if c := checkByID(t, checks, "declaration_size"); c.Result != "FAIL" || !c.Blocking {
		t.Errorf("expected a blocking failure, got %+v", c)
	}
	if calls != 0 {
		t.Errorf("an oversized declaration must be refused before any call to the catalogue, got %d call(s)", calls)
	}
	tooManyServices := catalogWRP()
	for i := 0; i < 120; i++ {
		s := tooManyServices.Services[0]
		s.ServiceIdentifier = fmt.Sprintf("srv-%d", i+2)
		tooManyServices.Services = append(tooManyServices.Services, s)
	}
	if c := checkByID(t, v.ValidateWRP(tooManyServices), "declaration_size"); c.Result != "FAIL" {
		t.Errorf("too many services must be refused, got %+v", c)
	}
}

// The validation stops with the request: a context that is done reaches the catalogue calls.
func TestValidation_IsBoundByTheContext(t *testing.T) {
	v := bareValidator(t)
	var seen context.Context
	v.SetCatalogValidator(&mockCatalogValidator{fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
		seen = ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	v.ValidateWRPAgainstContext(ctx, nil, catalogWRP())
	if time.Since(start) > 5*time.Second {
		t.Error("the validation did not stop with its context")
	}
	if seen == nil {
		t.Fatal("the catalogue was not called")
	}
	if _, ok := seen.Deadline(); !ok {
		t.Error("the validation as a whole must carry a deadline")
	}
}

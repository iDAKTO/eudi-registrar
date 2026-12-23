// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"context"
	"reflect"
	"testing"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
)

// A catalogue answer that leaves one of the declared attributes out does not leave it unchecked: the
// declaration is refused.
func TestCatalogAnswer_WithFewerAttributesThanDeclaredIsRefused(t *testing.T) {
	v := bareValidator(t)
	v.SetCatalogValidator(&mockCatalogValidator{fn: func(_ context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
		resp := &catalogclient.ValidateResponse{CatalogVersion: "cat-1", Valid: true}
		for _, c := range req.Credentials {
			vc := answerFor(c, "ok")
			if len(vc.Claims) > 0 {
				vc.Claims = vc.Claims[:len(vc.Claims)-1] // the last attribute is not answered
			}
			resp.Credentials = append(resp.Credentials, vc)
		}
		return resp, nil
	}})
	wrp := catalogWRP()
	wrp.Services[0].IntendedUses[0].Credentials[0].Claims = []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"given_name"}}}
	if !hasBlockingFailure(v.ValidateWRP(wrp)) {
		t.Error("an answer that leaves an attribute out must be refused")
	}
	if wrp.Services[0].IntendedUses[0].CatalogVersion != "" {
		t.Error("nothing of a refused answer may be stored")
	}
}

// The answer is matched to the declared attributes by path: the same answer in another order is
// accepted, and the validation writes into its own copy of the intended uses, never into the arrays
// that the record it was given shares with another one.
func TestCatalogAnswer_IsMatchedByPathAndTheInputRecordIsNotWritten(t *testing.T) {
	v := bareValidator(t)
	v.SetCatalogValidator(&mockCatalogValidator{fn: func(_ context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
		resp := &catalogclient.ValidateResponse{CatalogVersion: "cat-1", Valid: true}
		for _, c := range req.Credentials {
			vc := answerFor(c, "ok")
			for i, j := 0, len(vc.Claims)-1; i < j; i, j = i+1, j-1 { // reversed
				vc.Claims[i], vc.Claims[j] = vc.Claims[j], vc.Claims[i]
			}
			// A path of the answer is another slice with the same values.
			for k := range vc.Claims {
				vc.Claims[k].Path = append([]any{}, vc.Claims[k].Path...)
			}
			resp.Credentials = append(resp.Credentials, vc)
		}
		return resp, nil
	}})
	registeredLike := catalogWRP()
	registeredLike.Services[0].IntendedUses[0].Credentials[0].Claims = []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"given_name"}}}
	snapshot := registeredLike.Clone()
	pathBefore := reflect.ValueOf(registeredLike.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path).Pointer()

	given := *registeredLike // shares the arrays of services and intended uses, as a patched copy does
	if hasBlockingFailure(v.ValidateWRP(&given)) {
		t.Fatal("a complete answer in another order must be accepted")
	}
	if given.Services[0].IntendedUses[0].CatalogVersion != "cat-1" {
		t.Error("the record that was checked must carry the stamp")
	}
	if !reflect.DeepEqual(registeredLike, snapshot) {
		t.Error("the validation changed the arrays of the record that shares them")
	}
	if got := reflect.ValueOf(registeredLike.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path).Pointer(); got != pathBefore {
		t.Error("the validation replaced a claim path inside the shared array")
	}
}

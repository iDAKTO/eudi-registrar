// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"eudi-registrar/pkg/catalogclient"
)

// TestCatalogResponses_ParsingFixtures tests parsing of responses conforming to
// the real EUDI Attestations Catalog schemas (/api/v1/catalog/*).
func TestCatalogResponses_ParsingFixtures(t *testing.T) {
	t.Run("VersionResponse JSON parsing", func(t *testing.T) {
		fixture := `{
			"catalog_version": "546c6122308a5447ef4804b410ece0d72bf00416920c7258897206cff219e750",
			"generated_at": "2026-10-15T14:04:30Z",
			"doctypes_count": 8,
			"doctypes": [
				"eu.europa.ec.av.1",
				"eu.europa.ec.eudi.bida.1",
				"eu.europa.ec.eudi.pid.1",
				"eu.europa.ec.eudi.pid.1-sdjwt",
				"fr.ft.hp.1.hpa",
				"org.iso.18013.5.1.mDL",
				"org.iso.23220.photoid.1",
				"sca-payment-account"
			]
		}`

		var resp catalogclient.VersionResponse
		if err := json.Unmarshal([]byte(fixture), &resp); err != nil {
			t.Fatalf("unmarshalling VersionResponse: %v", err)
		}
		if resp.CatalogVersion != "546c6122308a5447ef4804b410ece0d72bf00416920c7258897206cff219e750" {
			t.Errorf("unexpected catalog version: %s", resp.CatalogVersion)
		}
		if resp.DoctypesCount != 8 || len(resp.Doctypes) != 8 {
			t.Errorf("expected 8 doctypes, got count=%d, len=%d", resp.DoctypesCount, len(resp.Doctypes))
		}
	})

	t.Run("AttestationListResponse JSON parsing", func(t *testing.T) {
		fixture := `{
			"catalog_version": "546c6122308a",
			"attestations": [
				{
					"doctype": "eu.europa.ec.eudi.pid.1",
					"format": "mso_mdoc",
					"label": {
						"fr": "Person identification data (PID)",
						"en": "Person Identification Data (PID)"
					},
					"validity_days": 30,
					"mandatory_claims_count": 6,
					"optional_claims_count": 14,
					"total_claims_count": 20
				},
				{
					"doctype": "sca-payment-account",
					"format": "dc+sd-jwt",
					"type": "urn:example:sca:payment-account:1",
					"label": {
						"fr": "Attestation SCA – compte de paiement",
						"en": "SCA attestation – payment account"
					},
					"validity_days": 365,
					"mandatory_claims_count": 2,
					"optional_claims_count": 1,
					"total_claims_count": 3
				}
			]
		}`

		var resp catalogclient.AttestationListResponse
		if err := json.Unmarshal([]byte(fixture), &resp); err != nil {
			t.Fatalf("unmarshalling AttestationListResponse: %v", err)
		}
		if len(resp.Attestations) != 2 {
			t.Fatalf("expected 2 attestations, got %d", len(resp.Attestations))
		}
		att0 := resp.Attestations[0]
		if att0.Doctype != "eu.europa.ec.eudi.pid.1" || att0.Format != "mso_mdoc" {
			t.Errorf("unexpected attestation 0: %+v", att0)
		}
		if att0.Label == nil || att0.Label.FR != "Person identification data (PID)" {
			t.Errorf("unexpected label on attestation 0: %+v", att0.Label)
		}
		att1 := resp.Attestations[1]
		if att1.Type != "urn:example:sca:payment-account:1" || att1.Format != "dc+sd-jwt" {
			t.Errorf("unexpected attestation 1: %+v", att1)
		}
	})

	t.Run("ClaimsResponse JSON parsing with nested children", func(t *testing.T) {
		fixture := `{
			"catalog_version": "546c6122308a",
			"doctype": "eu.europa.ec.eudi.pid.1-sdjwt",
			"claims": [
				{
					"namespace": "",
					"element": "family_name",
					"path": ["family_name"],
					"type": "string",
					"mandatory": true,
					"children": []
				},
				{
					"namespace": "",
					"element": "place_of_birth",
					"path": ["place_of_birth"],
					"type": "object",
					"mandatory": true,
					"children": [
						{
							"name": "country",
							"type": "string",
							"mandatory": false
						},
						{
							"name": "region",
							"type": "string",
							"mandatory": false
						}
					]
				}
			]
		}`

		var resp catalogclient.ClaimsResponse
		if err := json.Unmarshal([]byte(fixture), &resp); err != nil {
			t.Fatalf("unmarshalling ClaimsResponse: %v", err)
		}
		if len(resp.Claims) != 2 {
			t.Fatalf("expected 2 claims, got %d", len(resp.Claims))
		}
		cl0 := resp.Claims[0]
		expectedPath0 := []any{"family_name"}
		if !reflect.DeepEqual(cl0.Path, expectedPath0) {
			t.Errorf("expected path %v, got %v", expectedPath0, cl0.Path)
		}
		cl1 := resp.Claims[1]
		if len(cl1.Children) != 2 {
			t.Fatalf("expected 2 children on place_of_birth, got %d", len(cl1.Children))
		}
		if cl1.Children[0].Name != "country" || cl1.Children[1].Name != "region" {
			t.Errorf("unexpected children: %+v", cl1.Children)
		}
	})

	t.Run("ValidateResponse JSON parsing with DCQL validation", func(t *testing.T) {
		fixture := `{
			"catalog_version": "546c6122308a",
			"valid": true,
			"credentials": [
				{
					"id": "cred_0",
					"doctype": "eu.europa.ec.eudi.pid.1",
					"known_doctype": true,
					"format_matches": true,
					"claims": [
						{
							"path": ["eu.europa.ec.eudi.pid.1", "family_name"],
							"status": "ok"
						},
						{
							"path": ["eu.europa.ec.eudi.pid.1", "given_name"],
							"status": "ok"
						}
					]
				}
			]
		}`

		var resp catalogclient.ValidateResponse
		if err := json.Unmarshal([]byte(fixture), &resp); err != nil {
			t.Fatalf("unmarshalling ValidateResponse: %v", err)
		}
		if !resp.Valid || len(resp.Credentials) != 1 {
			t.Fatalf("unexpected validate response: %+v", resp)
		}
		cred := resp.Credentials[0]
		if !cred.KnownDoctype || !cred.FormatMatches {
			t.Errorf("expected known doctype and matching format, got: %+v", cred)
		}
		if len(cred.Claims) != 2 {
			t.Fatalf("expected 2 claims, got %d", len(cred.Claims))
		}
		expectedClaimPath := []any{"eu.europa.ec.eudi.pid.1", "family_name"}
		if !reflect.DeepEqual(cred.Claims[0].Path, expectedClaimPath) {
			t.Errorf("expected claim path %v, got %v", expectedClaimPath, cred.Claims[0].Path)
		}
		if cred.Claims[0].Status != "ok" {
			t.Errorf("expected claim status 'ok', got %s", cred.Claims[0].Status)
		}
	})
}

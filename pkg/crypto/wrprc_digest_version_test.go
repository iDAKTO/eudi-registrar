// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// The digest computed again from an issued token is the digest computed from the record it was
// issued for: a certificate whose recorded digest has another version is still compared with
// what the record says. Both a use with its own privacy policy and a use without one (the policy
// is then the registrar's own page) are covered.
func TestWRPRCTokenContentDigestEqualsTheRecordDigest(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018", LegalName: "Bank SA", Country: "FR", URL: "",
		Contact:              &model.ElectronicAddress{Email: "contact@bank.example", URI: "https://bank.example/contact"},
		SupervisoryAuthority: model.SupervisoryAuthority{URI: "https://authority.example"},
	}
	srv := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv", ServiceTradeName: "Service", Entitlements: []string{"Service_Provider"},
		ServiceDescription: []model.LanguageString{{Lang: "en", Value: "A service"}},
		IntendedUses: []model.IntendedUse{
			{IntendedUseID: "with-policy", Purpose: []model.LanguageString{{Lang: "en", Value: "p"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://bank.example/privacy"},
				Credentials:   []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"given_name"}}}}}},
			{IntendedUseID: "no-policy", Purpose: []model.LanguageString{{Lang: "en", Value: "q"}},
				Credentials: []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}}},
		},
	}
	interm := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000026", LegalName: "Intermediary", Country: "FR"}
	for _, in := range []*model.WalletRelyingParty{nil, interm} {
		for i := range srv.IntendedUses {
			use := &srv.IntendedUses[i]
			w := *wrp
			w.RegistryURI = "https://registrar.example.org/wrp/" + w.Identifier
			p, err := BuildWRPRCPayload(&w, srv, use, 5, "https://registrar.example.org", "0.4.0.19475.3.1", in, "token-id", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(p)
			token := "e30." + base64.RawURLEncoding.EncodeToString(raw) + ".sig"
			fromToken, err := WRPRCTokenContentDigest(token)
			if err != nil {
				t.Fatal(err)
			}
			fromRecord, err := WRPRCContentDigest(wrp, srv, use, in)
			if err != nil {
				t.Fatal(err)
			}
			if fromToken != fromRecord {
				t.Errorf("use %s, intermediary %v: digest of the token %s differs from the digest of the record %s", use.IntendedUseID, in != nil, fromToken, fromRecord)
			}
		}
	}
	if _, err := WRPRCTokenContentDigest("not a token"); err == nil {
		t.Error("a string that is not a token must be refused")
	}
}

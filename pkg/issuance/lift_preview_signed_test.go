// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// ---- What the operator is shown equals what is signed -----------------------------------------

// previewClaims is the content that the page of a lift shows and the token that the lift signs, for
// one organisation: the claims of the token, and the text of the preview.
type previewClaims struct {
	claims map[string]any
	// keys are the keys of the fields the preview lists; text is what they say, to be signed.
	keys map[string]bool
	text string
}

// withheldThenLifted registers the organisation, has an operator withdraw the certificate that
// matches (use "" for the provider certificate), takes the preview of the lift, lifts with its
// digest, and returns the preview and the token that was issued.
func withheldThenLifted(t *testing.T, wrp model.WalletRelyingParty, use string) previewClaims {
	t.Helper()
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	intermediaries := registerIntermediaries(t, svc, repo, "000000208")
	wrp.UsesIntermediaries = intermediaries
	register(t, svc, repo, "req-create", wrp)
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == use {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatalf("no registration certificate for use %q", use)
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, withdrawn)
	if err != nil {
		t.Fatalf("preview of the lift: %v", err)
	}
	if len(p.Targets) != 1 {
		t.Fatalf("want one certificate to sign, got %d", len(p.Targets))
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatalf("the lift: %v", err)
	}
	var issued model.CertificateHistoryEntry
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == use {
			issued = c
		}
	}
	if issued.ID == "" || issued.ID == withdrawn {
		t.Fatal("the lift issued no certificate")
	}
	raw, err := repo.GetWRPRCJWS(wrp.Identifier, issued.ID)
	if err != nil {
		t.Fatal(err)
	}
	claims := tokenClaims(t, string(raw))
	out := previewClaims{claims: claims, keys: map[string]bool{}}
	var text []string
	for _, f := range p.Targets[0].Fields {
		out.keys[f.Key] = true
		text = append(text, f.ToSign)
	}
	out.text = strings.Join(text, "\n")
	return out
}

func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// leaves lists the scalar values of a decoded JSON value.
func leaves(v any) []any {
	switch x := v.(type) {
	case map[string]any:
		var out []any
		for _, e := range x {
			out = append(out, leaves(e)...)
		}
		return out
	case []any:
		var out []any
		for _, e := range x {
			out = append(out, leaves(e)...)
		}
		return out
	case nil:
		return nil
	default:
		return []any{x}
	}
}

// claimShown reports whether the preview shows a claim. A claim with text in it is shown when every
// piece of text of three characters or more appears in what the preview says to be signed; a claim
// with no text (a yes or no, a number) is shown when the preview has a field with the name of the
// claim.
func (p previewClaims) claimShown(name string) bool {
	if p.keys[name] {
		return true
	}
	var texts []string
	for _, l := range leaves(p.claims[name]) {
		if s, ok := l.(string); ok && len(s) >= 3 {
			texts = append(texts, s)
		}
	}
	if len(texts) == 0 {
		return false
	}
	for _, s := range texts {
		if !strings.Contains(p.text, s) {
			return false
		}
	}
	return true
}

// signedButNotByDeclaration: claims of the token that the registrar writes itself, not the
// organisation: the identifier of the token, its dates, its status pointer, the addresses of the
// registrar and the policy identifier of the standard.
var signedButNotByDeclaration = map[string]string{
	"id":                    "the identifier of the token, made at signing",
	"iat":                   "the date of signing",
	"exp":                   "the end of validity, one year after signing",
	"status":                "the position in the status list, allocated at signing",
	"registry_uri":          "the address of the registrar's own entry",
	"general_access_policy": "the registrar's own policy address",
	"certificate_policy":    "the registrar's own certificate policy address",
	"policy_id":             "the policy identifier fixed by the standard",
}

// notYetShown lists the claims that come from declared data, are signed, and that the page of a lift
// does not show today. The fix lot that shows one removes it from here; the test fails when a claim is
// neither shown nor listed, and when a listed claim is shown.
var notYetShown = map[string]string{}

// A claim whose value comes from declared data is signed by the lift only if the operator was shown
// it on the page of the lift: for a verifier certificate and for a provider certificate, every claim
// of the token that is not written by the registrar itself is shown, or is in notYetShown.
func TestLiftPreview_EveryDeclaredClaimOfTheSignedTokenIsShown(t *testing.T) {
	zenith := func(issuer bool) model.WalletRelyingParty {
		w := regressionWRP("000000109", "Zenith Legal Holdings SA", issuer, "auth.zenith.example")
		w.TradeName = "Zenith Trading"
		w.URL = "https://zenith-info.example/home"
		w.Country = "LU"
		w.IsPSB = true
		w.SupervisoryAuthority = model.SupervisoryAuthority{Name: "Zenith Authority", Country: "LU", URI: "https://zenith-authority.example", Contact: &model.ElectronicAddress{Email: "dpo@zenith-authority.example"}}
		srv := &w.Services[0]
		srv.ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Zenith service description"}}
		srv.SupportURI = "https://zenith-support.example/help"
		if issuer {
			srv.ProvidesAttestations = []model.ProvidedAttestation{
				{Format: "dc+sd-jwt", Type: "urn:zenith:attestation:one"},
				{Format: "mso_mdoc", Type: "zenith.doctype.two"},
			}
		} else {
			u := &srv.IntendedUses[0]
			u.Purpose = []model.LanguageString{{Lang: "en", Value: "Zenith purpose of the use"}}
			u.PrivacyPolicy = model.Policy{PolicyURI: "https://zenith-policy.example/privacy"}
			u.Credentials = []model.Credential{{Format: "dc+sd-jwt", Type: "urn:zenith:credential:one", Claims: []model.Claim{{Path: []any{"zenith_claim_a"}}, {Path: []any{"zenith_claim_b"}}}}}
		}
		return w
	}
	rows := []struct {
		name string
		wrp  model.WalletRelyingParty
		use  string
	}{
		{"certificate of an intended use of a verifier, through an intermediary", zenith(false), "shared-use"},
		{"certificate of a provider service, through an intermediary", zenith(true), ""},
	}
	shown := map[string]bool{}   // claim -> shown in every row where it is signed
	present := map[string]bool{} // claim -> signed in at least one row
	for _, row := range rows {
		got := withheldThenLifted(t, row.wrp, row.use)
		var names []string
		for n := range got.claims {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if _, byRegistrar := signedButNotByDeclaration[n]; byRegistrar {
				continue
			}
			present[n] = true
			ok := got.claimShown(n)
			if prev, seen := shown[n]; !seen {
				shown[n] = ok
			} else {
				shown[n] = prev && ok
			}
			if _, listed := notYetShown[n]; !ok && !listed {
				t.Errorf("%s: the token carries claim %q (%v) and the page of the lift does not show it: the operator agrees to content they were not shown; show it, or list it in notYetShown with the reason", row.name, n, got.claims[n])
			}
		}
	}
	for n, why := range notYetShown {
		switch {
		case !present[n]:
			t.Errorf("notYetShown lists %q (%s) but no token of the table carries it: remove it, or add a row that makes the token carry it", n, why)
		case shown[n]:
			t.Errorf("claim %q is shown by the page of the lift now: remove it from notYetShown", n)
		}
	}
}

// ---- Every claim from declared data changes the digest ----------------------------------------

// leftOutOfTheDigest: the claims whose change does not change the digest, each on purpose.
var leftOutOfTheDigest = map[string]string{
	"id":        "the identifier is made at signing: two certificates with the same content have different identifiers",
	"iat":       "dates: the digest says what is certified, not when",
	"exp":       "dates: the digest says what is certified, not when",
	"status":    "the status pointer is allocated at signing",
	"policy_id": "the policy identifier is fixed by the standard (the digest of a token puts the standard's value back)",
}

// The addresses that the registrar builds from its own URL are in the digest by their path, and not by
// their host: a certificate issued under another public URL of the registrar has the same content.
var registrarAddresses = map[string]string{
	"registry_uri":          "/wrp/FR-SIREN-000000109",
	"general_access_policy": "/policies/general-access",
	"certificate_policy":    "/cps/wrprc.html",
}

// mutate changes the value to another one of the same kind.
func mutate(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Slice:
		v.Set(reflect.Append(v, reflect.New(v.Type().Elem()).Elem()))
		// A string that is empty would not make the element visible: give it a value.
		last := v.Index(v.Len() - 1)
		if last.Kind() == reflect.String {
			last.SetString("x")
		}
	case reflect.Interface:
		v.Set(reflect.ValueOf(map[string]any{"changed": "x"}))
	case reflect.Ptr:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return mutate(v.Elem().Field(0))
	default:
		return false
	}
	return true
}

func tokenOf(t *testing.T, p *crypto.WRPRCPayload) string {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(raw) + ".c2ln"
}

func fullVerifierPayload(t *testing.T) *crypto.WRPRCPayload {
	t.Helper()
	w := regressionWRP("000000109", "Zenith Legal Holdings SA", false, "auth.zenith.example")
	w.SupervisoryAuthority = model.SupervisoryAuthority{Name: "Authority", Country: "LU", URI: "https://authority.example"}
	w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Described"}}
	interm := regressionWRP("000000208", "Intermediary", false)
	p, err := crypto.BuildWRPRCPayload(&w, &w.Services[0], &w.Services[0].IntendedUses[0], 7, "https://registrar.example.test", "", &interm, "id-1", time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Every field of the payload of a registration certificate, changed one at a time by reflection,
// changes the digest of the token, except the ones listed with a reason. A claim that is added to the
// payload without being added to the digest fails here until it is listed.
func TestWRPRCContentDigest_EveryClaimOfThePayloadChangesTheDigest(t *testing.T) {
	base := fullVerifierPayload(t)
	baseDigest, err := crypto.WRPRCTokenContentDigest(tokenOf(t, base))
	if err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(crypto.WRPRCPayload{})
	covered := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		raw, _ := json.Marshal(base)
		var p crypto.WRPRCPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if !mutate(reflect.ValueOf(&p).Elem().Field(i)) {
			if _, left := leftOutOfTheDigest[name]; !left {
				t.Errorf("claim %q: this test cannot change a value of kind %s: teach it to, or list the claim", name, typ.Field(i).Type.Kind())
			}
			covered[name] = true
			continue
		}
		d, err := crypto.WRPRCTokenContentDigest(tokenOf(t, &p))
		if err != nil {
			t.Fatal(err)
		}
		_, left := leftOutOfTheDigest[name]
		covered[name] = true
		switch {
		case d == baseDigest && !left:
			t.Errorf("claim %q changes and the digest does not: a certificate with other content would pass as the same one (a renewal, a resumption, a confirmation); put the claim in the digest, or list it in leftOutOfTheDigest with the reason", name)
		case d != baseDigest && left:
			t.Errorf("claim %q is listed as left out of the digest and it is in the digest: remove it from the list", name)
		}
	}
	for name := range leftOutOfTheDigest {
		if !covered[name] {
			t.Errorf("leftOutOfTheDigest lists %q, which is no claim of the payload any more: remove it", name)
		}
	}
}

// The digest computed from the declared data (the record) changes when each declared field behind a
// claim changes: the row says which declared field feeds the claim.
func TestWRPRCContentDigest_EveryDeclaredFieldBehindAClaimChangesTheDigest(t *testing.T) {
	type declared struct {
		w      model.WalletRelyingParty
		srv    model.WalletRelyingPartyService
		use    *model.IntendedUse
		interm *model.WalletRelyingParty
	}
	verifier := func() *declared {
		w := regressionWRP("000000109", "Zenith Legal Holdings SA", false, "auth.zenith.example")
		w.TradeName = "Zenith Trading"
		w.SupervisoryAuthority = model.SupervisoryAuthority{Name: "Authority", Country: "LU", URI: "https://authority.example"}
		srv := w.Services[0]
		srv.IntendedUses = append([]model.IntendedUse{}, srv.IntendedUses...)
		srv.ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Described"}}
		interm := regressionWRP("000000208", "Intermediary", false)
		use := srv.IntendedUses[0]
		return &declared{w: w, srv: srv, use: &use, interm: &interm}
	}
	provider := func() *declared {
		w := regressionWRP("000000109", "Zenith Legal Holdings SA", true, "auth.zenith.example")
		return &declared{w: w, srv: w.Services[0]}
	}
	rows := []struct {
		claim string
		base  func() *declared
		edit  func(d *declared)
	}{
		{"name", verifier, func(d *declared) { d.w.TradeName = "Another trade name" }},
		{"sub_ln", verifier, func(d *declared) { d.w.LegalName = "Another legal name" }},
		{"sub", verifier, func(d *declared) { d.w.Identifiers = []model.Identifier{{Type: "SIREN", Value: "000000117"}} }},
		{"country", verifier, func(d *declared) { d.w.Country = "LU" }},
		{"public_body", verifier, func(d *declared) { d.w.IsPSB = !d.w.IsPSB }},
		{"srv_description", verifier, func(d *declared) {
			d.srv.ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Described otherwise"}}
		}},
		{"entitlements", provider, func(d *declared) { d.srv.Entitlements = []string{"QEAA_Provider"} }},
		{"provides_attestations", provider, func(d *declared) {
			d.srv.ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:other:1"}}
		}},
		{"privacy_policy", verifier, func(d *declared) { d.use.PrivacyPolicy = model.Policy{PolicyURI: "https://other.example/privacy"} }},
		{"info_uri", verifier, func(d *declared) { d.w.URL = "https://other.example/info" }},
		{"support_uri", verifier, func(d *declared) { d.srv.SupportURI = "https://other.example/support" }},
		{"supervisory_authority", verifier, func(d *declared) { d.w.SupervisoryAuthority.URI = "https://other-authority.example" }},
		{"intended_use_id", verifier, func(d *declared) { d.use.IntendedUseID = "another-use" }},
		{"purpose", verifier, func(d *declared) { d.use.Purpose = []model.LanguageString{{Lang: "en", Value: "Another purpose"}} }},
		{"credentials", verifier, func(d *declared) {
			d.use.Credentials = append(append([]model.Credential{}, d.use.Credentials...), model.Credential{Format: "dc+sd-jwt", Type: "urn:eudi:other:1", Claims: []model.Claim{{Path: []any{"x"}}}})
		}},
		{"act", verifier, func(d *declared) { d.interm = nil }},
		{"intermediary", verifier, func(d *declared) { d.interm.TradeName = "Another intermediary name" }},
	}
	digest := func(d *declared) string {
		t.Helper()
		out, err := crypto.WRPRCContentDigest(&d.w, &d.srv, d.use, d.interm)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	covered := map[string]bool{}
	for _, r := range rows {
		covered[r.claim] = true
		before := digest(r.base())
		d := r.base()
		r.edit(d)
		if digest(d) == before {
			t.Errorf("claim %q: changing the declared data behind it does not change the digest: a certificate with other content would pass as the same one", r.claim)
		}
	}
	typ := reflect.TypeOf(crypto.WRPRCPayload{})
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		_, left := leftOutOfTheDigest[name]
		_, address := registrarAddresses[name]
		if !left && !address && !covered[name] {
			t.Errorf("claim %q of the payload has no row in this table: add the declared field behind it", name)
		}
	}
}

// The registrar's own addresses: another host gives the same digest, another path does not.
func TestWRPRCContentDigest_TheHostOfTheRegistrarsAddressesIsLeftOut(t *testing.T) {
	base := fullVerifierPayload(t)
	baseDigest, _ := crypto.WRPRCTokenContentDigest(tokenOf(t, base))
	for claim, path := range registrarAddresses {
		p := *base
		other := "https://another-host.example"
		switch claim {
		case "registry_uri":
			p.RegistryURI = other + path
		case "general_access_policy":
			p.GeneralAccessPolicy = other + path
		case "certificate_policy":
			p.CertificatePolicy = other + path
		}
		if d, _ := crypto.WRPRCTokenContentDigest(tokenOf(t, &p)); d != baseDigest {
			t.Errorf("claim %q: the host of the registrar's own address changes the digest: a change of the public URL would look like a change of content", claim)
		}
	}
}

var _ = fmt.Sprintf
var _ repository.Repository
var _ *issuance.Service

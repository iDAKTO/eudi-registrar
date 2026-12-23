// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"fmt"
	"regexp"
	"strings"

	"eudi-registrar/pkg/model"
)

// Formats of the machine-readable fields a declarant can set. These values are
// shown on public and operator pages, written in certificates and used to build
// file names and URLs: none of them may carry markup, spaces or control
// characters.
var (
	reCountryCode = regexp.MustCompile(`^[A-Z]{2}$`)
	// The identifier of an organisation is the key of its record: at most 64 characters, the width
	// of the columns that hold it.
	reWRPIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	// The type of an identifier is compared as it is written (trimmed, ASCII letters in upper case):
	// punctuation around or inside its words would make another type of the same name, so the same
	// number under it would be neither found as a duplicate nor checked as a SIREN or a VAT number.
	// Letters, digits and a single underscore between them are accepted (TAX_NUMBER, NATIONAL_ID).
	reIdentifierType = regexp.MustCompile(`^[A-Za-z0-9]+(_[A-Za-z0-9]+)*$`)
	reIdentifierVal  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/:-]{0,63}$`)
	reLocalID        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	reFormatName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+_.-]{0,31}$`)
	// A type: no space, markup, control, separator or invisible formatting character.
	reTypeName = regexp.MustCompile("^[^<>\"'`&\\p{C}\\p{Z}]{1,256}$")
	reLanguage = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$`)
)

// iso3166Alpha2 lists the officially assigned ISO 3166-1 alpha-2 codes. The European Union also uses
// EL for Greece (instead of GR), UK for the United Kingdom (instead of GB) and XK for Kosovo.
var iso3166Alpha2 = func() map[string]bool {
	codes := strings.Fields(`AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
EL UK XK`)
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}()

// IsKnownCountryCode reports whether code is an ISO 3166-1 alpha-2 code or one of the codes the
// European Union uses (EL, UK, XK).
func IsKnownCountryCode(code string) bool {
	return iso3166Alpha2[code]
}

type fieldKind int

const (
	// Shape of machine-readable fields (check field_format_valid).
	kindCountry fieldKind = iota
	kindWRPIdentifier
	kindIdentifierType
	kindIdentifierValue
	kindLocalID
	kindFormat
	kindTypeName
	// Values written into a certificate or shown to relying parties (check certified_values_valid).
	kindName
	kindFreeText
	kindLanguage
	kindEmail
	kindPhone
	kindURI
	kindHTTPSURI
	// A text with no control character: for the values that are only kept and shown.
	kindNoControl
)

// fieldValue is one value of a submission, located by a path made of identifiers, so that the same
// value can be found in the registered record.
type fieldValue struct {
	path     string
	value    string
	kind     fieldKind
	optional bool // an empty value is not checked
}

func (f fieldValue) isFormat() bool { return f.kind <= kindTypeName }

// check returns why the value is refused, "" when it is accepted.
func (f fieldValue) check() string {
	if f.value == "" && f.optional {
		return ""
	}
	var err error
	switch f.kind {
	case kindCountry:
		if !reCountryCode.MatchString(f.value) {
			return "is not a two-letter country code"
		}
		if !IsKnownCountryCode(f.value) {
			return "is not an ISO 3166-1 alpha-2 country code"
		}
	case kindWRPIdentifier:
		return matchRule(reWRPIdentifier, f.value)
	case kindIdentifierType:
		if len(f.value) > 32 {
			return "does not have the expected format"
		}
		return matchRule(reIdentifierType, f.value)
	case kindIdentifierValue:
		return matchRule(reIdentifierVal, f.value)
	case kindLocalID:
		return matchRule(reLocalID, f.value)
	case kindFormat:
		return matchRule(reFormatName, f.value)
	case kindTypeName:
		return matchRule(reTypeName, f.value)
	case kindName:
		err = model.CheckName(f.value)
	case kindFreeText:
		err = model.CheckFreeText(f.value)
	case kindLanguage:
		return matchRule(reLanguage, f.value)
	case kindEmail:
		err = model.CheckEmail(f.value)
	case kindPhone:
		err = model.CheckPhone(f.value)
	case kindURI:
		err = model.CheckURI(f.value, false)
	case kindHTTPSURI:
		err = model.CheckURI(f.value, true)
	case kindNoControl:
		err = model.CheckNoControl(f.value)
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func matchRule(re *regexp.Regexp, v string) string {
	if re.MatchString(v) {
		return ""
	}
	return "does not have the expected format"
}

// collectFields lists the values of an organisation that the field checks apply to.
func collectFields(wrp *model.WalletRelyingParty) []fieldValue {
	var out []fieldValue
	add := func(path, value string, kind fieldKind, optional bool) {
		out = append(out, fieldValue{path: path, value: value, kind: kind, optional: optional})
	}
	addContact := func(prefix string, c *model.ElectronicAddress) {
		if c == nil {
			return
		}
		add(prefix+".email", c.Email, kindEmail, true)
		add(prefix+".phone", c.Phone, kindPhone, true)
		add(prefix+".uri", c.URI, kindURI, true)
	}
	addPostal := func(prefix string, a *model.PostalAddress) {
		if a == nil {
			return
		}
		add(prefix+".streetAddress", a.StreetAddress, kindName, true)
		add(prefix+".postalCode", a.PostalCode, kindName, true)
		add(prefix+".locality", a.Locality, kindName, true)
		add(prefix+".stateOrProvince", a.StateOrProvince, kindName, true)
		add(prefix+".country", a.Country, kindCountry, true)
	}
	addLangs := func(prefix string, items []model.LanguageString) {
		for i, l := range items {
			add(fmt.Sprintf("%s[%d].lang", prefix, i), l.Lang, kindLanguage, false)
			add(fmt.Sprintf("%s[%d].value", prefix, i), l.Value, kindFreeText, false)
		}
	}

	if wrp.Identifier != "" {
		add("identifier", wrp.Identifier, kindWRPIdentifier, false)
	}
	add("country", wrp.Country, kindCountry, false)
	add("legalName", wrp.LegalName, kindName, true)
	add("tradeName", wrp.TradeName, kindName, true)
	add("url", wrp.URL, kindURI, true)
	addContact("contact", wrp.Contact)
	if rep := wrp.LegalRepresentative; rep != nil {
		add("legalRepresentative.name", rep.Name, kindName, true)
		add("legalRepresentative.email", rep.Email, kindEmail, true)
		add("legalRepresentative.phone", rep.Phone, kindPhone, true)
		add("legalRepresentative.role", rep.Role, kindName, true)
	}
	addPostal("postalAddress", wrp.PostalAddress)
	add("supervisoryAuthority.country", wrp.SupervisoryAuthority.Country, kindCountry, true)
	add("supervisoryAuthority.name", wrp.SupervisoryAuthority.Name, kindName, true)
	add("supervisoryAuthority.uri", wrp.SupervisoryAuthority.URI, kindURI, true)
	addContact("supervisoryAuthority.contact", wrp.SupervisoryAuthority.Contact)
	for i, name := range wrp.UsesIntermediaries {
		add(fmt.Sprintf("usesIntermediaries[%d]", i), name, kindNoControl, true)
	}
	for i, id := range wrp.Identifiers {
		add(fmt.Sprintf("identifiers[%d].type", i), id.Type, kindIdentifierType, false)
		add(fmt.Sprintf("identifiers[%d].value", i), id.Value, kindIdentifierValue, false)
	}
	for _, srv := range wrp.Services {
		sp := fmt.Sprintf("services[%s]", srv.ServiceIdentifier)
		add(sp+".serviceIdentifier", srv.ServiceIdentifier, kindLocalID, false)
		add(sp+".serviceTradeName", srv.ServiceTradeName, kindName, true)
		add(sp+".supportURI", srv.SupportURI, kindURI, true)
		for j, dns := range srv.DNSNames {
			add(fmt.Sprintf("%s.dnsNames[%d]", sp, j), dns, kindNoControl, true)
		}
		addContact(sp+".contact", srv.Contact)
		addLangs(sp+".srvDescription", srv.ServiceDescription)
		for j, sub := range srv.SubEntitlements {
			add(fmt.Sprintf("%s.subEntitlements[%d]", sp, j), sub, kindTypeName, false)
		}
		for j, served := range srv.ServedWRPServices {
			add(fmt.Sprintf("%s.servedWRPServices[%d]", sp, j), served, kindTypeName, false)
		}
		for j, pa := range srv.ProvidesAttestations {
			add(fmt.Sprintf("%s.providesAttestations[%d].format", sp, j), pa.Format, kindFormat, false)
			add(fmt.Sprintf("%s.providesAttestations[%d].type", sp, j), pa.Type, kindTypeName, false)
		}
		for _, iuse := range srv.IntendedUses {
			ip := fmt.Sprintf("%s.intendedUses[%s]", sp, iuse.IntendedUseID)
			add(ip+".intendedUseIdentifier", iuse.IntendedUseID, kindLocalID, false)
			add(ip+".privacyPolicy", iuse.PrivacyPolicy.PolicyURI, kindHTTPSURI, true)
			add(ip+".privacyPolicyType", iuse.PrivacyPolicy.Type, kindNoControl, true)
			addLangs(ip+".purpose", iuse.Purpose)
			for k, cred := range iuse.Credentials {
				cp := fmt.Sprintf("%s.credentials[%d]", ip, k)
				add(cp+".format", cred.Format, kindFormat, false)
				add(cp+".type", cred.Type, kindTypeName, true)
				for l, claim := range cred.Claims {
					for m, dn := range claim.DisplayName {
						add(fmt.Sprintf("%s.claims[%d].displayName[%d].lang", cp, l, m), dn.Lang, kindNoControl, true)
						add(fmt.Sprintf("%s.claims[%d].displayName[%d].value", cp, l, m), dn.Value, kindNoControl, true)
					}
				}
			}
		}
	}
	return out
}

// checkFieldFormats refuses machine-readable fields that do not have the expected shape (country
// code, identifiers, credential formats and types), and values that go to certificates or to
// relying parties and are not plain text of a reasonable length (names, descriptions, e-mail
// addresses, telephone numbers, URLs; the privacy policy must be an https URL).
//
// A value that the registered record already holds, unchanged, is not checked again: a record
// registered before a rule existed stays updatable, and only new or changed values must satisfy it.
func checkFieldFormats(registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	known := make(map[string]string)
	if registered != nil {
		for _, f := range collectFields(registered) {
			known[f.path] = f.value
		}
	}

	var badFormat, badValue []string
	for _, f := range collectFields(wrp) {
		why := f.check()
		if why == "" {
			continue
		}
		if prev, ok := known[f.path]; ok && prev == f.value {
			continue
		}
		msg := fmt.Sprintf("%s (%q) %s", f.path, truncateForDetail(f.value), why)
		if f.isFormat() {
			badFormat = append(badFormat, msg)
		} else {
			badValue = append(badValue, msg)
		}
	}

	return []model.CheckResult{
		fieldCheckResult("field_format_valid", "Format of identifiers, country code and credential types",
			"All machine-readable fields have the expected format", badFormat),
		fieldCheckResult("certified_values_valid", "Names, contact details and URLs that go to certificates",
			"Names, contact details and URLs are plain text of a reasonable length; the privacy policy is an https URL", badValue),
	}
}

func fieldCheckResult(id, title, okDetail string, invalid []string) model.CheckResult {
	if len(invalid) == 0 {
		return model.CheckResult{ID: id, Block: "identity", Title: title, Result: "PASS", Detail: okDetail, Blocking: true}
	}
	return model.CheckResult{ID: id, Block: "identity", Title: title, Result: "FAIL", Detail: "Invalid value: " + strings.Join(invalid, "; "), Blocking: true}
}

// truncateForDetail keeps check details short whatever the submitted value.
func truncateForDetail(v string) string {
	const max = 60
	r := []rune(v)
	if len(r) > max {
		return string(r[:max]) + "…"
	}
	return v
}

// checkUniqueIdentifiers refuses an organisation that declares the same service identifier twice,
// or the same intended-use identifier twice (in one service or in two): each certificate is
// identified by them.
func checkUniqueIdentifiers(wrp *model.WalletRelyingParty) []model.CheckResult {
	var dups []string
	seenSrv := make(map[string]bool)
	seenUse := make(map[string]bool)
	for _, srv := range wrp.Services {
		if seenSrv[srv.ServiceIdentifier] {
			dups = append(dups, fmt.Sprintf("service %q", truncateForDetail(srv.ServiceIdentifier)))
		}
		seenSrv[srv.ServiceIdentifier] = true
		for _, iuse := range srv.IntendedUses {
			if seenUse[iuse.IntendedUseID] {
				dups = append(dups, fmt.Sprintf("intended use %q", truncateForDetail(iuse.IntendedUseID)))
			}
			seenUse[iuse.IntendedUseID] = true
		}
	}
	if len(dups) > 0 {
		return []model.CheckResult{{
			ID:       "service_identifiers_unique",
			Block:    "identity",
			Title:    "Unique service and intended-use identifiers",
			Result:   "FAIL",
			Detail:   "Identifier declared more than once: " + strings.Join(dups, ", "),
			Blocking: true,
		}}
	}
	return []model.CheckResult{{
		ID:       "service_identifiers_unique",
		Block:    "identity",
		Title:    "Unique service and intended-use identifiers",
		Result:   "PASS",
		Detail:   "Service and intended-use identifiers are unique within the organisation",
		Blocking: true,
	}}
}

// CheckIntendedUsesEntitlement is the rule below for callers outside the validator: the workflow
// runs it on the record as it will be once the part of a request that is applied at once is
// applied, not only on the record that was proposed.
func CheckIntendedUsesEntitlement(wrp *model.WalletRelyingParty) []model.CheckResult {
	return checkIntendedUsesEntitlement(wrp)
}

// checkIntendedUsesEntitlement refuses intended uses on a service that does not hold the
// Service_Provider entitlement: only a verifier declares what it asks wallets for, and a
// registration certificate is issued per intended use of a verifier.
func checkIntendedUsesEntitlement(wrp *model.WalletRelyingParty) []model.CheckResult {
	var bad []string
	for _, srv := range wrp.Services {
		if len(srv.IntendedUses) > 0 && !isServiceProvider(&srv) {
			bad = append(bad, srv.ServiceIdentifier)
		}
	}
	if len(bad) > 0 {
		return []model.CheckResult{{
			ID:       "intended_uses_entitlement",
			Block:    "identity",
			Title:    "Intended uses and the Service_Provider entitlement",
			Result:   "FAIL",
			Detail:   fmt.Sprintf("Intended uses are declared on service(s) that do not hold the Service_Provider entitlement: %s", strings.Join(bad, ", ")),
			Blocking: true,
		}}
	}
	return nil
}

// CheckDeclaredIntermediaries checks that every intermediary an organisation declares is
// registered and has the intermediary status. A registration certificate is issued through each
// declared intermediary, so a name that does not resolve must not reach issuance.
func CheckDeclaredIntermediaries(wrp *model.WalletRelyingParty, getWRP func(id string) (*model.WalletRelyingParty, error)) []model.CheckResult {
	var checks []model.CheckResult
	for _, id := range wrp.UsesIntermediaries {
		inter, err := getWRP(id)
		switch {
		case err != nil || inter == nil:
			checks = append(checks, model.CheckResult{
				ID:       "intermediary_exists_" + id,
				Block:    "identity",
				Title:    "Existence of the declared intermediary",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Intermediary %s declared by %s not found in the register", truncateForDetail(id), wrp.Identifier),
				Blocking: true,
			})
		case !inter.IsIntermediary:
			checks = append(checks, model.CheckResult{
				ID:       "intermediary_status_" + id,
				Block:    "identity",
				Title:    "Intermediary status verified",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Entity %s declared in usesIntermediaries does not have intermediary status", truncateForDetail(id)),
				Blocking: true,
			})
		}
	}
	return checks
}

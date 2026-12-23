// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
	"eudi-registrar/spec/ts5"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Allowed entitlements per Annex I §12 of CIR (EU) 2025/848 consolidated with 2026/1730
var ValidEntitlements = map[string]bool{
	"Service_Provider":             true,
	"QEAA_Provider":                true,
	"Non_Q_EAA_Provider":           true,
	"PUB_EAA_Provider":             true,
	"PID_Provider":                 true,
	"QCert_for_ESeal_Provider":     true,
	"QCert_for_ESig_Provider":      true,
	"rQSigCDs_Provider":            true,
	"rQSealCDs_Provider":           true,
	"ESig_ESeal_Creation_Provider": true,
}

// Known sensitive claim paths that are flagged for a posteriori surveillance
var SensitiveClaimPaths = map[string]bool{
	"personal_administrative_number": true,
	"national_id_number":             true,
	"tax_number":                     true,
	"social_security_number":         true,
	"portrait":                       true,
	"biometric_template":             true,
	"health_data":                    true,
}

// IsSensitiveClaim determines if a claim path corresponds to a sensitive attribute
// subject to a posteriori surveillance. Returns true and the formatted path.
func IsSensitiveClaim(c model.Claim) (bool, string) {
	formatted := c.DisplayPath()
	for _, elem := range c.Path {
		if elem == nil {
			continue
		}
		s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", elem)))
		if SensitiveClaimPaths[s] ||
			strings.Contains(s, "tax") ||
			strings.Contains(s, "ssn") ||
			strings.Contains(s, "social_security") ||
			strings.Contains(s, "national_id") ||
			strings.Contains(s, "administrative_number") ||
			strings.Contains(s, "biometric") ||
			strings.Contains(s, "health") ||
			strings.Contains(s, "criminal") ||
			strings.Contains(s, "portrait") {
			return true, formatted
		}
	}
	return false, ""
}

// CatalogValidator defines the interface to validate claims against an external Attestations Catalog.
type CatalogValidator interface {
	Validate(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error)
	ListAttestations(ctx context.Context) (*catalogclient.AttestationListResponse, error)
}

// Validator validates WRP models against JSON schema and business rules.
type Validator struct {
	schema           *jsonschema.Schema
	catalogValidator CatalogValidator
}

// SetCatalogValidator injects the catalog validation client.
func (v *Validator) SetCatalogValidator(cv CatalogValidator) {
	v.catalogValidator = cv
}

// NewValidator initializes a Validator with the TS5 JSON Schema read from schemaPath. Without a
// path, or when the file does not exist, the validator has no schema: production code uses
// NewDefaultValidator.
func NewValidator(schemaPath string) (*Validator, error) {
	v := &Validator{}
	if schemaPath != "" {
		if _, err := os.Stat(schemaPath); err == nil {
			rawSchema, err := os.ReadFile(schemaPath)
			if err != nil {
				return nil, fmt.Errorf("reading JSON schema %s: %w", schemaPath, err)
			}
			sch, err := compileTS5Schema(rawSchema, "file://"+schemaPath)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", schemaPath, err)
			}
			v.schema = sch
		}
	}
	return v, nil
}

// NewDefaultValidator initializes a Validator with the TS5 JSON Schema embedded in the binary.
func NewDefaultValidator() (*Validator, error) {
	sch, err := compileTS5Schema(ts5.Schema, "file:///ts5/data-model.schema.json")
	if err != nil {
		return nil, fmt.Errorf("embedded TS5 schema: %w", err)
	}
	return &Validator{schema: sch}, nil
}

func compileTS5Schema(rawSchema []byte, schemaURI string) (*jsonschema.Schema, error) {
	var schemaMap map[string]any
	if err := json.Unmarshal(rawSchema, &schemaMap); err != nil {
		return nil, fmt.Errorf("parsing JSON schema: %w", err)
	}
	// Upstream spec/ts5/data-model.schema.json has an erratum where path is typed as "string"
	// but described as "A non-empty array of strings, nulls and non-negative integers" (TS5 Table 2.4.2).
	// Adjust in-memory Claim.properties.path.type to allow array without touching spec/ files on disk.
	if defs, ok := schemaMap["definitions"].(map[string]any); ok {
		if claim, ok := defs["Claim"].(map[string]any); ok {
			if props, ok := claim["properties"].(map[string]any); ok {
				if pathProp, ok := props["path"].(map[string]any); ok {
					pathProp["type"] = []any{"string", "array"}
				}
			}
		}
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemaURI, schemaMap); err != nil {
		return nil, fmt.Errorf("adding in-memory schema: %w", err)
	}
	sch, err := c.Compile(schemaURI)
	if err != nil {
		return nil, fmt.Errorf("compiling JSON schema: %w", err)
	}
	return sch, nil
}

// ValidateJSON validates an arbitrary JSON payload against the TS5 schema.
func (v *Validator) ValidateJSON(data []byte) error {
	if v.schema == nil {
		return nil
	}
	var vData any
	if err := json.Unmarshal(data, &vData); err != nil {
		return fmt.Errorf("parsing JSON for schema validation: %w", err)
	}
	return v.schema.Validate(vData)
}

// ValidateWRP runs both JSON schema validation and all business rule checks on an organisation
// that is not registered yet.
func (v *Validator) ValidateWRP(wrp *model.WalletRelyingParty) []model.CheckResult {
	return v.ValidateWRPAgainst(nil, wrp)
}

// ValidateWRPAgainst is ValidateWRP for a submission on top of a registered record (nil for a new
// registration). A value the registered record holds unchanged is not refused for its format: a
// record registered before a rule existed stays updatable, and only new or changed values must
// satisfy the format rules.
func (v *Validator) ValidateWRPAgainst(registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	return v.ValidateWRPAgainstContext(context.Background(), registered, wrp)
}

// Bounds of a declaration. Each intended use costs a call to the catalogue and a registration
// certificate: a declaration beyond these is refused before anything is checked.
const (
	// MaxServices is the largest number of services one organisation may declare.
	MaxServices = 100
	// MaxIntendedUses is the largest number of intended uses one organisation may declare, over
	// all its services.
	MaxIntendedUses = 500
	// ValidationTimeout bounds one validation as a whole, the calls to the catalogue included.
	ValidationTimeout = 60 * time.Second
)

// ValidateWRPAgainstContext is ValidateWRPAgainst bounded by a context: the validation as a whole,
// and each call it makes to the catalogue, stops when the context is done or after
// ValidationTimeout.
func (v *Validator) ValidateWRPAgainstContext(ctx context.Context, registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	ctx, cancel := context.WithTimeout(ctx, ValidationTimeout)
	defer cancel()

	var checks []model.CheckResult
	if c := checkDeclarationSize(wrp); c != nil {
		return []model.CheckResult{*c}
	}

	// 1. JSON Schema validation (Block: identity)
	if v.schema != nil {
		raw, err := json.Marshal(wrp)
		if err != nil {
			checks = append(checks, model.CheckResult{
				ID:       "ts5_schema_valid",
				Block:    "identity",
				Title:    "TS5 JSON schema validation",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Serialisation failed: %v", err),
				Blocking: true,
			})
		} else {
			var vData any
			_ = json.Unmarshal(raw, &vData)
			normaliseForSchema(vData)
			if err := v.schema.Validate(vData); err != nil {
				checks = append(checks, model.CheckResult{
					ID:       "ts5_schema_valid",
					Block:    "identity",
					Title:    "TS5 JSON schema validation",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Schema validation failed: %v", err),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "ts5_schema_valid",
					Block:    "identity",
					Title:    "TS5 JSON schema validation",
					Result:   "PASS",
					Detail:   "Valid against the TS5 v1.5 JSON Schema",
					Blocking: true,
				})
			}
		}
	}

	// 2. Format of official identifiers & country prefixes (Block: identity)
	checks = append(checks, v.checkIdentifiers(registered, wrp)...)
	checks = append(checks, checkFieldFormats(registered, wrp)...)
	checks = append(checks, checkUniqueIdentifiers(wrp)...)

	// 3. Services and Entitlements (Block: identity)
	checks = append(checks, v.checkServices(wrp)...)
	checks = append(checks, checkIntendedUsesEntitlement(wrp)...)

	// 4. Contacts (Block: transparency, Annex I §7, blocking)
	checks = append(checks, v.checkContact(wrp)...)

	// 5. Intended uses and sensitive claims (Block: transparency)
	checks = append(checks, v.checkIntendedUses(ctx, registered, wrp)...)

	// 6. Provided attestations catalog validation (Block: identity)
	checks = append(checks, v.checkProvidedAttestations(ctx, registered, wrp)...)

	return checks
}

// ExpectedCountryPrefix returns the ISO 3166-1 alpha-2 prefix required by Annex I §6,
// taking into account that Greece must use "EL".
func ExpectedCountryPrefix(country string) string {
	c := strings.ToUpper(strings.TrimSpace(country))
	if c == "GR" {
		return "EL"
	}
	return c
}

// hasOutsideIdentifierSet reports whether s holds a character outside ASCII that is neither white
// space nor punctuation. The register compares identifiers over ASCII letters and digits only
// (model.NormalIdentifierValue, the same in the database): anything outside ASCII that could pass
// for a letter, a digit or a number is refused, so that two identifiers that look alike are not
// two different ones.
func hasOutsideIdentifierSet(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII && !unicode.IsSpace(r) && !unicode.IsPunct(r) {
			return true
		}
	}
	return false
}

// holdsIdentifier reports whether the registered record declares exactly this identifier.
func holdsIdentifier(registered *model.WalletRelyingParty, id model.Identifier) bool {
	if registered == nil {
		return false
	}
	for _, r := range registered.Identifiers {
		if r.Type == id.Type && r.Value == id.Value {
			return true
		}
	}
	return false
}

func (v *Validator) checkIdentifiers(registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	var checks []model.CheckResult

	if wrp.Identifier == "" {
		checks = append(checks, model.CheckResult{
			ID:       "wrp_identifier_present",
			Block:    "identity",
			Title:    "WRP identifier",
			Result:   "FAIL",
			Detail:   "The WRP's main identifier cannot be empty",
			Blocking: true,
		})
	}

	expectedPrefix := ExpectedCountryPrefix(wrp.Country)

	for _, id := range wrp.Identifiers {
		t := strings.ToUpper(strings.TrimSpace(id.Type))
		val := strings.ToUpper(strings.ReplaceAll(id.Value, " ", ""))

		// The register compares identifiers over ASCII letters and digits, in the database and in Go
		// (model.NormalIdentifierValue): no other letter, digit or number is accepted in a new or
		// changed identifier. One the registered record already holds, unchanged, is not refused.
		if (hasOutsideIdentifierSet(id.Type) || hasOutsideIdentifierSet(id.Value)) && !holdsIdentifier(registered, id) {
			checks = append(checks, model.CheckResult{
				ID:       "identifier_ascii",
				Block:    "identity",
				Title:    "Identifier characters",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("The identifier %q %q contains a character outside ASCII that is not a space or a punctuation mark: identifiers are written with the letters A-Z and the digits 0-9", id.Type, id.Value),
				Blocking: true,
			})
			continue
		}

		switch t {
		case "SIREN":
			num := strings.TrimPrefix(val, "FR")
			if !VerifyLuhn(num) || len(num) != 9 {
				checks = append(checks, model.CheckResult{
					ID:       "siren_valid",
					Block:    "identity",
					Title:    "SIREN validity check",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Invalid SIREN (Luhn check digit or length != 9): %s", val),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "siren_valid",
					Block:    "identity",
					Title:    "SIREN validity check",
					Result:   "PASS",
					Detail:   fmt.Sprintf("SIREN %s valid", val),
					Blocking: true,
				})
			}

		case "SIRET":
			num := strings.TrimPrefix(val, "FR")
			if !VerifyLuhn(num) || len(num) != 14 {
				checks = append(checks, model.CheckResult{
					ID:       "siret_valid",
					Block:    "identity",
					Title:    "SIRET validity check",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Invalid SIRET (Luhn check digit or length != 14): %s", val),
					Blocking: true,
				})
			}

		case "VAT", "TVA":
			if expectedPrefix != "" && !strings.HasPrefix(val, expectedPrefix) {
				checks = append(checks, model.CheckResult{
					ID:       "vat_country_prefix",
					Block:    "identity",
					Title:    "VAT number country prefix (Annex I §6)",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("VAT number %s must start with the country prefix %s (EL for Greece)", val, expectedPrefix),
					Blocking: true,
				})
			} else if len(val) < 8 {
				checks = append(checks, model.CheckResult{
					ID:       "vat_valid",
					Block:    "identity",
					Title:    "Intra-community VAT number format",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("VAT number too short: %s", val),
					Blocking: true,
				})
			}

		case "EORI":
			if expectedPrefix != "" && !strings.HasPrefix(val, expectedPrefix) {
				checks = append(checks, model.CheckResult{
					ID:       "eori_country_prefix",
					Block:    "identity",
					Title:    "EORI number country prefix (Annex I §6)",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("EORI number %s must start with the country prefix %s (EL for Greece)", val, expectedPrefix),
					Blocking: true,
				})
			} else if len(val) < 5 || len(val) > 17 {
				checks = append(checks, model.CheckResult{
					ID:       "eori_valid",
					Block:    "identity",
					Title:    "EORI number format",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Invalid EORI number length: %s", val),
					Blocking: true,
				})
			}

		case "TAX", "TAX_NUMBER":
			if expectedPrefix != "" && !strings.HasPrefix(val, expectedPrefix) {
				checks = append(checks, model.CheckResult{
					ID:       "tax_country_prefix",
					Block:    "identity",
					Title:    "Tax number country prefix (Annex I §6)",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Tax number %s must start with the country prefix %s", val, expectedPrefix),
					Blocking: true,
				})
			}

		case "LEI":
			if len(val) != 20 {
				checks = append(checks, model.CheckResult{
					ID:       "lei_valid",
					Block:    "identity",
					Title:    "LEI format (ISO 17442)",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("The LEI must have exactly 20 alphanumeric characters: %s", val),
					Blocking: true,
				})
			}

		case "OTHER", "NATIONAL_ID", "ID":
			// Annex I §3(h) & §6: Other national identifiers must have the ISO country prefix (EL for Greece)
			if expectedPrefix != "" && !strings.HasPrefix(val, expectedPrefix) {
				checks = append(checks, model.CheckResult{
					ID:       "other_id_country_prefix",
					Block:    "identity",
					Title:    "National identifier country prefix (Annex I §3(h) & §6)",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("National identifier %s (%s) must start with the country prefix %s (EL for Greece)", id.Type, val, expectedPrefix),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "other_id_country_prefix",
					Block:    "identity",
					Title:    "National identifier country prefix (Annex I §3(h) & §6)",
					Result:   "PASS",
					Detail:   fmt.Sprintf("National identifier %s valid with prefix %s", val, expectedPrefix),
					Blocking: true,
				})
			}

		case "NTR":
			// National Trade Register
			if expectedPrefix != "" && strings.HasPrefix(val, expectedPrefix) {
				sub := strings.TrimPrefix(val, expectedPrefix)
				if expectedPrefix == "FR" && len(sub) == 9 {
					if !VerifyLuhn(sub) {
						checks = append(checks, model.CheckResult{
							ID:       "ntr_siren_luhn",
							Block:    "identity",
							Title:    "SIREN check in NTR",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Invalid SIREN in NTR: %s", val),
							Blocking: true,
						})
					}
				}
			}
		}
	}

	return checks
}

func (v *Validator) checkServices(wrp *model.WalletRelyingParty) []model.CheckResult {
	var checks []model.CheckResult

	if len(wrp.Services) == 0 {
		checks = append(checks, model.CheckResult{
			ID:       "services_present",
			Block:    "identity",
			Title:    "Service declaration",
			Result:   "FAIL",
			Detail:   "At least one service must be declared",
			Blocking: true,
		})
		return checks
	}

	for _, srv := range wrp.Services {
		if srv.ServiceTradeName == "" {
			checks = append(checks, model.CheckResult{
				ID:       "service_name_present",
				Block:    "identity",
				Title:    "Service trade name",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Service %s must have a trade name", srv.ServiceIdentifier),
				Blocking: true,
			})
		}

		if len(srv.Entitlements) == 0 {
			checks = append(checks, model.CheckResult{
				ID:       "entitlements_present",
				Block:    "identity",
				Title:    "Service entitlements",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Service %s must declare at least one entitlement", srv.ServiceIdentifier),
				Blocking: true,
			})
		}

		for _, ent := range srv.Entitlements {
			short := ent
			if strings.HasPrefix(short, "https://uri.etsi.org/19475/Entitlement/") {
				short = strings.TrimPrefix(short, "https://uri.etsi.org/19475/Entitlement/")
			}
			if !ValidEntitlements[ent] && !ValidEntitlements[short] {
				checks = append(checks, model.CheckResult{
					ID:       "entitlement_known",
					Block:    "identity",
					Title:    "Entitlement validity",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Entitlement is not one of those listed in Annex I §12 CIR 2025/848: %s", ent),
					Blocking: true,
				})
			}
		}

		// D.1 check: provided_attestations_entitlement
		hasIssuerEnt := false
		for _, ent := range srv.Entitlements {
			if isIssuerEntitlement(ent) {
				hasIssuerEnt = true
				break
			}
		}
		hasProvidesAtt := len(srv.ProvidesAttestations) > 0

		if hasProvidesAtt && !hasIssuerEnt {
			checks = append(checks, model.CheckResult{
				ID:       "provided_attestations_entitlement",
				Block:    "identity",
				Title:    "Consistency of entitlements and provided attestations",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Service %s declares provided attestations without holding an issuer entitlement (PID_Provider, QEAA_Provider, PUB_EAA_Provider or Non_Q_EAA_Provider)", srv.ServiceIdentifier),
				Blocking: true,
			})
		} else if hasIssuerEnt && !hasProvidesAtt {
			checks = append(checks, model.CheckResult{
				ID:       "provided_attestations_entitlement",
				Block:    "identity",
				Title:    "Consistency of entitlements and provided attestations",
				Result:   "FAIL",
				Detail:   fmt.Sprintf("Service %s holds an issuer entitlement but declares no provided attestation", srv.ServiceIdentifier),
				Blocking: true,
			})
		} else {
			checks = append(checks, model.CheckResult{
				ID:       "provided_attestations_entitlement",
				Block:    "identity",
				Title:    "Consistency of entitlements and provided attestations",
				Result:   "PASS",
				Detail:   fmt.Sprintf("Consistency validated for service %s", srv.ServiceIdentifier),
				Blocking: true,
			})
		}
	}

	return checks
}

func isIssuerEntitlement(ent string) bool {
	short := ent
	if strings.HasPrefix(short, "https://uri.etsi.org/19475/Entitlement/") {
		short = strings.TrimPrefix(short, "https://uri.etsi.org/19475/Entitlement/")
	}
	switch strings.ToLower(short) {
	case "pid_provider", "qeaa_provider", "pub_eaa_provider", "non_q_eaa_provider":
		return true
	default:
		return false
	}
}

// IsServiceProvider reports whether a service holds the Service_Provider entitlement, and so may
// declare intended uses. A service that declares no entitlement is treated as a verifier.
func IsServiceProvider(srv *model.WalletRelyingPartyService) bool { return isServiceProvider(srv) }

func isServiceProvider(srv *model.WalletRelyingPartyService) bool {
	if srv == nil {
		return false
	}
	if len(srv.Entitlements) == 0 {
		return true
	}
	for _, ent := range srv.Entitlements {
		short := ent
		if strings.HasPrefix(short, "https://uri.etsi.org/19475/Entitlement/") {
			short = strings.TrimPrefix(short, "https://uri.etsi.org/19475/Entitlement/")
		}
		if strings.EqualFold(short, "Service_Provider") {
			return true
		}
	}
	return false
}

func (v *Validator) checkProvidedAttestations(ctx context.Context, registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	var checks []model.CheckResult

	hasProvided := false
	for _, srv := range wrp.Services {
		if len(srv.ProvidesAttestations) > 0 && !providedAttestationsUnchanged(registered, srv) {
			hasProvided = true
			break
		}
	}
	if !hasProvided || v.catalogValidator == nil {
		return nil
	}

	resp, err := v.catalogValidator.ListAttestations(ctx)
	if err != nil || resp == nil {
		if err != nil {
			log.Printf("[WARN] attestation catalogue: listing the attestations failed: %q", err.Error())
		}
		for _, srv := range wrp.Services {
			if providedAttestationsUnchanged(registered, srv) {
				continue
			}
			for _, pa := range srv.ProvidesAttestations {
				checks = append(checks, model.CheckResult{
					ID:       "catalog_provided_attestations",
					Block:    "identity",
					Title:    "Validation of provided attestations against the catalogue",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Provided attestation %s (%s): catalogue unreachable, no degraded validation", pa.Type, pa.Format),
					Blocking: true,
				})
			}
		}
		return checks
	}

	for _, srv := range wrp.Services {
		if providedAttestationsUnchanged(registered, srv) {
			continue
		}
		for _, pa := range srv.ProvidesAttestations {
			paType := strings.TrimSpace(pa.Type)
			paFmt := strings.ToLower(strings.TrimSpace(pa.Format))

			typeFound := false
			formatAndTypeFound := false

			for _, cat := range resp.Attestations {
				catDoctype := strings.TrimSpace(cat.Doctype)
				catType := strings.TrimSpace(cat.Type)
				if catType == "" {
					catType = catDoctype
				}
				catFmt := strings.ToLower(strings.TrimSpace(cat.Format))

				if paType == catType || paType == catDoctype {
					typeFound = true
					if paFmt == catFmt {
						formatAndTypeFound = true
						break
					}
				}
			}

			if formatAndTypeFound {
				checks = append(checks, model.CheckResult{
					ID:       "catalog_provided_attestations",
					Block:    "identity",
					Title:    "Provided attestation matches the catalogue",
					Result:   "PASS",
					Detail:   fmt.Sprintf("Provided attestation %s (%s) is listed in the attestation catalogue with this format", pa.Type, pa.Format),
					Blocking: true,
				})
			} else if typeFound {
				checks = append(checks, model.CheckResult{
					ID:       "catalog_provided_attestations",
					Block:    "identity",
					Title:    "Provided attestation format differs from the catalogue",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Provided attestation %s: declared format %s differs from the catalogue", pa.Type, pa.Format),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "catalog_provided_attestations",
					Block:    "identity",
					Title:    "Off-catalogue provided attestation",
					Result:   "WARN",
					Detail:   fmt.Sprintf("Provided attestation %s (%s): off-catalogue attestation, not listed in the attestation catalogue", pa.Type, pa.Format),
					Blocking: false,
				})
			}
		}
	}

	return checks
}

func (v *Validator) checkIntendedUses(ctx context.Context, registered, wrp *model.WalletRelyingParty) []model.CheckResult {
	var checks []model.CheckResult

	// The catalogue version is written on the intended uses below. The arrays of services and
	// intended uses may be shared with another record (a patched copy of the registered one, for
	// instance): they are replaced by copies first, so that a stamp is never written into memory
	// that another record reads.
	ownIntendedUses(wrp)

	for srvIdx := range wrp.Services {
		srv := &wrp.Services[srvIdx]
		if !isServiceProvider(srv) {
			continue
		}
		for iuseIdx := range srv.IntendedUses {
			iuse := &srv.IntendedUses[iuseIdx]
			// The catalogue version is the registrar's stamp, never the declarant's: an intended use
			// that is not checked against the catalogue below has none. One that the declarant did
			// not touch keeps the version it was registered with, and is not checked again (a
			// catalogue that cannot be reached must not refuse a declaration that leaves it as it
			// is).
			iuse.CatalogVersion = ""
			unchanged := false
			if reg := registeredUse(registered, srv.ServiceIdentifier, iuse.IntendedUseID); reg != nil && sameUseIgnoringStamp(*iuse, *reg) {
				iuse.CatalogVersion, unchanged = reg.CatalogVersion, true
			}
			// The privacy policy is signed into the registration certificate. That it is an
			// https URL is checked with the other values that go to certificates
			// (certified_values_valid).
			if iuse.PrivacyPolicy.PolicyURI == "" {
				checks = append(checks, model.CheckResult{
					ID:       "privacy_policy_present",
					Block:    "transparency",
					Title:    "Privacy policy",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Intended use %s must provide a privacy policy URL", iuse.IntendedUseID),
					Blocking: true,
				})
			}

			// Check purpose (Block: transparency)
			if len(iuse.Purpose) == 0 {
				checks = append(checks, model.CheckResult{
					ID:       "purpose_present",
					Block:    "transparency",
					Title:    "Declared purpose",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Intended use %s must include at least one purpose description", iuse.IntendedUseID),
					Blocking: true,
				})
			}

			// Check credentials & sensitive claims (Block: transparency)
			// Under CIR 2025/848 art. 6(3a), transparency items are collected without pre-authorization.
			// Sensitive claims are flagged for a posteriori monitoring ONLY, NEVER blocking.
			hasSensitive := false
			var sensitiveClaims []string
			for _, cred := range iuse.Credentials {
				// Format ↔ Type Coherence check (blocking)
				fmtNorm := strings.ToLower(strings.TrimSpace(cred.Format))
				typeNorm := strings.TrimSpace(cred.Type)

				if fmtNorm == "dc+sd-jwt" {
					if strings.HasPrefix(typeNorm, "eu.europa.ec.eudi") || strings.HasPrefix(typeNorm, "org.iso.") {
						checks = append(checks, model.CheckResult{
							ID:       "credential_format_type_coherent",
							Block:    "transparency",
							Title:    "Format ↔ credential type consistency",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Format/type mismatch: for the dc+sd-jwt format, the type must be a vct (e.g. urn:eudi:pid:1), not an mdoc docType (%s)", cred.Type),
							Blocking: true,
						})
					} else if !strings.HasPrefix(typeNorm, "urn:") && !strings.Contains(typeNorm, "/") && !strings.Contains(typeNorm, ":") {
						checks = append(checks, model.CheckResult{
							ID:       "credential_format_type_coherent",
							Block:    "transparency",
							Title:    "Format ↔ credential type consistency",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Format/type mismatch: for the dc+sd-jwt format, the type must be a valid vct (URI or URN, e.g. urn:eudi:pid:1): %s", cred.Type),
							Blocking: true,
						})
					} else {
						checks = append(checks, model.CheckResult{
							ID:       "credential_format_type_coherent",
							Block:    "transparency",
							Title:    "Format ↔ credential type consistency",
							Result:   "PASS",
							Detail:   fmt.Sprintf("Format %s and vct %s consistent", cred.Format, cred.Type),
							Blocking: true,
						})
					}
				} else if fmtNorm == "mso_mdoc" {
					if strings.HasPrefix(typeNorm, "urn:") {
						checks = append(checks, model.CheckResult{
							ID:       "credential_format_type_coherent",
							Block:    "transparency",
							Title:    "Format ↔ credential type consistency",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Format/type mismatch: for the mso_mdoc format, the type must be an mdoc docType (e.g. eu.europa.ec.eudi.pid.1), not a vct URN (%s)", cred.Type),
							Blocking: true,
						})
					} else {
						checks = append(checks, model.CheckResult{
							ID:       "credential_format_type_coherent",
							Block:    "transparency",
							Title:    "Format ↔ credential type consistency",
							Result:   "PASS",
							Detail:   fmt.Sprintf("Format %s and docType %s consistent", cred.Format, cred.Type),
							Blocking: true,
						})
					}
				}

				seenPaths := make(map[string]bool, len(cred.Claims))
				for _, claim := range cred.Claims {
					// The same attribute twice in one credential would be requested twice from the wallet.
					if key, err := json.Marshal(claim.Path); err == nil {
						if seenPaths[string(key)] {
							checks = append(checks, model.CheckResult{
								ID:       "claim_path_unique",
								Block:    "data_model",
								Title:    "Attribute declared once",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Intended use %s asks for the attribute %s more than once in %s", iuse.IntendedUseID, model.FormatClaimPath(claim.Path), cred.Type),
								Blocking: true,
							})
						}
						seenPaths[string(key)] = true
					}
					if err := model.ValidateClaimPathForFormat(cred.Format, claim.Path); err != nil {
						checks = append(checks, model.CheckResult{
							ID:       "claim_path_valid",
							Block:    "data_model",
							Title:    "DCQL claim path format",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Invalid claim path in %s: %v", cred.Type, err),
							Blocking: true,
						})
					}
					if isSens, pStr := IsSensitiveClaim(claim); isSens {
						hasSensitive = true
						sensitiveClaims = append(sensitiveClaims, pStr)
					}
				}
			}

			if hasSensitive {
				checks = append(checks, model.CheckResult{
					ID:       "sensitive_claims_surveillance",
					Block:    "transparency",
					Title:    "Sensitive attributes requested (ex-post monitoring)",
					Result:   "WARN",
					Detail:   fmt.Sprintf("Intended use %s requests sensitive attributes (%s): listed in the monitoring dashboard", iuse.IntendedUseID, strings.Join(sensitiveClaims, ", ")),
					Blocking: false, // Never blocks!
				})
			}

			// Remote catalogue validation
			if v.catalogValidator != nil && len(iuse.Credentials) > 0 && !unchanged {
				creds := model.ToDCQLCredentials(iuse.Credentials)
				for cIdx := range creds {
					creds[cIdx].ID = fmt.Sprintf("cred_%d", cIdx)
					for clIdx := range creds[cIdx].Claims {
						creds[cIdx].Claims[clIdx].ID = fmt.Sprintf("claim_%d_%d", cIdx, clIdx)
					}
				}

				request := &catalogclient.ValidateRequest{Credentials: creds}
				resp, err := v.catalogValidator.Validate(ctx, request)
				if err == nil && resp != nil {
					// What the catalogue answers is checked before any of it is stored: the version and
					// the claim paths end up in the register.
					err = catalogclient.CheckValidateResponse(request, resp)
				}
				if err != nil {
					log.Printf("[WARN] attestation catalogue: validating intended use failed: %q", err.Error())
				}
				if err != nil || resp == nil {
					for _, cred := range iuse.Credentials {
						checks = append(checks, model.CheckResult{
							ID:       "catalog_claims_validation",
							Block:    "transparency",
							Title:    "Validation of claims against the attestation catalogue",
							Result:   "FAIL",
							Detail:   fmt.Sprintf("Attestation %s (%s): catalogue unreachable, no degraded validation", cred.Type, cred.Format),
							Blocking: true,
						})
					}
				} else {
					hasValidatedCred := false
					for cIdx, cred := range iuse.Credentials {
						var vc *catalogclient.ValidatedCredential
						if cIdx < len(resp.Credentials) {
							vc = &resp.Credentials[cIdx]
						}

						if vc == nil {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Validation of claims against the attestation catalogue",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Attestation %s: incomplete catalogue response (no degraded validation)", cred.Type),
								Blocking: true,
							})
							continue
						}

						// Case 1: attestation absent from the catalogue (known_doctype: false), whatever the format
						if !vc.KnownDoctype {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Attestation not covered by the catalogue",
								Result:   "WARN",
								Detail:   fmt.Sprintf("Attestation %s (%s): attestation not covered by the catalogue, claims not checked", cred.Type, cred.Format),
								Blocking: false,
							})
							continue
						}

						// Case 2: known attestation, format_matches: false
						if !vc.FormatMatches {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Attestation format differs from the catalogue",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Attestation %s: declared format %s differs from the catalogue", cred.Type, cred.Format),
								Blocking: true,
							})
							continue
						}

						// Case 3: known attestation, with an unknown_claim or invalid_path claim
						var badClaims []string
						for _, cl := range vc.Claims {
							if cl.Status != "ok" {
								badClaims = append(badClaims, fmt.Sprintf("%s (%s)", model.FormatClaimPath(cl.Path), cl.Status))
							}
						}

						if len(badClaims) > 0 {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Claims not recognised by the attestation catalogue",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Attestation %s: claims not recognised by the catalogue: %s", cred.Type, strings.Join(badClaims, ", ")),
								Blocking: true,
							})
							continue
						}

						// Case 4: known attestation, all claims valid
						// Store the canonical paths as an array if they are returned, once each is a
						// valid path for the format.
						// The answer is matched to the declared claims by path, never by position.
						matched, matchErr := catalogclient.MatchClaims(creds[cIdx].Claims, vc.Claims)
						if matchErr != nil {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Validation of claims against the attestation catalogue",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Attestation %s: the catalogue did not answer every declared claim (%s)", cred.Type, truncateForDetail(matchErr.Error())),
								Blocking: true,
							})
							continue
						}
						badPath := ""
						for clIdx := range cred.Claims {
							if p := vc.Claims[matched[clIdx]].Path; len(p) > 0 {
								if err := model.ValidateClaimPathForFormat(cred.Format, p); err != nil {
									badPath = err.Error()
									break
								}
							}
						}
						if badPath != "" {
							checks = append(checks, model.CheckResult{
								ID:       "catalog_claims_validation",
								Block:    "transparency",
								Title:    "Validation of claims against the attestation catalogue",
								Result:   "FAIL",
								Detail:   fmt.Sprintf("Attestation %s: the catalogue answered a claim path that is not valid for the format (%s)", cred.Type, truncateForDetail(badPath)),
								Blocking: true,
							})
							continue
						}
						for clIdx := range cred.Claims {
							if p := vc.Claims[matched[clIdx]].Path; len(p) > 0 {
								iuse.Credentials[cIdx].Claims[clIdx].Path = p
							}
						}
						hasValidatedCred = true

						checks = append(checks, model.CheckResult{
							ID:       "catalog_claims_validation",
							Block:    "transparency",
							Title:    "Claims checked against the attestation catalogue",
							Result:   "PASS",
							Detail:   fmt.Sprintf("Attestation %s: all declared claims match version %s of the catalogue", cred.Type, resp.CatalogVersion),
							Blocking: false,
						})
					}

					// catalog_version is stored in the IntendedUse only if at least one attestation was validated by the catalogue
					if hasValidatedCred && resp.CatalogVersion != "" {
						iuse.CatalogVersion = resp.CatalogVersion
					} else {
						iuse.CatalogVersion = ""
					}
				}
			}
		}
	}

	return checks
}

func (v *Validator) checkContact(wrp *model.WalletRelyingParty) []model.CheckResult {
	var checks []model.CheckResult
	hasContact := false
	if wrp.Contact != nil {
		if strings.TrimSpace(wrp.Contact.Email) != "" || strings.TrimSpace(wrp.Contact.Phone) != "" || strings.TrimSpace(wrp.Contact.URI) != "" {
			hasContact = true
		}
	}

	if !hasContact {
		checks = append(checks, model.CheckResult{
			ID:       "contact_present",
			Block:    "transparency",
			Title:    "Contact details (Annex I §7)",
			Result:   "FAIL",
			Detail:   "The WRP must have at least one official electronic contact (e-mail, phone or support URL)",
			Blocking: true,
		})
	} else {
		checks = append(checks, model.CheckResult{
			ID:       "contact_present",
			Block:    "transparency",
			Title:    "Contact details (Annex I §7)",
			Result:   "PASS",
			Detail:   "Contact details provided in line with Annex I §7",
			Blocking: true,
		})
	}
	return checks
}

// VerifyLuhn checks whether a numeric string satisfies the Luhn algorithm (used for SIREN / SIRET).
func VerifyLuhn(s string) bool {
	matched, _ := regexp.MatchString(`^\d+$`, s)
	if !matched || len(s) == 0 {
		return false
	}

	sum := 0
	alternate := false
	for i := len(s) - 1; i >= 0; i-- {
		n, _ := strconv.Atoi(string(s[i]))
		if alternate {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alternate = !alternate
	}
	return sum%10 == 0
}

// ValidateIntermediaries verifies the bidirectional consistency between relying parties and intermediaries:
// 1. If WRP A declares intermediary B in usesIntermediaries:
//   - B must exist in the registry and be marked isIntermediary=true.
//   - B must list at least one service of A in its servedWRPServices.
//
// 2. If WRP B lists service S in its servedWRPServices:
//   - The owner of service S must exist.
//   - The owner of service S must declare B in its usesIntermediaries.
//
// Any inconsistency is a blocking error of the identity and rights block (Annexe I §14-16).
func (v *Validator) ValidateIntermediaries(
	wrp *model.WalletRelyingParty,
	getWRP func(id string) (*model.WalletRelyingParty, error),
	findWRPByService func(serviceID string) (*model.WalletRelyingParty, error),
) []model.CheckResult {
	var checks []model.CheckResult
	if wrp == nil {
		return checks
	}

	// 1. Check from Delegator -> Intermediaries
	if len(wrp.UsesIntermediaries) > 0 {
		myServiceIDs := make(map[string]bool)
		for _, s := range wrp.Services {
			myServiceIDs[s.ServiceIdentifier] = true
		}

		for _, interID := range wrp.UsesIntermediaries {
			interWRP, err := getWRP(interID)
			if err != nil || interWRP == nil {
				checks = append(checks, model.CheckResult{
					ID:       "intermediary_exists_" + interID,
					Block:    "identity",
					Title:    "Existence of the declared intermediary",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Intermediary %s declared by %s not found in the register", interID, wrp.Identifier),
					Blocking: true,
				})
				continue
			}

			if !interWRP.IsIntermediary {
				checks = append(checks, model.CheckResult{
					ID:       "intermediary_status_" + interID,
					Block:    "identity",
					Title:    "Intermediary status verified",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Entity %s declared in usesIntermediaries does not have intermediary status (isIntermediary=false)", interID),
					Blocking: true,
				})
				continue
			}

			// Verify that the intermediary lists at least one of this WRP's services
			foundMatch := false
			for _, interSrv := range interWRP.Services {
				for _, servedSrvID := range interSrv.ServedWRPServices {
					if myServiceIDs[servedSrvID] {
						foundMatch = true
						break
					}
				}
				if foundMatch {
					break
				}
			}

			if !foundMatch {
				checks = append(checks, model.CheckResult{
					ID:       "intermediary_bidirectional_match_" + interID,
					Block:    "identity",
					Title:    "Bilateral consistency delegator -> intermediary",
					Result:   "FAIL",
					Detail:   fmt.Sprintf("Intermediary %s does not list any service of %s in its servedWRPServices", interID, wrp.Identifier),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "intermediary_bidirectional_match_" + interID,
					Block:    "identity",
					Title:    "Bilateral consistency delegator -> intermediary",
					Result:   "PASS",
					Detail:   fmt.Sprintf("Intermediary %s correctly references a service of %s", interID, wrp.Identifier),
					Blocking: true,
				})
			}
		}
	}

	// 2. Check from Intermediary -> Delegators
	if wrp.IsIntermediary {
		for _, srv := range wrp.Services {
			for _, servedSrvID := range srv.ServedWRPServices {
				if findWRPByService == nil {
					continue
				}
				delegatorWRP, err := findWRPByService(servedSrvID)
				if err != nil || delegatorWRP == nil {
					checks = append(checks, model.CheckResult{
						ID:       "served_service_exists_" + servedSrvID,
						Block:    "identity",
						Title:    "Existence of the served delegator service",
						Result:   "FAIL",
						Detail:   fmt.Sprintf("Delegator service %s listed in servedWRPServices not found in the register", servedSrvID),
						Blocking: true,
					})
					continue
				}

				// Check that delegator lists this intermediary in its usesIntermediaries
				declaredIntermediary := false
				for _, uid := range delegatorWRP.UsesIntermediaries {
					if uid == wrp.Identifier {
						declaredIntermediary = true
						break
					}
				}

				if !declaredIntermediary {
					checks = append(checks, model.CheckResult{
						ID:       "served_service_bidirectional_match_" + servedSrvID,
						Block:    "identity",
						Title:    "Bilateral consistency intermediary -> delegator",
						Result:   "FAIL",
						Detail:   fmt.Sprintf("Delegator %s owning service %s does not list intermediary %s in its usesIntermediaries", delegatorWRP.Identifier, servedSrvID, wrp.Identifier),
						Blocking: true,
					})
				} else {
					checks = append(checks, model.CheckResult{
						ID:       "served_service_bidirectional_match_" + servedSrvID,
						Block:    "identity",
						Title:    "Bilateral consistency intermediary -> delegator",
						Result:   "PASS",
						Detail:   fmt.Sprintf("Delegator %s does declare intermediary %s for its service %s", delegatorWRP.Identifier, wrp.Identifier, servedSrvID),
						Blocking: true,
					})
				}
			}
		}
	}

	for _, s := range wrp.Services {
		if len(s.DNSNames) > 0 {
			_, err := ValidateServiceDNSNames(s.DNSNames)
			if err != nil {
				checks = append(checks, model.CheckResult{
					ID:       "service_dns_names_" + s.ServiceIdentifier,
					Block:    "identity",
					Title:    fmt.Sprintf("Domain names of service %s (SAN WRPAC)", s.ServiceTradeName),
					Result:   "FAIL",
					Detail:   err.Error(),
					Blocking: true,
				})
			} else {
				checks = append(checks, model.CheckResult{
					ID:       "service_dns_names_" + s.ServiceIdentifier,
					Block:    "identity",
					Title:    fmt.Sprintf("Domain names of service %s (SAN WRPAC)", s.ServiceTradeName),
					Result:   "PASS",
					Detail:   fmt.Sprintf("%d valid domain name(s): %s", len(s.DNSNames), strings.Join(s.DNSNames, ", ")),
					Blocking: true,
				})
			}
		}
	}

	return checks
}

var dnsLabelRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// NormalizeAndValidateDomain normalizes (punycode, lowercase, trim) and validates a single domain according to WRPAC SAN rules.
func NormalizeAndValidateDomain(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if d == "" {
		return "", errors.New("the domain name cannot be empty")
	}

	// Punycode conversion for internationalized domain names (IDN)
	ascii, err := model.ToASCIIHost(d)
	if err != nil {
		// An address, a wildcard, a trailing dot or a plain label fault get their own message.
		if ip := net.ParseIP(d); ip != nil {
			return "", fmt.Errorf("IP addresses are not allowed for the WRPAC SAN (%q)", d)
		}
		for _, label := range strings.Split(strings.ToLower(d), ".") {
			if label != "" && isASCII(label) && !strings.HasPrefix(label, "xn--") && !dnsLabelRegex.MatchString(label) && !strings.Contains(label, "*") {
				return "", fmt.Errorf("label %q of domain %q contains invalid characters or starts/ends with a hyphen", label, d)
			}
		}
		if strings.Contains(d, "*") {
			return "", fmt.Errorf("wildcard not allowed in domain name %q", d)
		}
		if strings.HasSuffix(d, ".") {
			return "", fmt.Errorf("trailing dot not allowed in domain name %q", d)
		}
		return "", fmt.Errorf("invalid IDN/punycode domain name %q: %w", d, err)
	}
	d = ascii

	// No wildcard
	if strings.Contains(d, "*") {
		return "", fmt.Errorf("wildcard not allowed in domain name %q", d)
	}

	// No trailing dot
	if strings.HasSuffix(d, ".") {
		return "", fmt.Errorf("trailing dot not allowed in domain name %q", d)
	}

	// No localhost
	if d == "localhost" || strings.HasSuffix(d, ".localhost") {
		return "", fmt.Errorf("localhost not allowed for domain %q", d)
	}

	// No special-use or internal name (.local, .internal, .onion, .arpa, ...; .example, .test and
	// .invalid too in production)
	if err := model.CheckReservedName(d); err != nil {
		return "", fmt.Errorf("domain name %q %v", d, err)
	}

	// No IP address
	if ip := net.ParseIP(d); ip != nil {
		return "", fmt.Errorf("IP addresses are not allowed for the WRPAC SAN (%q)", d)
	}

	// At least one dot
	if !strings.Contains(d, ".") {
		return "", fmt.Errorf("domain name %q must contain at least one dot (e.g. auth.example.org)", d)
	}

	if err := model.CheckHostNotAddress(d); err != nil {
		return "", fmt.Errorf("domain name %q %v", d, err)
	}

	// Maximum length 253 characters
	if len(d) > 253 {
		return "", fmt.Errorf("domain name %q is longer than 253 characters", d)
	}

	// Labels
	labels := strings.Split(d, ".")
	for _, label := range labels {
		if len(label) == 0 {
			return "", fmt.Errorf("empty label in domain name %q", d)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("label %q of domain %q is longer than 63 characters", label, d)
		}
		if !dnsLabelRegex.MatchString(label) {
			return "", fmt.Errorf("label %q of domain %q contains invalid characters or starts/ends with a hyphen", label, d)
		}
	}

	return d, nil
}

// ValidateServiceDNSNames normalizes, validates and deduplicates up to 10 domains for a service.
func ValidateServiceDNSNames(dnsNames []string) ([]string, error) {
	var split []string
	for _, item := range dnsNames {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			part = strings.TrimSpace(part)
			if part != "" {
				split = append(split, part)
			}
		}
	}
	if len(split) > 10 {
		return nil, fmt.Errorf("a service can declare at most 10 domain names (got: %d)", len(split))
	}
	var res []string
	seen := make(map[string]bool)
	for _, raw := range split {
		norm, err := NormalizeAndValidateDomain(raw)
		if err != nil {
			return nil, err
		}
		if seen[norm] {
			continue // deduplicate
		}
		seen[norm] = true
		res = append(res, norm)
	}
	if len(res) > 10 {
		return nil, fmt.Errorf("a service can declare at most 10 domain names (got: %d)", len(res))
	}
	return res, nil
}

// normaliseForSchema rewrites the serialised model the way the TS5 schema carries it:
// a service description is an array of descriptions, each one an array of localised
// strings (the stored model keeps one flat list).
func normaliseForSchema(doc any) {
	root, ok := doc.(map[string]any)
	if !ok {
		return
	}
	services, _ := root["services"].([]any)
	for _, raw := range services {
		srv, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if desc, ok := srv["srvDescription"].([]any); ok && len(desc) > 0 {
			srv["srvDescription"] = []any{desc}
		}
	}
}

// checkDeclarationSize refuses a declaration with more services or intended uses than the bounds.
func checkDeclarationSize(wrp *model.WalletRelyingParty) *model.CheckResult {
	uses := 0
	for _, srv := range wrp.Services {
		uses += len(srv.IntendedUses)
	}
	if len(wrp.Services) <= MaxServices && uses <= MaxIntendedUses {
		return nil
	}
	return &model.CheckResult{
		ID:       "declaration_size",
		Block:    "identity",
		Title:    "Size of the declaration",
		Result:   "FAIL",
		Detail:   fmt.Sprintf("The declaration has %d services and %d intended uses: at most %d services and %d intended uses are accepted", len(wrp.Services), uses, MaxServices, MaxIntendedUses),
		Blocking: true,
	}
}

// registeredUse returns the intended use of the registered organisation with the identifier, in the
// service with the identifier.
func registeredUse(registered *model.WalletRelyingParty, serviceID, useID string) *model.IntendedUse {
	if registered == nil {
		return nil
	}
	for i := range registered.Services {
		if registered.Services[i].ServiceIdentifier != serviceID {
			continue
		}
		for j := range registered.Services[i].IntendedUses {
			if registered.Services[i].IntendedUses[j].IntendedUseID == useID {
				return &registered.Services[i].IntendedUses[j]
			}
		}
	}
	return nil
}

// sameUseIgnoringStamp reports whether two intended uses are the same but for the catalogue version.
func sameUseIgnoringStamp(a, b model.IntendedUse) bool {
	a.CatalogVersion = b.CatalogVersion
	return reflect.DeepEqual(a, b)
}

// providedAttestationsUnchanged reports whether the registered organisation declares the same
// provided attestations for the service.
func providedAttestationsUnchanged(registered *model.WalletRelyingParty, srv model.WalletRelyingPartyService) bool {
	if registered == nil {
		return false
	}
	for _, reg := range registered.Services {
		if reg.ServiceIdentifier == srv.ServiceIdentifier {
			return reflect.DeepEqual(reg.ProvidesAttestations, srv.ProvidesAttestations)
		}
	}
	return false
}

// ownIntendedUses gives the record its own copy of its services and intended uses, down to the
// attributes of each credential, so that writing a catalogue version or a claim path into them changes
// no other record that shared the memory.
func ownIntendedUses(wrp *model.WalletRelyingParty) {
	if wrp.Services != nil {
		wrp.Services = append(make([]model.WalletRelyingPartyService, 0, len(wrp.Services)), wrp.Services...)
	}
	for i := range wrp.Services {
		if uses := wrp.Services[i].IntendedUses; uses != nil {
			own := make([]model.IntendedUse, len(uses))
			for j := range uses {
				own[j] = uses[j].Clone()
			}
			wrp.Services[i].IntendedUses = own
		}
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

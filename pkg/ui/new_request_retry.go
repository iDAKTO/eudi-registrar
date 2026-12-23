// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"encoding/json"
	"html/template"
	"net/http"
)

// retainedNewRequest is a refused submission of the registration form: the status and the reason
// of the refusal, and what was typed.
type retainedNewRequest struct {
	Status  int
	Message string
	Step    int // the step of the form that holds the fault, 0 when it is not known
	Values  map[string][]string
}

// wizardStepOfRefusal tells which step of the registration form holds the fault that a refusal
// names, so that the form comes back at that step.
func wizardStepOfRefusal(e *DeclarantError) int {
	switch e.Code {
	case "invalid_identifier":
		return 1
	case "mandate_type", "mandate_size", "missing_mandate", "invalid_mandate_reference":
		return 2
	case "invalid_authority_phone", "invalid_authority_email":
		return 3
	case "missing_entitlements", "unknown_entitlement", "missing_provided_attestations", "missing_attributes", "missing_purpose", "invalid_path", "invalid_dns_names", "invalid_entitlement_source":
		return 4
	case "missing_commitment":
		if e.Msg.Key == "server.declarant.commitment_no_other" {
			return 3
		}
		return 5
	}
	return 0
}

// notRetained are the fields that are not sent back to the page: the token of the session, the
// two commitments (ticked again on purpose), and what the page builds itself from the
// attestations it holds.
var notRetained = map[string]bool{
	"csrf_token":                  true,
	"confirm_accuracy":            true,
	"no_other_registration":       true,
	"credentials_json":            true,
	"provided_attestations_json":  true,
	"provided_attestation_format": true,
	"provided_attestation_type":   true,
}

// postedFormValues returns the text fields of the submitted form. The uploaded file is never part of
// it.
func postedFormValues(r *http.Request) map[string][]string {
	src := r.PostForm
	if r.MultipartForm != nil {
		src = r.MultipartForm.Value
	}
	out := make(map[string][]string, len(src))
	for k, v := range src {
		if notRetained[k] {
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}

// json returns the retained values as a document that is safe inside a script element.
func (c *retainedNewRequest) json() template.JS {
	b, err := json.Marshal(c.Values)
	if err != nil {
		return template.JS("{}")
	}
	return template.JS(jsonForScript(b))
}

// providedAttestationsOfForm reads the attestations an issuer provides, as the page sends them.
func providedAttestationsOfForm(r *http.Request) []map[string]string {
	formats, types := r.Form["provided_attestation_format"], r.Form["provided_attestation_type"]
	var out []map[string]string
	for i := 0; i < len(formats) && i < len(types); i++ {
		out = append(out, map[string]string{"format": formats[i], "type": types[i]})
	}
	return out
}

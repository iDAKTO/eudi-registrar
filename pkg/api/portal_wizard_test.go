// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The registration wizard when the server refuses a submission: the page comes back with what was
// typed and opens at the step that holds the fault, not at the first one.

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// validRegistration is the form of a registration that the server accepts to file.
func validRegistration() [][2]string {
	return [][2]string{
		{"legal_name", "Wizard Test SAS"}, {"trade_name", "WTS"}, {"country", "FR"}, {"id_type", "SIREN"}, {"id_value", "000000166"},
		{"url", "https://www.wizard-test.example"}, {"contact_email", "contact@wizard-test.example"},
		{"rep_name", "Jane Doe"}, {"rep_role", "CEO"}, {"rep_email", "jane@wizard-test.example"}, {"rep_phone", "+33639980001"}, {"mandate_ref", "M-1"},
		{"dpa_name", "Data protection authority"}, {"dpa_country", "FR"}, {"dpa_uri", "https://dpa.example"}, {"dpa_email", "contact@dpa.example"}, {"dpa_phone", "+33199000123"},
		{"no_other_registration", "true"}, {"confirm_accuracy", "true"},
		{"service_name", "Service"}, {"privacy_policy", "https://www.wizard-test.example/privacy"}, {"purpose_fr", "Test"}, {"purpose_en", "Test"},
		{"dns_names[]", "www.wizard-test.example"}, {"entitlements", "Service_Provider"},
		{"claims", "given_name"}, {"cred_format", "dc+sd-jwt"}, {"cred_type", "urn:eudi:pid:1"},
	}
}

func postRegistration(t *testing.T, reg *signInRegister, fields [][2]string, file, content string) (int, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("csrf_token", reg.Role("declarant").csrf)
	for _, f := range fields {
		_ = mw.WriteField(f[0], f[1])
	}
	if file != "" {
		fw, _ := mw.CreateFormFile("mandate_file", file)
		_, _ = fw.Write([]byte(content))
	}
	_ = mw.Close()
	req := reg.NewRequest("declarant", http.MethodPost, "/declarant/new-request", nil)
	req.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	req.ContentLength = int64(body.Len())
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "text/html")
	rec := reg.Serve(req)
	return rec.Code, rec.Body.String()
}

func without(fields [][2]string, names ...string) [][2]string {
	var out [][2]string
	for _, f := range fields {
		skip := false
		for _, n := range names {
			if f[0] == n {
				skip = true
			}
		}
		if !skip {
			out = append(out, f)
		}
	}
	return out
}

func replaced(fields [][2]string, name, value string) [][2]string {
	out := without(fields, name)
	return append(out, [2]string{name, value})
}

// retainedStepOf reads the step that the refused form opens at.
func retainedStepOf(t *testing.T, page string) int {
	t.Helper()
	i := strings.Index(page, `id="retained-form-data"`)
	if i < 0 {
		t.Fatalf("no retained form data in the page")
	}
	j := strings.Index(page[i:], `data-step="`)
	end := strings.Index(page[i:], ">")
	if j < 0 || j > end {
		return 0
	}
	rest := page[i+j+len(`data-step="`):]
	n, err := strconv.Atoi(rest[:strings.Index(rest, `"`)])
	if err != nil {
		t.Fatalf("data-step is not a number: %v", err)
	}
	return n
}

func TestWizard_RefusedSubmissionOpensAtTheStepOfTheFault(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		good := validRegistration()
		cases := []struct {
			name   string
			fields [][2]string
			file   string
			want   int
		}{
			{"mandate file of a type that is not allowed", good, "mandate.txt", 2},
			{"no mandate reference", without(good, "mandate_ref"), "", 2},
			{"telephone number of the authority not in the international form", replaced(good, "dpa_phone", "0123456789"), "", 3},
			{"commitment of no other registration missing", without(good, "no_other_registration"), "", 3},
			{"no entitlement chosen", without(good, "entitlements", "claims", "cred_format", "cred_type"), "", 4},
			{"no requested attribute", without(good, "claims", "cred_format", "cred_type"), "", 4},
			{"commitment of accuracy missing", without(good, "confirm_accuracy"), "", 5},
		}
		for _, c := range cases {
			code, page := postRegistration(t, reg, c.fields, c.file, "not a pdf")
			if code != http.StatusBadRequest {
				t.Errorf("%s: HTTP %d, want 400: %.200s", c.name, code, page)
				continue
			}
			if got := retainedStepOf(t, page); got != c.want {
				t.Errorf("%s: the form comes back at step %d, want %d", c.name, got, c.want)
			}
		}
	})
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var formDialogs = regexp.MustCompile(`(?s)<form[^>]*action="([^"]*)"[^>]*data-confirm="([^"]*)"`)

// dialogOf returns the confirmation dialog of the form of a page whose action ends with suffix.
func dialogOf(t *testing.T, page, suffix string) string {
	t.Helper()
	for _, m := range formDialogs.FindAllStringSubmatch(page, -1) {
		if strings.HasSuffix(m[1], suffix) {
			return html.UnescapeString(m[2])
		}
	}
	t.Fatalf("no form with a dialog and an action that ends with %q", suffix)
	return ""
}

// The dialogs that ask to confirm something that cannot be undone name what they act on: an
// account with two organisations switches between them on the same page, and a cancellation is
// final. The declarant's dialogs name the organisation (and the certificate for the key), the
// operator's dialog for closing a request names the request and the organisation, as the operator's
// dialogs on the life cycle already do.
func TestDialogs_NameTheirTarget(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		own, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"en", "fr", "el"} {
			page := reg.Do("declarant", http.MethodGet, "/declarant/certificates?wrp="+reg.IDs.OwnWRP+"&lang="+lang, nil)
			if page.Code != http.StatusOK {
				t.Fatalf("?lang=%s: certificates page: HTTP %d", lang, page.Code)
			}
			body := page.Body.String()
			for _, suffix := range []string{"/suspend", "/cancel"} {
				if d := dialogOf(t, body, suffix); !strings.Contains(d, own.LegalName) {
					t.Errorf("?lang=%s: the dialog of %s does not name the organisation %q: %q", lang, suffix, own.LegalName, d)
				}
			}
			d := dialogOf(t, body, "/download-key")
			if !strings.Contains(d, own.LegalName) || !strings.Contains(d, reg.IDs.WRPACSerial) {
				t.Errorf("?lang=%s: the dialog of the download of a key does not name the organisation and the certificate: %q", lang, d)
			}

			// An account with two organisations: the page of the second names the second.
			other, err := reg.Repo.GetWRP("FR-SIREN-000000042")
			if err != nil {
				t.Fatal(err)
			}
			second := reg.Do("declarant", http.MethodGet, "/declarant/certificates?wrp="+other.Identifier+"&lang="+lang, nil).Body.String()
			for _, suffix := range []string{"/suspend", "/cancel"} {
				if d := dialogOf(t, second, suffix); !strings.Contains(d, other.LegalName) || strings.Contains(d, own.LegalName) {
					t.Errorf("?lang=%s: the dialog of %s on the second organisation: %q", lang, suffix, d)
				}
			}

			// The operator closes a request: the dialog names the request and the organisation.
			review := reg.Do("operator", http.MethodGet, "/operator/requests/"+reg.IDs.OwnRequest+"?lang="+lang, nil).Body.String()
			if d := dialogOf(t, review, "/delete"); !strings.Contains(d, reg.IDs.OwnRequest) || !strings.Contains(d, own.LegalName) {
				t.Errorf("?lang=%s: the dialog for closing a request does not name the request and the organisation: %q", lang, d)
			}
		}
	})
}

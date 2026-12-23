// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
)

// badgeRE finds a badge by its label: the label is the text of a "idk-badge" element.
func badgeWith(page, label string) bool {
	re := regexp.MustCompile(`<span class="idk-badge[^"]*"[^>]*>\s*` + regexp.QuoteMeta(label) + `\s*</span>`)
	return re.MatchString(page)
}

func greenActiveBadge(page string) bool {
	return regexp.MustCompile(`idk-badge--success[^>]*>\s*Active\s*<`).MatchString(page)
}

// An organisation whose status is stored in another spelling is shown as the software reads it:
// the same status on every page, a label in the language of the page, and a value that is none of
// the known statuses is never shown as registered or active and never published as an organisation
// in force.
func TestStoredStatus_IsReadTheSameWayOnEveryPageAndRecord(t *testing.T) {
	cases := []struct {
		stored string
		// label is the badge the operator pages show, public the status of the signed record
		// ("" when the record is left out).
		label, public string
		certsActive   bool
	}{
		{stored: "REGISTERED", label: "Registered", public: "REGISTERED", certsActive: true},
		{stored: "ACTIVE", label: "Registered", public: "REGISTERED", certsActive: true},
		{stored: "", label: "Registered", public: "REGISTERED", certsActive: true},
		{stored: " registered ", label: "Registered", public: "REGISTERED", certsActive: true},
		{stored: " CANCELLED ", label: "Cancelled", public: "CANCELLED"},
		{stored: "revoked", label: "Cancelled", public: "CANCELLED"},
		{stored: "suspended", label: "Suspended", public: "SUSPENDED"},
		{stored: "Canceled", label: "Unknown status", public: ""},
		{stored: "Fermée <b>", label: "Unknown status", public: ""},
	}
	for _, c := range cases {
		t.Run("stored as "+c.stored, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, reg *signInRegister) {
				w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
				if err != nil {
					t.Fatal(err)
				}
				w.Status = c.stored
				if err := reg.Repo.SaveWRP(w); err != nil {
					t.Fatal(err)
				}

				certs := reg.Do("declarant", http.MethodGet, "/declarant/certificates?wrp="+reg.IDs.OwnWRP, nil).Body.String()
				if got := greenActiveBadge(certs); got != c.certsActive {
					t.Errorf("certificates page: green Active badge = %v, want %v", got, c.certsActive)
				}
				if !c.certsActive && !badgeWith(certs, c.label) {
					t.Errorf("certificates page: no badge %q", c.label)
				}

				org := reg.Do("operator", http.MethodGet, "/operator/wrp/"+reg.IDs.OwnWRP, nil).Body.String()
				if !badgeWith(org, c.label) {
					t.Errorf("organisation page: no badge %q", c.label)
				}

				supervision := reg.Do("operator", http.MethodGet, "/operator/surveillance", nil).Body.String()
				if !badgeWith(supervision, c.label) {
					t.Errorf("supervision page: no badge %q", c.label)
				}
				if c.label == "Registered" && !regexp.MustCompile(`idk-badge--success[^>]*>\s*Registered\s*<`).MatchString(supervision) {
					t.Errorf("supervision page: a registered organisation is not shown as such")
				}
				if strings.Contains(supervision, "CANCELLED") || strings.Contains(supervision, "revoked") {
					t.Errorf("supervision page shows the stored text untranslated")
				}

				// The signed public record.
				single := reg.Do("anonymous", http.MethodGet, "/wrp/"+reg.IDs.OwnWRP, nil)
				list := reg.Do("anonymous", http.MethodGet, "/wrp?limit=100", nil)
				if list.Code != http.StatusOK {
					t.Fatalf("list: %d", list.Code)
				}
				parsed, err := api.VerifyJWS(list.Body.String())
				if err != nil {
					t.Fatal(err)
				}
				listed := ""
				for _, item := range parsed.PayloadRaw["data"].([]any) {
					m := item.(map[string]any)
					if m["identifier"] == reg.IDs.OwnWRP {
						listed, _ = m["status"].(string)
					}
				}
				if c.public == "" {
					if single.Code != http.StatusNotFound {
						t.Errorf("record of an unknown status: got %d, want 404", single.Code)
					}
					if listed != "" {
						t.Errorf("list publishes an organisation of unknown status as %q", listed)
					}
					return
				}
				if listed != c.public {
					t.Errorf("list publishes the status %q, want %q", listed, c.public)
				}
				if single.Code != http.StatusOK {
					t.Fatalf("record: %d", single.Code)
				}
				rec, err := api.VerifyJWS(single.Body.String())
				if err != nil {
					t.Fatal(err)
				}
				if got := rec.PayloadRaw["data"].(map[string]any)["status"]; got != c.public {
					t.Errorf("record publishes the status %v, want %q", got, c.public)
				}
			})
		})
	}
}

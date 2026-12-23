// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The organisation page of an operator offers the form that edits domain names only where the
// server accepts it: an organisation that is registered.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func domainFormsOf(doc *html.Node) []*html.Node {
	return findAll(doc, func(n *html.Node) bool {
		return n.Data == "form" && strings.HasSuffix(attrOf(n, "action"), "/domains")
	})
}

func TestOperatorOrganisationPage_DomainFormOnlyWhereTheServerAcceptsIt(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, c := range []struct {
			name, id string
			want     bool
		}{
			{"registered organisation", reg.IDs.OwnWRP, true},
			{"cancelled organisation", reg.IDs.CancelledWRP, false},
			{"suspended organisation", "FR-SIREN-000000059", false},
		} {
			rec, doc := pageOf(t, reg, "operator", "/operator/wrp/"+c.id)
			if rec.Code != http.StatusOK {
				t.Errorf("%s: HTTP %d", c.name, rec.Code)
				continue
			}
			if got := len(domainFormsOf(doc)) > 0; got != c.want {
				t.Errorf("%s: domain form shown = %v, want %v", c.name, got, c.want)
			}
		}
		// The server refuses what the page no longer offers.
		rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.CancelledWRP+"/domains", url.Values{"service_id": {"srv-acme-onboarding"}, "dns_names": {"a.example"}, "comment": {"x"}})
		if rec.Code != http.StatusConflict {
			t.Errorf("domain change on a cancelled organisation: HTTP %d, want 409", rec.Code)
		}
	})
}

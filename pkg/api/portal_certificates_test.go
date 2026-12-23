// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The certificates page of a declarant: a registration certificate that an operator withdrew on its
// own is not described as replaced (nothing replaced it).

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func TestCertificatesPage_CertificateWithdrawnByAnOperatorIsNotLabelledReplaced(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		for i := range w.Certificates {
			if c := &w.Certificates[i]; c.ID == reg.IDs.WRPRCID {
				c.Status, c.RevokedAt, c.OperatorHold, c.RevokedBy = "REVOKED", &now, true, "claire"
			}
		}
		if err := reg.Repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"en", "fr", "el"} {
			rec, doc := pageOf(t, reg, "declarant", "/declarant/certificates?wrp="+reg.IDs.OwnWRP+"&lang="+lang)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: HTTP %d", lang, rec.Code)
			}
			text := textOf(doc)
			for _, replaced := range []string{"Revoked / Replaced", "Révoqué / remplacé", "Ανακλήθηκε / αντικαταστάθηκε"} {
				if strings.Contains(text, replaced) {
					t.Errorf("%s: a certificate that nothing replaced is labelled %q", lang, replaced)
				}
			}
			badges := findAll(doc, func(n *html.Node) bool { return hasClass(n, "idk-badge") })
			var labels []string
			for _, b := range badges {
				labels = append(labels, textOf(b))
			}
			want := map[string]string{"en": "Revoked by the registrar", "fr": "Révoqué par le registre", "el": "Ανακλήθηκε από το μητρώο"}[lang]
			if !strings.Contains(strings.Join(labels, "|"), want) {
				t.Errorf("%s: no badge %q among %v", lang, want, labels)
			}
		}
	})
}

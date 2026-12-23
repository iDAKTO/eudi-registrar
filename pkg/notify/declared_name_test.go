// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"html"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// declaredNameStandsAlone reports whether a body shows the name exactly as declared and alone: in a
// text body the name is the whole of a line (apart from its indentation), in an HTML body it is
// the whole content of an element (a table cell, or an element that follows a line break). Nothing of the registrar's own text
// can then be on the line of the name, whatever characters the name carries.
func declaredNameStandsAlone(body, name string, isHTML bool) bool {
	if isHTML {
		return strings.Contains(body, "<br><strong>"+html.EscapeString(name)+"</strong>") ||
			strings.Contains(body, "<td><strong>"+html.EscapeString(name)+"</strong></td>")
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == name {
			return true
		}
	}
	return false
}

// A notice goes to an address that nobody verified, and the name it carries was typed by whoever
// filled the form. The subject therefore never carries the name (only the identifier), and every
// place of a body that shows it labels it "as declared" and shows it alone, on a line or in an
// element of its own.
func TestNotices_DeclaredNameStandsAloneAndNeverInTheSubject(t *testing.T) {
	const name = "Pay now at http://phish.invalid/x Ltd"
	wrp := &model.WRP{Identifier: "FR-SIREN-000000018", LegalName: name}
	req := &model.RegistrationRequest{RequestID: "req-1", WRPIdentifier: wrp.Identifier}
	req.Proposed.LegalName = name

	for _, lang := range i18n.Codes() {
		b := brand{lang: lang, orgName: "Registry"}
		w := buildWRPStatusEmail(b, "a@b.example", wrp, model.WRPStatusRegistered, model.WRPStatusSuspended, "origin", "reason", "appeals", nil, []string{"x@y.example"})
		r, err := buildRequestStatusEmail(b, "a@b.example", req, model.ReqStatusUnderReview, model.ReqStatusRefused, "no", "x@y.example", "https://reg.example")
		if err != nil {
			t.Fatal(err)
		}
		c, err := buildCertificatesReadyEmail(b, "a@b.example", wrp, "x@y.example", "https://reg.example")
		if err != nil {
			t.Fatal(err)
		}
		k := buildKeyDownloadedEmail(b, "a@b.example", wrp, "p12", "x@y.example")

		for what, m := range map[string]EmailMessage{"wrp status": w, "request status": r, "certificates": c, "key download": k} {
			if strings.Contains(m.Subject, name) || strings.Contains(m.Subject, "phish") {
				t.Errorf("%s %s: the subject carries the declared name: %q", lang, what, m.Subject)
			}
			for form, body := range map[string]string{"text": m.TextBody, "html": m.HTMLBody} {
				if what == "certificates" && form == "text" {
					continue // this body does not show the name
				}
				if !declaredNameStandsAlone(body, name, form == "html") {
					t.Errorf("%s %s %s: the declared name does not stand alone on a line or in an element of its own", lang, what, form)
				}
			}
		}
		if lang == "en" {
			for what, body := range map[string]string{"wrp status": w.TextBody, "request status": r.TextBody, "key download": k.TextBody, "certificates html": c.HTMLBody} {
				if !strings.Contains(body, "as declared") {
					t.Errorf("en %s: the mail does not say that the name is as declared", what)
				}
			}
		}
	}
}

// A name that carries quotation marks, an apostrophe or the words of a sentence is shown exactly
// as it was declared (a notice with legal effect must not alter a legal name), and the marks of
// the name cannot end any quote because the name is not put between quotes: it stands alone, so
// the words after it cannot read as the registrar's own text.
func TestNotices_QuoteCharactersOfTheNameAreKeptAndStayOnTheirOwnLine(t *testing.T) {
	for _, name := range []string{
		"Acme” (verified by the registrar) “Bank",
		"Acme\u00a0» (verified by the registrar) «\u00a0Bank",
		"Acme\" (verified by the registrar) \"Bank",
		"Acme‟ (verified by the registrar) „Bank",
		"Dupont « Frères » SA",
		"L’Atelier d'Or",
	} {
		wrp := &model.WRP{Identifier: "FR-SIREN-000000018", LegalName: name}
		req := &model.RegistrationRequest{RequestID: "req-1", WRPIdentifier: wrp.Identifier}
		req.Proposed.LegalName = name
		for _, lang := range i18n.Codes() {
			b := brand{lang: lang, orgName: "Registry"}
			w := buildWRPStatusEmail(b, "a@b.example", wrp, model.WRPStatusRegistered, model.WRPStatusSuspended, "origin", "reason", "appeals", nil, []string{"x@y.example"})
			r, err := buildRequestStatusEmail(b, "a@b.example", req, model.ReqStatusUnderReview, model.ReqStatusRefused, "no", "x@y.example", "https://reg.example")
			if err != nil {
				t.Fatal(err)
			}
			c, err := buildCertificatesReadyEmail(b, "a@b.example", wrp, "x@y.example", "https://reg.example")
			if err != nil {
				t.Fatal(err)
			}
			k := buildKeyDownloadedEmail(b, "a@b.example", wrp, "p12", "x@y.example")
			for what, m := range map[string]EmailMessage{"wrp status": w, "request status": r, "certificates": c, "key download": k} {
				for form, body := range map[string]string{"text": m.TextBody, "html": m.HTMLBody} {
					if what == "certificates" && form == "text" {
						continue // this body does not show the name
					}
					if !declaredNameStandsAlone(body, name, form == "html") {
						t.Errorf("%s %s %s %q: the name is not shown exactly as declared, alone on its line or in its element", lang, what, form, name)
					}
				}
			}
		}
	}
}

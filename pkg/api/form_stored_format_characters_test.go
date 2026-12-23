// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A form that is filled with a stored text carries the text as it is stored. The marker that pages
// show in place of an invisible character is for reading only: a form that sent it back would turn
// the stored text into the marker. The page says that the text holds such a character, next to the
// field. A form saved unchanged keeps the stored text as it is.
func TestForm_FilledWithAStoredTextWithAnInvisibleCharacterKeepsTheText(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		const stored = "Account\u200b opening"
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		srv := &w.Services[0]
		srv.IntendedUses[0].Purpose = []model.LanguageString{{Lang: "fr", Value: stored}, {Lang: "en", Value: stored}}
		if err := reg.Repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}

		page := reg.Do("declarant", http.MethodGet, "/declarant/new-request?from_wrp="+reg.IDs.OwnWRP+"&service_id="+srv.ServiceIdentifier, nil).Body.String()
		field := regexp.MustCompile(`(?s)<textarea[^>]*name="purpose_fr"[^>]*>(.*?)</textarea>(.{0,600})`).FindStringSubmatch(page)
		if field == nil {
			t.Fatal("the form has no field for the purpose")
		}
		sent := html.UnescapeString(field[1])
		if sent != stored {
			t.Fatalf("the field holds %q, want the text as stored %q", sent, stored)
		}
		if !strings.Contains(field[2], "invisible or text-direction character") {
			t.Errorf("the page does not say, next to the field, that the text holds such a character: %q", field[2])
		}

		form := url.Values{
			"from_wrp": {reg.IDs.OwnWRP}, "service_id": {srv.ServiceIdentifier}, "service_name": {srv.ServiceTradeName},
			"intended_use_id": {srv.IntendedUses[0].IntendedUseID}, "entitlements": {"Service_Provider"},
			"purpose_fr": {sent}, "purpose_en": {sent}, "policy_url": {srv.IntendedUses[0].PrivacyPolicy.PolicyURI},
			"claims": {"family_name"}, "cred_format": {"dc+sd-jwt"}, "cred_type": {"urn:eudi:pid:1"}, "confirm_accuracy": {"true"},
		}
		rec := reg.Do("declarant", http.MethodPost, "/declarant/new-request", form)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("saving the form unchanged: HTTP %d", rec.Code)
		}
		reqs, _, err := reg.Repo.ListRequests(repository.RequestFilter{WRPIdentifier: reg.IDs.OwnWRP})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range reqs {
			for _, s := range r.Proposed.Services {
				for _, u := range s.IntendedUses {
					for _, p := range u.Purpose {
						if strings.Contains(p.Value, "‹") {
							t.Errorf("request %s holds the purpose %q: the marker was stored", r.RequestID, p.Value)
						}
					}
				}
			}
		}
		if got, _ := reg.Repo.GetWRP(reg.IDs.OwnWRP); got.Services[0].IntendedUses[0].Purpose[0].Value != stored {
			t.Errorf("the stored purpose changed to %q", got.Services[0].IntendedUses[0].Purpose[0].Value)
		}
	})
}

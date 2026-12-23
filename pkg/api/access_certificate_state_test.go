// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// What the portal says when the access certificate of an organisation is not what its record gives:
// it certifies more than the record (a service was removed without review), or it names the
// organisation by another identifier (a record that an import left with a stored identifier).

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

const (
	beyondRecordMarker   = `data-notice="access-certificate-beyond-record"`
	renewalBlockedMarker = `data-notice="renewal-blocked"`
)

// The seeded access certificate carries two domain names. The record keeps one: the certificate
// certifies more than the record, and the operator is told on the page of the organisation.
func TestOperatorPageSaysWhenTheAccessCertificateCertifiesMoreThanTheRecord(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		page := func() string {
			rec := reg.Do("operator", http.MethodGet, "/operator/wrp/"+reg.IDs.OwnWRP, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("operator page: HTTP %d", rec.Code)
			}
			return rec.Body.String()
		}
		if strings.Contains(page(), beyondRecordMarker) {
			t.Fatal("the page says the access certificate certifies more than the record, and it does not")
		}
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		cur := w.Clone()
		if len(cur.Services[0].DNSNames) < 2 {
			t.Fatalf("set-up: the seeded service has %d domain names", len(cur.Services[0].DNSNames))
		}
		cur.Services[0].DNSNames = cur.Services[0].DNSNames[:1]
		if err := reg.Repo.SaveWRP(cur); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(page(), beyondRecordMarker) {
			t.Error("the page must say that the access certificate certifies more than the record")
		}
		// A declarant does not see the operator's notice.
		if rec := reg.Do("declarant", http.MethodGet, "/declarant", nil); strings.Contains(rec.Body.String(), beyondRecordMarker) {
			t.Error("the notice of the operator is shown to a declarant")
		}
	})
}

// A renewal that could not renew is on the page of the operator while the access certificate is
// the one it was written for.
func TestOperatorPageListsARenewalBlockedByTheAccessCertificate(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		serial := reg.IDs.WRPACSerial
		page := func() string {
			return reg.Do("operator", http.MethodGet, "/operator/wrp/"+reg.IDs.OwnWRP, nil).Body.String()
		}
		if strings.Contains(page(), renewalBlockedMarker) {
			t.Fatal("no renewal is blocked")
		}
		record := func(serial string) {
			if err := repository.RecordAudit(reg.Repo, &model.AuditEntry{
				Timestamp: time.Now().UTC(), Actor: "system", Role: "system", Action: issuance.AuditRenewalBlocked,
				TargetType: "WRP", TargetID: reg.IDs.OwnWRP, Result: "SUCCESS",
				Details: map[string]string{"reason": "does_not_name_organisation", "serial": serial},
			}); err != nil {
				t.Fatal(err)
			}
		}
		// A row written for an access certificate that is no longer the valid one is out of date.
		record("00ff")
		if strings.Contains(page(), renewalBlockedMarker) {
			t.Error("a row for another access certificate is shown")
		}
		record(serial)
		if !strings.Contains(page(), renewalBlockedMarker) {
			t.Error("the page must say that the renewal is blocked")
		}
	})
}

// A declarant's change that is applied without review needs a registration certificate, and the
// access certificate names the organisation by neither the stored nor the computed identifier. The
// declarant is told why, nothing is stored as an automatic rejection (it would count against the
// refused submissions of the account), and the register is unchanged.
func TestDeclarantChangeUnderAnAccessCertificateOfAnotherIdentifierIsTold(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		cur := w.Clone()
		// The identifier computed from the record (from the VAT number) is no longer the one in the
		// certificate (from the SIREN).
		cur.Identifiers = cur.Identifiers[1:]
		if err := reg.Repo.SaveWRP(cur); err != nil {
			t.Fatal(err)
		}
		before := requestIDs(t, reg)
		form := url.Values{
			"from_wrp":         {reg.IDs.OwnWRP},
			"service_id":       {cur.Services[0].ServiceIdentifier},
			"service_name":     {cur.Services[0].ServiceTradeName},
			"intended_use_id":  {"iuse-not-applied"},
			"entitlements":     {"Service_Provider"},
			"purpose":          {"Age verification"},
			"policy_url":       {cur.URL + "/privacy"},
			"claims":           {"family_name,given_name"},
			"cred_format":      {"dc+sd-jwt"},
			"cred_type":        {"urn:eudi:pid:1"},
			"confirm_accuracy": {"true"},
		}
		rec := reg.Do("declarant", http.MethodPost, "/declarant/new-request", form)
		if rec.Code != http.StatusConflict {
			t.Fatalf("HTTP %d, want 409: %.300s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "does not carry the organisation identifier") {
			t.Errorf("the page must say that the access certificate does not carry the identifier of the record: %.400s", rec.Body.String())
		}
		for id, status := range requestIDs(t, reg) {
			if _, old := before[id]; !old && status == model.ReqStatusAutoRejected {
				t.Errorf("request %s was stored as an automatic rejection: it counts against the refused submissions of the account", id)
			}
		}
		after, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range after.Services[0].IntendedUses {
			if u.IntendedUseID == "iuse-not-applied" {
				t.Error("the change reached the register")
			}
		}
		if rows, _ := reg.Repo.ListAudit(repository.AuditFilter{Action: "REQUEST_NOT_APPLIED"}); len(rows) != 1 {
			t.Errorf("one audit row says that the change was not applied, got %d", len(rows))
		}
	})
}

// requestIDs lists the stored requests with their status.
func requestIDs(t *testing.T, reg *signInRegister) map[string]string {
	t.Helper()
	reqs, _, err := reg.Repo.ListRequests(repository.RequestFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range reqs {
		out[r.RequestID] = r.Status
	}
	return out
}

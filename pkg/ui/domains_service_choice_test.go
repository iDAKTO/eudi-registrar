// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The domains form never replaces a service it cannot find by another one: an unknown service
// is refused, a missing one is accepted only where there is no choice to make.
func TestDeclarantDomains_ServiceIsNeverGuessed(t *testing.T) {
	e := setupGuardEnv(t, false)
	w := e.wrp(guardWRPA)
	second := w.Services[0]
	second.ServiceIdentifier = "srv-acme-second"
	second.ServiceTradeName = "Acme Second"
	second.IntendedUses = nil
	w.Services = append(w.Services, second)
	if err := e.fileRepo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
	filed := func() int {
		reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})
		n := 0
		for _, r := range reqs {
			if r.Type == model.ReqTypeUpdateIdentity {
				n++
			}
		}
		return n
	}
	form := func(service string) url.Values {
		f := url.Values{"wrp": {guardWRPA}, "dns_names": {"new.acme.example"}}
		if service != "" {
			f.Set("service_id", service)
		}
		return f
	}

	// An unknown or forged service: refused on the page and on the submission, nothing filed.
	for _, bad := range []string{"nonexistent", "srv-passerelle", "SRV-ACME"} {
		if rec := e.do(http.MethodGet, "/declarant/domains?wrp="+guardWRPA+"&service_id="+bad, "alice", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("GET with service %q: HTTP %d, want 400", bad, rec.Code)
		}
		if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form(bad)); rec.Code != http.StatusBadRequest {
			t.Errorf("POST with service %q: HTTP %d, want 400", bad, rec.Code)
		}
	}
	// A missing service among several: the submission is refused, the page still opens.
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form("")); rec.Code != http.StatusBadRequest {
		t.Errorf("POST without a service among several: HTTP %d, want 400", rec.Code)
	}
	if got := filed(); got != 0 {
		t.Fatalf("%d request(s) filed by refused submissions", got)
	}
	if rec := e.do(http.MethodGet, "/declarant/domains?wrp="+guardWRPA, "alice", nil); rec.Code != http.StatusOK {
		t.Errorf("GET without a service: HTTP %d, want 200", rec.Code)
	}
	// The second service, named, is the one the request is filed for.
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form("srv-acme-second")); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST with the second service: HTTP %d, want 303", rec.Code)
	}
	reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: guardWRPA})
	for _, r := range reqs {
		if r.Type != model.ReqTypeUpdateIdentity {
			continue
		}
		for _, s := range r.Proposed.Services {
			for _, d := range s.DNSNames {
				if d == "new.acme.example" && s.ServiceIdentifier != "srv-acme-second" {
					t.Errorf("domain filed for %s, want srv-acme-second", s.ServiceIdentifier)
				}
			}
		}
	}

	// One service only: a missing service is the only one, as before.
	e2 := setupGuardEnv(t, false)
	if rec := e2.do(http.MethodPost, "/declarant/domains", "alice", form("")); rec.Code != http.StatusSeeOther {
		t.Errorf("POST without a service, one service: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
}

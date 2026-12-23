// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// publicationDown makes the publication of the status list fail while it is set, as an unreachable
// signer does.
type publicationDown struct {
	repository.Repository
	down *atomic.Bool
}

func (p *publicationDown) SaveStatusList(rec *model.StatusListRecord) error {
	if p.down.Load() {
		return errors.New("simulated failure of the publication")
	}
	return p.Repository.SaveStatusList(rec)
}

func newRegisterWithPublicationDown(t *testing.T, mode string) (*signInRegister, *atomic.Bool) {
	var down atomic.Bool
	reg := newSignInRegisterWrapped(t, mode, func(r repository.Repository) repository.Repository {
		return &publicationDown{Repository: r, down: &down}
	})
	return reg, &down
}

// revokedAfter checks that the organisation is in the status and that none of its certificates is valid.
func revokedAfter(t *testing.T, reg *signInRegister, wrpID, status string) {
	t.Helper()
	wrp, err := reg.Repo.GetWRP(wrpID)
	if err != nil {
		t.Fatal(err)
	}
	if model.CanonicalWRPStatus(wrp.Status) != status {
		t.Errorf("status %s, want %s", wrp.Status, status)
	}
	for _, c := range wrp.Certificates {
		if c.Status == "VALID" {
			t.Errorf("certificate %s (%s) is still valid", c.ID, c.Type)
		}
	}
}

// A suspension or a cancellation is recorded when the lists cannot be published at that moment, and
// the operator is told that the certificates are revoked and the publication pending: not a failure
// (the same request would be refused), and not a plain success either.
func TestLifecycle_OperatorIsToldWhenThePublicationIsPending(t *testing.T) {
	for _, action := range []struct{ name, status string }{{"SUSPEND", model.WRPStatusSuspended}, {"CANCEL", model.WRPStatusCancelled}} {
		action := action
		t.Run(action.name, func(t *testing.T) {
			for _, mode := range signInModes {
				mode := mode
				t.Run(mode, func(t *testing.T) {
					reg, down := newRegisterWithPublicationDown(t, mode)
					down.Store(true)
					rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+reg.IDs.OwnWRP+"/lifecycle", url.Values{
						"action": {action.name}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Inspection in progress"},
					})
					down.Store(false)
					if rec.Code != http.StatusSeeOther {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
					}
					loc := rec.Header().Get("Location")
					if !strings.Contains(loc, "success=") || !strings.Contains(loc, "publication_pending") {
						t.Fatalf("the answer is a success with a pending publication, got Location %q", loc)
					}
					page := reg.Do("operator", http.MethodGet, loc, nil).Body.String()
					for _, want := range []string{"Status change recorded.", "could not be updated just now", "within 15 min at most"} {
						if !strings.Contains(page, want) {
							t.Errorf("the banner does not say %q", want)
						}
					}
					revokedAfter(t, reg, reg.IDs.OwnWRP, action.status)
				})
			}
		})
	}
}

// The organisation that suspends itself is told the same, on its certificates page.
func TestLifecycle_DeclarantIsToldWhenThePublicationIsPending(t *testing.T) {
	for _, mode := range signInModes {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			reg, down := newRegisterWithPublicationDown(t, mode)
			down.Store(true)
			rec := reg.Do("declarant", http.MethodPost, "/declarant/wrp/"+reg.IDs.OwnWRP+"/suspend", url.Values{})
			down.Store(false)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			loc := rec.Header().Get("Location")
			if !strings.HasPrefix(loc, "/declarant/certificates") || !strings.Contains(loc, "publication_pending") {
				t.Fatalf("the answer is a redirect to the certificates page with a pending publication, got %q", loc)
			}
			page := reg.Do("declarant", http.MethodGet, loc, nil)
			if page.Code != http.StatusOK {
				t.Fatalf("GET %s: HTTP %d", loc, page.Code)
			}
			for _, want := range []string{"could not be updated just now", "within 15 min at most"} {
				if !strings.Contains(page.Body.String(), want) {
					t.Errorf("the page does not say %q", want)
				}
			}
			revokedAfter(t, reg, reg.IDs.OwnWRP, model.WRPStatusSuspended)
		})
	}
}

// A suspension whose publication went through shows no such banner.
func TestLifecycle_NoPendingBannerWhenThePublicationWorks(t *testing.T) {
	for _, mode := range signInModes {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			reg, _ := newRegisterWithPublicationDown(t, mode)
			rec := reg.Do("declarant", http.MethodPost, "/declarant/wrp/"+reg.IDs.OwnWRP+"/suspend", url.Values{})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if loc := rec.Header().Get("Location"); strings.Contains(loc, "publication_pending") {
				t.Errorf("a publication that worked is reported as pending: %q", loc)
			}
		})
	}
}

// The revocation of an entity by the test API is a success with a pending publication when the lists
// cannot be published at once, not an error: the certificates are revoked and recorded, and the
// answer says that the periodic job publishes the lists.
func TestTestAPI_RevokeWhenThePublicationIsPending(t *testing.T) {
	var down atomic.Bool
	env := newTestAPIEnvWrapped(t, true, func(r repository.Repository) repository.Repository {
		return &publicationDown{Repository: r, down: &down}
	})
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "pending", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	down.Store(true)
	rec := env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/revoke", key, nil)
	down.Store(false)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: HTTP %d, want 200 (the certificates are revoked): %s", rec.Code, rec.Body.String())
	}
	var body struct {
		PublicationPending bool `json:"publicationPending"`
		RetryWithinSeconds int  `json:"retryWithinSeconds"`
		WRPACSerial        string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.PublicationPending || body.RetryWithinSeconds <= 0 {
		t.Errorf("the answer says nothing of the pending publication: %s", rec.Body.String())
	}
	if body.WRPACSerial != "" {
		t.Errorf("a valid access certificate remains: %s", rec.Body.String())
	}
}

// The deletion of an entity by the test API deletes nothing while the revocation of its certificates is
// not published: the deletion would take the revoked rows, which the periodic job reads, with it.
func TestTestAPI_DeleteWhenThePublicationIsPending(t *testing.T) {
	var down atomic.Bool
	env := newTestAPIEnvWrapped(t, true, func(r repository.Repository) repository.Repository {
		return &publicationDown{Repository: r, down: &down}
	})
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "pending", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	down.Store(true)
	rec := env.do(t, http.MethodDelete, "/api/v1/test/entities/"+id, key, nil)
	down.Store(false)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Errorf("delete: HTTP %d, Retry-After %q; want 503 with a Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
	if _, err := env.repo.GetWRP(id); err != nil {
		t.Errorf("the entity was deleted although the publication is pending: %v", err)
	}
	if rec := env.do(t, http.MethodDelete, "/api/v1/test/entities/"+id, key, nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete again once the lists are published: HTTP %d, want 204: %s", rec.Code, rec.Body.String())
	}
}

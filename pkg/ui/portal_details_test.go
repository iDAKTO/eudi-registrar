// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Smaller points of the portal: a stale request at acceptance, a declarant unlinked from an
// organisation, what the creation form says about another account's request, and the accounts of the
// demonstration mode.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
)

// applyFails is an issuance service whose application of an accepted request fails with err.
type applyFails struct {
	*recordingIssuanceService
	err error
}

func (a applyFails) ApplyAcceptedRequest(*model.Request, string) error { return a.err }

// A request that went stale, or that changed, while it was being accepted answers 409 with a message
// that says what to do, not 500 and not "already processed".
func TestOperatorAccept_StaleRequestAnswers409WithAMessage(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"stale", issuance.ErrStaleRequest, "Bring the request up to date"},
		{"changed", issuance.ErrRequestChanged, "modified while it was being applied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := setupGuardEnv(t, false, func(h *ui.UIHandler) {
				h.SetIssuanceService(applyFails{&recordingIssuanceService{}, c.err})
			})
			req := e.seedRequest("req-stale-"+c.name, guardWRPA, model.ReqTypeUpdateTransparency, model.ReqStatusUnderReview, "alice")
			rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", reviewForm("ACCEPT"))
			if rec.Code != http.StatusConflict {
				t.Fatalf("HTTP %d, want 409: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), c.want) {
				t.Errorf("the message must say what to do (%q), got %q", c.want, rec.Body.String())
			}
			if got, _ := e.fileRepo.GetRequest(req.RequestID); got.Status != model.ReqStatusUnderReview {
				t.Errorf("the request is %s, it must stay under review", got.Status)
			}
		})
	}
}

// A declarant unlinked from an organisation loses the requests they filed for it, and cannot withdraw
// them; they keep the registration request they filed while its organisation is not registered yet.
func TestUnlinkedDeclarantLosesTheirRequests(t *testing.T) {
	e := setupGuardEnv(t, false)
	change := e.seedRequest("req-unlink-change", guardWRPA, model.ReqTypeUpdateTransparency, model.ReqStatusUnderReview, "alice")
	creation := e.seedRequest("req-unlink-create", "FR-SIREN-000000109", model.ReqTypeCreate, model.ReqStatusUnderReview, "alice")
	for _, id := range []string{change.RequestID, creation.RequestID} {
		if rec := e.do(http.MethodGet, "/declarant/requests/"+id, "alice", nil); rec.Code != http.StatusOK {
			t.Fatalf("linked: %s: HTTP %d", id, rec.Code)
		}
	}

	alice := e.user("alice")
	alice.WRPIdentifiers = nil
	if err := e.fileRepo.SaveUser(alice); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodGet, "/declarant/requests/"+change.RequestID, "alice", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unlinked, change of the organisation: HTTP %d, want 404", rec.Code)
	}
	if rec := e.do(http.MethodGet, "/declarant/requests/"+creation.RequestID, "alice", nil); rec.Code != http.StatusOK {
		t.Errorf("unlinked, own registration request: HTTP %d, want 200", rec.Code)
	}
	if home := e.get("/declarant", "alice"); strings.Contains(home, change.RequestID) || !strings.Contains(home, creation.RequestID) {
		t.Errorf("the dashboard must list the registration request only")
	}
}

// The creation form tells a declarant about an open request only when they can read it. Another
// account's request is neither mentioned nor in the way.
func TestCreationForm_DoesNotRevealAnotherAccountsRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	const identifier = "000000109"
	e.seedRequest("req-theirs", "FR-SIREN-"+identifier, model.ReqTypeCreate, model.ReqStatusUnderReview, "carol")
	form := func() url.Values {
		return url.Values{
			"country": {"FR"}, "id_type": {"SIREN"}, "id_value": {identifier},
			"legal_name": {"Nouvelle SAS"}, "trade_name": {"Nouvelle"}, "url": {"https://www.nouvelle.example"},
			"mandate_ref": {"MANDAT-1"}, "service_name": {"Service"}, "entitlements": {"Service_Provider"},
			"purpose_fr": {"Ouverture"}, "cred_format": {"dc+sd-jwt"}, "claims": {"family_name"},
		}
	}
	// Their own request: told, with its reference.
	own := e.do(http.MethodPost, "/declarant/new-request", "carol", form())
	if own.Code != http.StatusConflict || !strings.Contains(own.Body.String(), "req-theirs") {
		t.Errorf("the author must be told about their open request: HTTP %d", own.Code)
	}
	// Another account: nothing about it.
	other := e.do(http.MethodPost, "/declarant/new-request", "dave", form())
	body := other.Body.String()
	if strings.Contains(body, "req-theirs") || strings.Contains(body, "already under review") || other.Code == http.StatusConflict {
		t.Errorf("another account's open request is mentioned or blocks the form: HTTP %d", other.Code)
	}
}

// The accounts of the demonstration mode have no identifier: the table offers no action that would
// post to /admin/accounts//….
func TestAdminAccounts_NoActionForAccountsWithoutIdentifier(t *testing.T) {
	e := setupGuardEnv(t, false)
	if err := e.fileRepo.SaveUser(&model.User{Username: "demo-user", Email: "demo@registre.example", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	if u := e.user("demo-user"); u.ID != "" {
		t.Skipf("the storage gives an identifier to the account (%q): nothing to hide", u.ID)
	}
	page := e.get("/admin/accounts", "ada")
	if strings.Contains(page, "/admin/accounts//") {
		t.Errorf("the page posts to /admin/accounts//…")
	}
	if !strings.Contains(page, "Not available for a demonstration account") {
		t.Errorf("the page must say that the actions are not available")
	}
	if !strings.Contains(page, "/admin/accounts/usr-oscar/deactivate") {
		t.Errorf("an account with an identifier keeps its actions")
	}
}

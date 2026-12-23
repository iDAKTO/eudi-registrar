// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/csv"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func inviteForm(email, role string) url.Values {
	return url.Values{"email": {email}, "role": {role}, "providers": {"keycloak"}}
}

// An invitation names at least one identity provider, only organisations that exist, and a name
// the registrar does not use for its own actions; the refusal is said on the page and nothing is
// created.
func TestAdminInvite_RefusesWhatCannotWork(t *testing.T) {
	e := setupGuardEnv(t, false)
	texts := map[string]string{
		"account.error.provider_required":    "Select at least one identity provider",
		"account.error.unknown_organisation": "No organisation has the identifier FR-SIREN-999999999",
		"account.error.reserved_name":        "reserved for the registrar itself",
	}
	created := func(email string) bool { u, _ := e.fileRepo.GetUserByEmail(email); return u != nil }

	cases := []struct {
		name  string
		form  url.Values
		email string
		want  string
	}{
		{"no provider", url.Values{"email": {"nop@registre.example"}, "role": {"declarant"}}, "nop@registre.example", "account.error.provider_required"},
		{"unknown organisation", func() url.Values {
			f := inviteForm("unk@registre.example", "declarant")
			f.Set("wrp_identifiers", "FR-SIREN-999999999")
			return f
		}(), "unk@registre.example", "account.error.unknown_organisation"},
		{"reserved name", inviteForm("system@registre.example", "operator"), "system@registre.example", "account.error.reserved_name"},
		{"reserved name in capitals", inviteForm("CLI@registre.example", "operator"), "cli@registre.example", "account.error.reserved_name"},
		{"sign-in subsystem name", inviteForm("oidc_subsystem@registre.example", "operator"), "oidc_subsystem@registre.example", "account.error.reserved_name"},
	}
	for _, tc := range cases {
		rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", tc.form)
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error="+url.QueryEscape(tc.want)) {
			t.Errorf("%s: HTTP %d to %q, want the error %s", tc.name, rec.Code, loc, tc.want)
		}
		if created(tc.email) {
			t.Errorf("%s: the account was created", tc.name)
		}
		page := e.do(http.MethodGet, loc, "ada", nil).Body.String()
		if !strings.Contains(page, texts[tc.want]) {
			t.Errorf("%s: the page does not say %q", tc.name, texts[tc.want])
		}
	}

	f := inviteForm("known@registre.example", "declarant")
	f.Set("wrp_identifiers", guardWRPA)
	if rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", f); !strings.Contains(rec.Header().Get("Location"), "success=") || !created("known@registre.example") {
		t.Errorf("an invitation for an existing organisation was refused: %q", rec.Header().Get("Location"))
	}
}

// Reactivating an account that never signed in leaves it invited; the invitation is not turned
// into an active account.
func TestAdminReactivate_InvitedAccountStaysInvited(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.do(http.MethodPost, "/admin/accounts/invite", "ada", inviteForm("fresh@registre.example", "declarant"))
	u, _ := e.fileRepo.GetUserByEmail("fresh@registre.example")
	if u == nil {
		t.Fatal("the invitation was not created")
	}
	if rec := e.do(http.MethodPost, "/admin/accounts/"+u.ID+"/deactivate", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("deactivation: HTTP %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/admin/accounts/"+u.ID+"/reactivate", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("reactivation: HTTP %d", rec.Code)
	}
	if got, _ := e.fileRepo.GetUser(u.ID); got.EffectiveStatus() != model.UserStatusInvited {
		t.Fatalf("status after reactivation = %q, want invited", got.EffectiveStatus())
	}
}

// The CSV export has the actor and the details of each row (neutralised like the other cells),
// a role for every row, and its columns keep their order with the new ones at the end. Each
// export leaves a row of its own, written before the file is sent.
func TestAdminAuditExport_CSVActorDetailsAndExportRow(t *testing.T) {
	e := setupGuardEnv(t, false)
	if err := e.fileRepo.LogAudit(&model.AuditEntry{
		Timestamp: time.Now().UTC(), Actor: "cli-claim:x,=1+1", Role: model.RoleAdmin, Action: "API_KEY_CREATED",
		TargetType: "USER", TargetID: "alice", Details: map[string]string{"note": "=HYPERLINK(\"x\")"},
	}); err != nil {
		t.Fatal(err)
	}
	rec := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {"csv"}, "target_type": {"USER"}, "result": {""}})
	if rec.Code != http.StatusOK {
		t.Fatalf("export: HTTP %d", rec.Code)
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("the CSV cannot be read: %v (%d rows)", err, len(rows))
	}
	head := rows[0]
	want := []string{"sequence_id", "timestamp", "actor_provider", "actor_account_id", "actor_role", "ip", "request_id", "action", "target_type", "target_id", "result", "prev_hash", "curr_hash", "correlation_id", "actor", "details"}
	if strings.Join(head, ",") != strings.Join(want, ",") {
		t.Fatalf("columns = %v, want %v", head, want)
	}
	col := func(row []string, name string) string {
		for i, h := range head {
			if h == name {
				return row[i]
			}
		}
		return ""
	}
	row := rows[1]
	if col(row, "actor") != "cli-claim:x,=1+1" || col(row, "actor_role") != model.RoleAdmin {
		t.Errorf("actor %q, role %q", col(row, "actor"), col(row, "actor_role"))
	}
	if d := col(row, "details"); strings.HasPrefix(d, "=") || !strings.Contains(d, "HYPERLINK") {
		t.Errorf("details = %q", d)
	}

	// The export row exists (written for this export, and not in its own file).
	entries, _ := e.fileRepo.ListAudit(repository.AuditFilter{Action: "AUDIT_LOG_EXPORTED"})
	if len(entries) != 1 {
		t.Fatalf("%d export rows, want 1", len(entries))
	}
	x := entries[0]
	if x.Actor != "ada" || x.Details["format"] != "csv" || x.Details["rows"] != "1" || !strings.Contains(x.Details["filters"], `"target_type":"USER"`) {
		t.Errorf("export row = %+v", x)
	}
	for _, r := range rows[1:] {
		if col(r, "action") == "AUDIT_LOG_EXPORTED" {
			t.Errorf("the export row is in its own file")
		}
	}
	// A JSON export leaves a row too.
	e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {"json"}})
	if entries, _ = e.fileRepo.ListAudit(repository.AuditFilter{Action: "AUDIT_LOG_EXPORTED"}); len(entries) != 2 {
		t.Errorf("%d export rows after two exports, want 2", len(entries))
	}
}

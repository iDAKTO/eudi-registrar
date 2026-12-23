// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// auditExportMaxRows is the number of rows one export holds.
const auditExportMaxRows = 5000

func exportRows(t *testing.T, e *guardEnv) []*model.AuditEntry {
	t.Helper()
	rows, err := e.fileRepo.ListAudit(repository.AuditFilter{Action: "AUDIT_LOG_EXPORTED"})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// The export writes an audit row, so a link from another page must not trigger it: it is a POST
// with the CSRF token of the administrator's session. A GET, a HEAD and a POST without the token
// download nothing and leave no row.
func TestAdminAuditExport_NeedsAPostWithTheToken(t *testing.T) {
	e := setupGuardEnv(t, false)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := e.do(method, "/admin/audit/export?format=csv", "ada", nil)
		if rec.Code == http.StatusOK || rec.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s: HTTP %d with a file: a link must not download the log", method, rec.Code)
		}
	}
	if rec := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"csrf_token": {"wrong"}}); rec.Code != http.StatusForbidden {
		t.Errorf("POST with a wrong token: HTTP %d, want 403", rec.Code)
	}
	if n := len(exportRows(t, e)); n != 0 {
		t.Fatalf("%d export rows after requests that were all refused, want 0", n)
	}
	rec := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {"csv"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "audit_log") {
		t.Fatalf("POST with the token: HTTP %d, Content-Disposition %q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
	if n := len(exportRows(t, e)); n != 1 {
		t.Errorf("%d export rows after one export, want 1", n)
	}
}

// An export that holds fewer rows than the log says so: in a response header, in the name of the
// file, in a last line of the CSV and in the audit row of the export. A complete export carries
// none of these marks.
func TestAdminAuditExport_SaysWhenItIsCut(t *testing.T) {
	e := setupGuardEnv(t, false)
	whole := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {"csv"}})
	if whole.Header().Get("X-Audit-Export-Truncated") != "" || strings.Contains(whole.Header().Get("Content-Disposition"), "partial") {
		t.Errorf("a complete export is marked as cut: %v", whole.Header())
	}
	base := time.Now().UTC()
	for i := 0; i < auditExportMaxRows+20; i++ {
		if err := e.fileRepo.LogAudit(&model.AuditEntry{Timestamp: base.Add(time.Duration(i) * time.Millisecond), Actor: "a", Role: model.RoleAdmin,
			Action: "BULK", TargetType: "bulk", TargetID: strconv.Itoa(i), Result: "SUCCESS"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, format := range []string{"csv", "json"} {
		rec := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {format}, "action": {"BULK"}})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", format, rec.Code)
		}
		if rec.Header().Get("X-Audit-Export-Truncated") != "true" || rec.Header().Get("X-Audit-Export-Rows") != strconv.Itoa(auditExportMaxRows) {
			t.Errorf("%s: headers %v, want X-Audit-Export-Truncated true and the row count", format, rec.Header())
		}
		if !strings.Contains(rec.Header().Get("Content-Disposition"), "partial") {
			t.Errorf("%s: file name %q does not say the export is partial", format, rec.Header().Get("Content-Disposition"))
		}
		if format == "csv" {
			rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
			if err != nil {
				t.Fatalf("the CSV cannot be read: %v", err)
			}
			if len(rows) != auditExportMaxRows+2 {
				t.Fatalf("%d CSV lines, want the header, %d rows and the mark", len(rows), auditExportMaxRows)
			}
			last := rows[len(rows)-1]
			if !strings.HasPrefix(last[0], "#") || !strings.Contains(last[len(last)-1], `"truncated":true`) {
				t.Errorf("the last line is not the mark of a cut export: %q", last)
			}
		}
		if format == "json" {
			// The file says it stops short, as the CSV does: the last element of the list is the mark.
			var items []map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
				t.Fatalf("the JSON cannot be read: %v", err)
			}
			if len(items) != auditExportMaxRows+1 || items[len(items)-1]["truncated"] != true {
				t.Errorf("%d JSON items, last %v: want the rows and a last element that says the export is cut", len(items), items[len(items)-1])
			}
		}
	}
	rows := exportRows(t, e)
	if len(rows) < 2 || rows[0].Details["truncated"] != "true" || rows[0].Details["rows"] != strconv.Itoa(auditExportMaxRows) {
		t.Errorf("the audit row of a cut export: %+v", rows)
	}
}

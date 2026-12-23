// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"testing"

	"eudi-registrar/pkg/model"
)

func TestAppliedOutcomeOfAudit(t *testing.T) {
	row := func(reqID string, details map[string]string) *model.AuditEntry {
		d := map[string]string{"requestId": reqID}
		for k, v := range details {
			d[k] = v
		}
		return &model.AuditEntry{Action: "APPLY_REQUEST", Details: d}
	}
	cases := []struct {
		name string
		rows []*model.AuditEntry
		want string
	}{
		{"nothing issued", []*model.AuditEntry{row("r", map[string]string{"wrpacIssued": "false", "wrprcIssued": "0"})}, appliedNone},
		{"registration certificates only", []*model.AuditEntry{row("r", map[string]string{"wrpacIssued": "false", "wrprcIssued": "2"})}, appliedWRPRCOnly},
		{"access certificate only", []*model.AuditEntry{row("r", map[string]string{"wrpacIssued": "true", "wrprcIssued": "0"})}, appliedWRPACOnly},
		{"both", []*model.AuditEntry{row("r", map[string]string{"wrpacIssued": "true", "wrprcIssued": "1"})}, appliedBoth},
		{"another request issued something", []*model.AuditEntry{row("other", map[string]string{"wrpacIssued": "true", "wrprcIssued": "3"}), row("r", map[string]string{"wrpacIssued": "false", "wrprcIssued": "0"})}, appliedNone},
		{"no row for the request", []*model.AuditEntry{row("other", map[string]string{"wrpacIssued": "true", "wrprcIssued": "3"})}, appliedUnknown},
		{"row written before the outcome was recorded", []*model.AuditEntry{row("r", nil)}, appliedUnknown},
		{"unreadable values", []*model.AuditEntry{row("r", map[string]string{"wrpacIssued": "maybe", "wrprcIssued": "x"})}, appliedUnknown},
		{"no rows", nil, appliedUnknown},
	}
	for _, c := range cases {
		if got := appliedOutcomeOfAudit(c.rows, "r"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := appliedOutcome(nil, &model.Request{RequestID: "r"}); got != appliedUnknown {
		t.Errorf("no repository: %q", got)
	}
}

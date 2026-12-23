// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth_test

import (
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// A declarant reads the requests of the organisations their account is linked to, and the registration
// request they filed while its organisation is not registered yet. An account that was unlinked from
// an organisation loses the requests it filed for it.
func TestCanAccessRequest_DeclarantAuthorship(t *testing.T) {
	linked := &model.User{Username: "alice", Role: model.RoleDeclarant, WRPIdentifiers: []string{"ORG-A"}}
	unlinked := &model.User{Username: "alice", Role: model.RoleDeclarant}

	update := &model.Request{RequestID: "r1", Type: model.ReqTypeUpdateTransparency, WRPIdentifier: "ORG-A", SubmittedBy: "alice", Status: model.ReqStatusUnderReview}
	pendingCreate := &model.Request{RequestID: "r2", Type: model.ReqTypeCreate, WRPIdentifier: "ORG-B", SubmittedBy: "alice", Status: model.ReqStatusUnderReview}
	refusedCreate := &model.Request{RequestID: "r3", Type: model.ReqTypeCreate, WRPIdentifier: "ORG-B", SubmittedBy: "alice", Status: model.ReqStatusRefused}
	appliedCreate := &model.Request{RequestID: "r4", Type: model.ReqTypeCreate, WRPIdentifier: "ORG-A", SubmittedBy: "alice", Status: model.ReqStatusApplied}

	cases := []struct {
		name string
		user *model.User
		req  *model.Request
		want bool
	}{
		{"linked, own change", linked, update, true},
		{"unlinked, own change", unlinked, update, false},
		{"unlinked, own registration request still pending", unlinked, pendingCreate, true},
		{"unlinked, own registration request refused", unlinked, refusedCreate, true},
		{"linked, applied registration request", linked, appliedCreate, true},
		{"unlinked, applied registration request", unlinked, appliedCreate, false},
	}
	for _, c := range cases {
		if got := auth.CanAccessRequest(c.user, c.req); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

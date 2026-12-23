// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/ui"
)

// The supervisory authority proposed by the form, and recorded when the declarant
// leaves it empty, comes from the deployment settings, not from the code.
func TestSupervisoryAuthority_DefaultComesFromTheSettings(t *testing.T) {
	e := setupGuardEnv(t, false, func(h *ui.UIHandler) {
		h.SetDeployment(config.DeploymentConfig{
			SupervisoryAuthorityName: "Example Data Protection Office",
			SupervisoryAuthorityURI:  "https://dpo.example.net",
		})
	})
	page := e.get("/declarant/new-request", "carol")
	for _, want := range []string{"Example Data Protection Office", "https://dpo.example.net"} {
		if !strings.Contains(page, want) {
			t.Errorf("the form does not propose %q", want)
		}
	}
	if strings.Contains(page, "CNIL") || strings.Contains(page, "cnil.fr") || strings.Contains(page, "bnf-banque") {
		t.Error("the form still carries the French defaults")
	}

	rec := e.do(http.MethodPost, "/declarant/new-request", "carol", createForm("000000109", "Fresh Bank"))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("filing: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	sa := e.storedRequest(requestIDFromLocation(t, rec)).Proposed.SupervisoryAuthority
	if sa.Name != "Example Data Protection Office" || sa.URI != "https://dpo.example.net" {
		t.Errorf("recorded authority %q %q, want the configured one", sa.Name, sa.URI)
	}
}

// Without a setting the default is neutral.
func TestSupervisoryAuthority_NeutralDefault(t *testing.T) {
	d := config.DefaultDeployment()
	if strings.Contains(d.SupervisoryAuthorityName, "CNIL") || strings.Contains(d.SupervisoryAuthorityURI, "cnil") || d.SupervisoryAuthorityName == "" || d.SupervisoryAuthorityURI == "" {
		t.Errorf("default %q %q is not a neutral value", d.SupervisoryAuthorityName, d.SupervisoryAuthorityURI)
	}
	e := setupGuardEnv(t, false)
	rec := e.do(http.MethodPost, "/declarant/new-request", "carol", createForm("000000109", "Fresh Bank"))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("filing: HTTP %d", rec.Code)
	}
	sa := e.storedRequest(requestIDFromLocation(t, rec)).Proposed.SupervisoryAuthority
	if sa.Name != d.SupervisoryAuthorityName || sa.URI != d.SupervisoryAuthorityURI {
		t.Errorf("recorded authority %q %q, want the neutral default", sa.Name, sa.URI)
	}
}

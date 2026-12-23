// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"bytes"
	"log"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestWarnNonASCIIAccounts_ListsOnlyTheAccountsConcerned(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			for _, email := range []string{"plain@example.org", "j\u00f4se@example.org", "k\u212Aelvin@example.org"} {
				if err := repo.SaveUser(&model.User{ID: email, Username: email, Email: email, DisplayName: "x", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
					t.Fatal(err)
				}
			}
			found, err := repository.NonASCIIAccountEmails(repo)
			if err != nil || len(found) != 2 {
				t.Fatalf("found %v, err %v; want the two non-ASCII addresses", found, err)
			}

			var out bytes.Buffer
			previous := log.Writer()
			log.SetOutput(&out)
			defer log.SetOutput(previous)
			repository.WarnNonASCIIAccounts(repo)
			if !strings.Contains(out.String(), "[WARN]") || !strings.Contains(out.String(), "2 account(s)") || strings.Contains(out.String(), "plain@example.org") {
				t.Fatalf("warning = %q", out.String())
			}
		})
	}
}

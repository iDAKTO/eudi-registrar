// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Organisations stored by the previous version, whose identifier and organisation identifier
// differ only by case (the previous look-up compared them exactly), stay readable and editable:
// the rule that now ignores case applies to a new organisation or a change of the organisation
// identifier, not to a record that is saved again unchanged.
func TestPostgresRepository_StoredCaseVariantsStayEditable(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stem := fmt.Sprintf("%09d", time.Now().UnixNano()%1_000_000_000)
	first, second := "FR-SIREN-"+stem, "ntrfr-"+stem
	for _, id := range []string{first, second} {
		defer func() {
			_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM wrp_versions WHERE entity_id = $1", id)
			_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM wrp_entities WHERE id = $1", id)
		}()
	}
	// Written as the previous version wrote them: straight into the table.
	insert := func(id, sub, identifiers string) {
		t.Helper()
		_, err := repo.Pool().Exec(ctx, `INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data, format_version)
			VALUES ($1::varchar, $2::varchar, 'FR', 'Stored', 'REGISTERED', 1, now(), now(),
			        jsonb_build_object('identifier', $1::text, 'country', 'FR', 'legalName', 'Stored', 'status', 'REGISTERED', 'version', 1) || $3::jsonb, $4)`, id, sub, identifiers, CurrentFormatVersion)
		if err != nil {
			t.Fatalf("storing %s: %v", id, err)
		}
	}
	// The organisation identifier of the first is NTRFR-<stem>, computed from its SIREN; the
	// second declares its own, which is the first's in lower case.
	insert(first, "NTRFR-"+stem, `{"identifiers":[{"type":"SIREN","value":"`+stem+`"}]}`)
	insert(second, second, `{"organizationIdentifier":"`+second+`"}`)

	for _, id := range []string{first, second} {
		w, err := repo.GetWRP(id)
		if err != nil {
			t.Fatalf("reading %s: %v", id, err)
		}
		w.LegalName = "Edited"
		if err := repo.SaveWRP(w); err != nil {
			t.Fatalf("editing %s: %v", id, err)
		}
	}
}

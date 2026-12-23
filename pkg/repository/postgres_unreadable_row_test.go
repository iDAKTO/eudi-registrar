// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"eudi-registrar/pkg/model"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A row of the register that cannot be read stops the listing, is logged and counted: it is never
// left out silently, which would hide an organisation from the public register and from every pass
// that walks the register.
func TestPostgresListWRPs_AnUnreadableRowIsNotSkippedSilently(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for name, row := range map[string]struct {
		data   string
		format int
	}{
		"record that does not decode": {`"not an object"`, 1},
		"format of a newer binary":    {`{}`, 99},
	} {
		t.Run(name, func(t *testing.T) {
			id := fmt.Sprintf("test-unreadable-%d", time.Now().UnixNano())
			if _, err := repo.Pool().Exec(ctx, `INSERT INTO wrp_entities (id, sub, country, legal_name, trade_name, status, version, is_psb, is_intermediary, registered_at, updated_at, data, format_version)
				VALUES ($1, '', 'FR', 'Unreadable', '', 'REGISTERED', 1, false, false, now(), now(), $2::jsonb, $3)`, id, row.data, row.format); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = repo.Pool().Exec(context.Background(), "DELETE FROM wrp_entities WHERE id = $1", id) })

			before := UnreadableWRPRows()
			_, _, err := repo.ListWRPs(WRPFilter{})
			if err == nil || !strings.Contains(err.Error(), id) {
				t.Fatalf("ListWRPs = %v, want an error that names the row %q", err, id)
			}
			if UnreadableWRPRows() != before+1 {
				t.Errorf("the unreadable row was not counted: %d -> %d", before, UnreadableWRPRows())
			}
		})
	}
}

// The passes that must go on without the row (start-up, renewals, purges) ask to skip it: the
// listing then holds the readable organisations, the row is logged and counted, and the number of
// rows left out is available to operations until the row is repaired.
func TestPostgresListWRPs_SkipUnreadableLeavesTheRowOut(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	good := fmt.Sprintf("test-readable-%d", time.Now().UnixNano())
	if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: good, Country: "FR", LegalName: "Readable"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM wrp_entities WHERE id = $1", good)
	})
	// Rows left by other tests of the package may be unreadable too: measure them first.
	if _, _, err := repo.ListWRPs(WRPFilter{SkipUnreadable: true}); err != nil {
		t.Fatal(err)
	}
	baseline := UnreadableWRPRowsNow()
	bad := fmt.Sprintf("test-unreadable-%d", time.Now().UnixNano())
	if _, err := repo.Pool().Exec(ctx, `INSERT INTO wrp_entities (id, sub, country, legal_name, trade_name, status, version, is_psb, is_intermediary, registered_at, updated_at, data, format_version)
		VALUES ($1, '', 'FR', 'Unreadable', '', 'REGISTERED', 1, false, false, now(), now(), '{}'::jsonb, 99)`, bad); err != nil {
		t.Fatal(err)
	}
	removed := false
	removeBad := func() {
		if !removed {
			_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM wrp_entities WHERE id = $1", bad)
			removed = true
		}
	}
	t.Cleanup(removeBad)

	// The strict listing fails; the skipping one reads the others.
	if _, _, err := repo.ListWRPs(WRPFilter{}); err == nil {
		t.Fatal("the public listing must keep failing")
	}
	before := UnreadableWRPRows()
	list, _, err := repo.ListWRPs(WRPFilter{SkipUnreadable: true})
	if err != nil {
		t.Fatalf("a pass that skips unreadable rows failed: %v", err)
	}
	found := false
	for _, w := range list {
		if w.Identifier == bad {
			t.Errorf("the unreadable row is in the listing")
		}
		if w.Identifier == good {
			found = true
		}
	}
	if !found {
		t.Errorf("the readable organisation is missing from the listing")
	}
	if UnreadableWRPRows() <= before {
		t.Errorf("the skipped row was not counted")
	}
	if UnreadableWRPRowsNow() != baseline+1 {
		t.Errorf("the number of rows left out by the last pass is %d, want %d", UnreadableWRPRowsNow(), baseline+1)
	}

	// Once the row is repaired (here: removed) the number falls back.
	removeBad()
	if _, _, err := repo.ListWRPs(WRPFilter{SkipUnreadable: true}); err != nil {
		t.Fatal(err)
	}
	if got := UnreadableWRPRowsNow(); got != baseline {
		t.Errorf("after the repair the last pass left out %d rows, want %d", got, baseline)
	}
}

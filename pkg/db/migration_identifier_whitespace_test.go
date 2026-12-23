// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode"

	"eudi-registrar/pkg/model"
)

// goSpaces are the characters that Go's strings.TrimSpace trims (unicode.IsSpace), written as code
// points; the SQL normalisation of a type must trim exactly these.
func goSpaces() []rune {
	var out []rune
	for r := rune(0); r < 0x10000; r++ {
		if unicode.IsSpace(r) {
			out = append(out, r)
		}
	}
	return out
}

// The normalisation of identifiers in SQL (migration 9) agrees with the Go one
// (model.SharedIdentifier): for every printable ASCII character at the start and at the end of a
// value or of a type, and for every character that Go trims as white space, two strings are the
// same identifier in SQL exactly when they are in Go. The letter "v" was once trimmed from the
// ends by an escape string that does not mean what it looks like.
func TestMigration00009_SQLAndGoNormaliseIdentifiersAlike(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}

	var samples []string
	for c := rune(0x20); c < 0x7f; c++ {
		samples = append(samples, string(c)+"x12"+string(c), string(c)+"vx12v", string(c)+"VAT"+string(c), "x12"+string(c))
	}
	for _, c := range goSpaces() {
		samples = append(samples, string(c)+"vat"+string(c), string(c)+"VAT")
	}
	samples = append(samples, "", "v", "V", "vv", "x12", "X12", "vx12v", "VX12V", "vat", "VAT", "at", "AT", "000.000.018", "000000018")

	type forms struct{ value, typ string }
	sql := make([]forms, len(samples))
	for i, s := range samples {
		if err := conn.QueryRowContext(ctx, `SELECT wrp_normalize_identifier_value($1), wrp_normalize_identifier_type($1)`, s).Scan(&sql[i].value, &sql[i].typ); err != nil {
			t.Fatalf("normalising %q: %v", s, err)
		}
	}
	// The organisation identifier is set apart, so that only the declared identifier is compared.
	org := func(orgID, typ, value string) *model.WalletRelyingParty {
		return &model.WalletRelyingParty{OrganizationIdentifier: orgID, Identifiers: []model.Identifier{{Type: typ, Value: value}}}
	}
	mismatches := 0
	for i, a := range samples {
		for j, b := range samples {
			// Values: the type is the same, only the value differs.
			_, goSame := model.SharedIdentifier(org("ORG-1", "LEI", a), org("ORG-2", "LEI", b))
			sqlSame := sql[i].value != "" && sql[i].value == sql[j].value
			if goSame != sqlSame {
				mismatches++
				if mismatches <= 10 {
					t.Errorf("values %q and %q: Go says the same identifier = %t, SQL = %t", a, b, goSame, sqlSame)
				}
			}
			// Types: the value is the same, only the type differs.
			_, goSame = model.SharedIdentifier(org("ORG-1", a, "1"), org("ORG-2", b, "1"))
			sqlSame = sql[i].typ == sql[j].typ
			if goSame != sqlSame {
				mismatches++
				if mismatches <= 10 {
					t.Errorf("types %q and %q: Go says the same type = %t, SQL = %t", a, b, goSame, sqlSame)
				}
			}
		}
	}
	// The case that was wrong, stated plainly.
	for _, tc := range []struct{ in, value, typ string }{{"vx12v", "VX12V", "VX12V"}, {"vat", "VAT", "VAT"}, {" vat\t", "VAT", "VAT"}} {
		var v, ty string
		if err := conn.QueryRowContext(ctx, `SELECT wrp_normalize_identifier_value($1), wrp_normalize_identifier_type($1)`, tc.in).Scan(&v, &ty); err != nil {
			t.Fatal(err)
		}
		if v != tc.value || ty != tc.typ {
			t.Errorf("%q: value %q type %q, want %q and %q", tc.in, v, ty, tc.value, tc.typ)
		}
	}
}

// Migration 9 rebuilds the lookup with the corrected normalisation, and stops with a message when
// two stored organisations are the same identifier under it.
func TestMigration00009_RebuildsTheLookupAndStopsOnNewConflicts(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 8); err != nil {
		t.Fatal(err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	lookup := func(id string) string {
		t.Helper()
		rows, err := conn.QueryContext(ctx, `SELECT id_type || '|' || id_value FROM wrp_identifier_index WHERE entity_id = $1 ORDER BY 1`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, ",")
	}
	// Stored by migration 8 with the letter trimmed.
	insertOrganisation(t, ctx, mustExec, "A", `{"identifiers":[{"type":"vat","value":"vx12v"}]}`)
	if got := lookup("A"); got != "AT|X12" {
		t.Fatalf("before migration 9 the lookup holds %q (the defect), want AT|X12", got)
	}
	// "VX12V" is a different identifier from "vx12v" for migration 8's lookup, and the same one in Go.
	insertOrganisation(t, ctx, mustExec, "B", `{"identifiers":[{"type":"VAT","value":"VX12V"}]}`)

	err = RunMigrations(ctx, conn)
	if err == nil || !strings.Contains(err.Error(), "migration 9") || !strings.Contains(err.Error(), "VAT VX12V") {
		t.Fatalf("expected migration 9 to stop on the conflict that the old normalisation hid, got %v", err)
	}
	if v, _ := GetMigrationVersion(ctx, conn); v != 8 {
		t.Fatalf("schema version %d after a failed migration, want 8", v)
	}

	// Once corrected, the migration runs and the lookup holds the right keys.
	mustExec(`DELETE FROM wrp_entities WHERE id = 'B'`)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if got := lookup("A"); got != "VAT|VX12V" {
		t.Fatalf("after migration 9 the lookup holds %q, want VAT|VX12V", got)
	}
	// "x12" is no longer taken by "vx12v".
	insertOrganisation(t, ctx, mustExec, "C", `{"identifiers":[{"type":"VAT","value":"X12"}]}`)
	if v, _ := GetMigrationVersion(ctx, conn); v != ExpectedMigrationVersion {
		t.Fatalf("schema version %d, want %d", v, ExpectedMigrationVersion)
	}
}

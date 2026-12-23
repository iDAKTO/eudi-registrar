// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// The comparison forms of identifiers are the same in PostgreSQL and in Go for every code point of
// Unicode, not for a sample: the database must not keep a character that Go drops (or the other
// way round), whatever the locale and the C library of the server.
func TestIdentifierForms_SQLAndGoAgreeOnEveryCodePoint(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, query string, forms func(s string) []string) {
		rows, err := conn.QueryContext(ctx, query)
		if err != nil {
			t.Fatalf("%v", err)
		}
		defer rows.Close()
		seen, bad := 0, 0
		for rows.Next() {
			var n int
			got := make([]string, len(forms("x")))
			dest := []any{&n}
			for i := range got {
				dest = append(dest, &got[i])
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
			seen++
			want := forms(string(rune(n)))
			for i := range want {
				if got[i] != want[i] {
					bad++
					if bad <= 10 {
						t.Errorf("U+%04X form %d: PostgreSQL %q, Go %q", n, i, got[i], want[i])
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if seen < 1_100_000 {
			t.Fatalf("only %d code points were compared", seen)
		}
		if bad > 0 {
			t.Errorf("%d differences in all", bad)
		}
	}
	// Surrogates cannot be written in UTF-8, and PostgreSQL has no character 0.
	const codePoints = `FROM generate_series(1, 1114111) AS n WHERE n NOT BETWEEN 55296 AND 57343`

	t.Run("value", func(t *testing.T) {
		check(t, `SELECT n, wrp_normalize_identifier_value('A' || chr(n) || '1'), wrp_normalize_identifier_value(chr(n)) `+codePoints,
			func(s string) []string {
				return []string{model.NormalIdentifierValue("A" + s + "1"), model.NormalIdentifierValue(s)}
			})
	})
	t.Run("type", func(t *testing.T) {
		check(t, `SELECT n, wrp_normalize_identifier_type(chr(n) || 'x' || chr(n)), wrp_normalize_identifier_type(chr(n)), wrp_normalize_identifier_type('a' || chr(n) || 'a') `+codePoints,
			func(s string) []string {
				return []string{model.NormalIdentifierType(s + "x" + s), model.NormalIdentifierType(s), model.NormalIdentifierType("a" + s + "a")}
			})
	})
	t.Run("fold", func(t *testing.T) {
		check(t, `SELECT n, wrp_fold_identifier('Ab' || chr(n) || 'Z'), wrp_fold_identifier(chr(n)) `+codePoints,
			func(s string) []string {
				return []string{model.FoldIdentifier("Ab" + s + "Z"), model.FoldIdentifier(s)}
			})
	})
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

func newPathTestRepo(t *testing.T) (*FileRepository, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data") // the parent holds the data directory and nothing else
	repo, err := NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	return repo, dir
}

// listTree returns every file and directory under root, relative and sorted.
func listTree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// Two identifiers that differ only by ":" and "_" are two organisations, in memory and on disk,
// also after the data is read back from disk.
func TestFileRepository_IdentifiersThatDifferByColonAndUnderscoreDoNotCollide(t *testing.T) {
	repo, dir := newPathTestRepo(t)
	a := &model.WalletRelyingParty{Identifier: "FR-OTHER-1:2", LegalName: "Colon SA", Country: "FR", Status: model.WRPStatusRegistered}
	b := &model.WalletRelyingParty{Identifier: "FR-OTHER-1_2", LegalName: "Underscore SA", Country: "FR", Status: model.WRPStatusRegistered}
	for _, w := range []*model.WalletRelyingParty{a, b} {
		if err := repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}
	}
	// A second version of each, so that the version directories are exercised too.
	a.LegalName, b.LegalName = "Colon SA v2", "Underscore SA v2"
	for _, w := range []*model.WalletRelyingParty{a, b} {
		if err := repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveWRPACCert(a.Identifier, "0a", []byte("cert-colon"), nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveWRPACCert(b.Identifier, "0a", []byte("cert-underscore"), nil); err != nil {
		t.Fatal(err)
	}

	check := func(r *FileRepository, when string) {
		t.Helper()
		ga, err := r.GetWRP("FR-OTHER-1:2")
		if err != nil || ga.LegalName != "Colon SA v2" {
			t.Fatalf("%s: GetWRP(colon) = %+v, %v", when, ga, err)
		}
		gb, err := r.GetWRP("FR-OTHER-1_2")
		if err != nil || gb.LegalName != "Underscore SA v2" {
			t.Fatalf("%s: GetWRP(underscore) = %+v, %v", when, gb, err)
		}
		for id, want := range map[string]string{"FR-OTHER-1:2": "cert-colon", "FR-OTHER-1_2": "cert-underscore"} {
			if got, err := r.GetWRPACCert(id, "0a"); err != nil || string(got) != want {
				t.Fatalf("%s: certificate of %s = %q, %v; want %q", when, id, got, err, want)
			}
		}
		for id, want := range map[string]string{"FR-OTHER-1:2": "Colon SA", "FR-OTHER-1_2": "Underscore SA"} {
			v1, err := r.GetWRPVersion(id, 1)
			if err != nil || v1.LegalName != want {
				t.Fatalf("%s: version 1 of %s = %+v, %v; want %q", when, id, v1, err, want)
			}
		}
	}
	check(repo, "in memory")
	reloaded, err := NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(reloaded, "after reading the files back")
	if _, err := os.Stat(filepath.Join(dir, "wrp", "FR-OTHER-1%3A2.json")); err != nil {
		t.Errorf("the colon identifier is not stored under its escaped name: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wrp", "FR-OTHER-1_2.json")); err != nil {
		t.Errorf("the underscore identifier lost its own name: %v", err)
	}
}

// An identifier made of letters, digits and "-", "_", "." keeps its own name: the seed data and
// the files already on disk stay readable.
func TestFileRepository_PlainIdentifiersKeepTheirFileName(t *testing.T) {
	repo, dir := newPathTestRepo(t)
	if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Seed SA", Country: "FR", Status: model.WRPStatusRegistered}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wrp", "FR-SIREN-000000018.json")); err != nil {
		t.Fatalf("a plain identifier must keep its file name: %v", err)
	}
}

// Files an earlier version wrote under the old name ("_" for ":") are adopted, not lost, and
// not duplicated by the next save.
func TestFileRepository_LegacyFileNamesAreAdopted(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"wrp/FR-LEG_1/versions", "certs/FR-LEG_1/wrpac"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	doc, _ := json.Marshal(&model.WalletRelyingParty{Identifier: "FR-LEG:1", LegalName: "Legacy SA", Country: "FR", Version: 3, Status: model.WRPStatusRegistered})
	for p, content := range map[string]string{
		"wrp/FR-LEG_1.json":            string(doc),
		"wrp/FR-LEG_1/versions/2.json": `{"identifier":"FR-LEG:1","legalName":"Older"}`,
		"certs/FR-LEG_1/wrpac/0b.crt":  "legacy-cert",
		"wrp/FR-OTHER_1.json":          `{"identifier":"FR-OTHER_1","legalName":"Plain with underscore"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repo, err := NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := repo.GetWRP("FR-LEG:1"); err != nil || got.LegalName != "Legacy SA" {
		t.Fatalf("GetWRP of the legacy document: %+v, %v", got, err)
	}
	if got, err := repo.GetWRPACCert("FR-LEG:1", "0b"); err != nil || string(got) != "legacy-cert" {
		t.Fatalf("the legacy certificate is not found: %q, %v", got, err)
	}
	if v, err := repo.GetWRPVersion("FR-LEG:1", 2); err != nil || v.LegalName != "Older" {
		t.Fatalf("the legacy version is not found: %+v, %v", v, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wrp", "FR-LEG_1.json")); err == nil {
		t.Error("the legacy file was left next to the renamed one")
	}
	if got, err := repo.GetWRP("FR-OTHER_1"); err != nil || got.LegalName != "Plain with underscore" {
		t.Fatalf("a plain identifier with an underscore must not be touched: %+v, %v", got, err)
	}
}

// No identifier or serial number can leave the data directory or name a directory: separators,
// "..", empty values and control characters are refused, and nothing is written.
func TestFileRepository_RefusesIdentifiersThatCouldLeaveTheDirectory(t *testing.T) {
	bad := []string{"../evil", "a/b", `a\b`, "..", "a..b", "", ".", "ctl\x00char", "line\nbreak", "/etc/passwd", "x/../../y"}
	for _, id := range bad {
		repo, dir := newPathTestRepo(t)
		before := listTree(t, dir)
		mustRefuse := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, ErrInvalidIdentifier) {
				t.Errorf("%s with %q: err = %v, want ErrInvalidIdentifier", what, id, err)
			}
		}
		mustRefuse("SaveWRP", repo.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: "X", Country: "FR"}))
		mustRefuse("ArchiveWRPVersion", repo.ArchiveWRPVersion(id, 1, &model.WalletRelyingParty{Identifier: id}))
		mustRefuse("SaveRequest", repo.SaveRequest(&model.Request{RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusDraft}))
		mustRefuse("DeleteRequest", repo.DeleteRequest(id))
		mustRefuse("SaveWRPACCert (organisation)", repo.SaveWRPACCert(id, "0a", []byte("c"), []byte("c")))
		mustRefuse("SaveWRPACCert (serial)", repo.SaveWRPACCert("FR-1", id, []byte("c"), []byte("c")))
		mustRefuse("SaveWRPACKeyEnc (serial)", repo.SaveWRPACKeyEnc("FR-1", id, []byte("k")))
		mustRefuse("DeleteWRPACKeyEnc (serial)", repo.DeleteWRPACKeyEnc("FR-1", id))
		mustRefuse("SaveWRPRCJWS (token)", repo.SaveWRPRCJWS("FR-1", id, []byte("a.b.c")))
		mustRefuse("DeleteCertificate", repo.DeleteCertificate("", id))
		mustRefuse("DeleteWRP", repo.DeleteWRP(id))
		mustRefuse("PurgeEntityCascade", repo.PurgeEntityCascade(t.Context(), id))
		if _, err := repo.GetWRPACCert("FR-1", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetWRPACCert with serial %q: %v, want ErrNotFound", id, err)
		}
		if _, err := repo.GetWRPACKeyEnc("FR-1", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetWRPACKeyEnc with serial %q: %v, want ErrNotFound", id, err)
		}
		if _, err := repo.TakeWRPACKeyEnc("FR-1", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("TakeWRPACKeyEnc with serial %q: %v, want ErrNotFound", id, err)
		}
		if _, err := repo.GetWRPRCJWS("FR-1", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetWRPRCJWS with token %q: %v, want ErrNotFound", id, err)
		}
		if _, err := repo.GetWRPVersion(id, 1); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetWRPVersion with %q: %v, want ErrNotFound", id, err)
		}
		if after := listTree(t, dir); strings.Join(after, "|") != strings.Join(before, "|") {
			t.Errorf("a refused identifier %q changed the data directory:\nbefore %v\nafter  %v", id, before, after)
		}
		// Nothing was written next to the data directory either.
		if entries, _ := os.ReadDir(filepath.Dir(dir)); len(entries) != 1 {
			t.Errorf("a refused identifier %q wrote outside the data directory: %v", id, entries)
		}
	}
}

// Identifiers that are valid for the format rules but contain characters that need escaping
// are accepted (":" and spaces are legal in identifiers and in serial numbers of other formats).
func TestFileRepository_EscapedCharactersRoundTrip(t *testing.T) {
	repo, _ := newPathTestRepo(t)
	for _, id := range []string{"A:B", "A B", "A%3AB", "A%B", "100%"} {
		if err := repo.SaveWRPACKeyEnc("FR-1", id, []byte("key-"+id)); err != nil {
			t.Fatalf("SaveWRPACKeyEnc(%q): %v", id, err)
		}
	}
	for _, id := range []string{"A:B", "A B", "A%3AB", "A%B", "100%"} {
		got, err := repo.GetWRPACKeyEnc("FR-1", id)
		if err != nil || string(got) != "key-"+id {
			t.Errorf("GetWRPACKeyEnc(%q) = %q, %v", id, got, err)
		}
	}
}

// Two identifiers that differ only by case would share one file on a file system that ignores
// case: file storage refuses the second.
func TestFileRepository_RefusesIdentifiersThatDifferOnlyByCase(t *testing.T) {
	repo, err := NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := &model.WalletRelyingParty{Identifier: "FR-CASE-ABC", LegalName: "A", Country: "FR", Status: model.WRPStatusRegistered,
		Identifiers: []model.Identifier{{Type: "LEI", Value: "AAAA"}}, OrganizationIdentifier: "LEIXG-AAAA"}
	second := &model.WalletRelyingParty{Identifier: "fr-case-abc", LegalName: "B", Country: "FR", Status: model.WRPStatusRegistered,
		Identifiers: []model.Identifier{{Type: "LEI", Value: "BBBB"}}, OrganizationIdentifier: "LEIXG-BBBB"}
	if err := repo.SaveWRP(first); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveWRP(second); !errors.Is(err, ErrDuplicateOrganisation) {
		t.Fatalf("second save: %v, want ErrDuplicateOrganisation", err)
	}
	if got, err := repo.GetWRP("FR-CASE-ABC"); err != nil || got.LegalName != "A" {
		t.Fatalf("the first organisation must be untouched: %v %v", got, err)
	}
	// Saving the same identifier again is an update, not a collision.
	first.LegalName = "A2"
	if err := repo.SaveWRP(first); err != nil {
		t.Fatalf("update: %v", err)
	}
}

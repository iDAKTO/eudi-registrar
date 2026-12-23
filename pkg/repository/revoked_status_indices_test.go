// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// tokenWithPosition is a registration certificate token that carries only its status position.
func tokenWithPosition(t *testing.T, idx int) []byte {
	t.Helper()
	claim, err := crypto.BuildWRPRCStatusClaim(idx, "https://registrar.example/status/wrprc.jwt", "flat")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"status": claim})
	enc := base64.RawURLEncoding.EncodeToString
	return []byte(enc([]byte(`{"alg":"ES256"}`)) + "." + enc(payload) + "." + enc([]byte("sig")))
}

func revokedIndices(t *testing.T, repo repository.Repository) []int {
	t.Helper()
	got, err := repo.GetRevokedStatusListIndices(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	sort.Ints(got)
	return got
}

// A token that is revoked is reported by the list of revoked positions, whichever instance saved
// it: a revocation is never lost because the token was not saved by this process.
func TestRevokedStatusListIndices_AReportedPositionStaysReported(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			// Names of their own: the PostgreSQL database may be shared with other tests.
			id := fmt.Sprintf("test-status-indices-%d", time.Now().UnixNano())
			token := id + "-wrprc"
			idx := 90000 + int(time.Now().UnixNano()%9000)
			if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: "Acme"}); err != nil {
				t.Fatal(err)
			}
			if err := repo.SaveWRPRCJWS(id, token, tokenWithPosition(t, idx)); err != nil {
				t.Fatal(err)
			}
			if err := repo.RevokeWRPRCToken(context.Background(), token, "test"); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, got := range revokedIndices(t, repo) {
				found = found || got == idx
			}
			if !found {
				t.Fatalf("position %d of the revoked token is not reported", idx)
			}
		})
	}
}

// With the file store, an instance that started after the token was saved (it did not save it) and
// revokes it reports the position, and one that starts after a revocation recorded in the history
// reports it too: the stored certificate history, written with the revocation, says which tokens are
// revoked.
func TestFileRepository_RevokedPositionsComeFromTheStoredHistory(t *testing.T) {
	dir, err := os.MkdirTemp("", "registrar-repo-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	first, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := "FR-SIREN-000000018"
	if err := first.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: "Acme", Certificates: []model.CertificateHistoryEntry{
		{ID: "wrprc-seven", Type: "WRPRC", Status: "VALID"},
		{ID: "wrprc-nine", Type: "WRPRC", Status: "VALID"},
	}}); err != nil {
		t.Fatal(err)
	}
	for tok, idx := range map[string]int{"wrprc-seven": 7, "wrprc-nine": 9} {
		if err := first.SaveWRPRCJWS(id, tok, tokenWithPosition(t, idx)); err != nil {
			t.Fatal(err)
		}
	}

	// A second instance, started after the tokens were saved, revokes one of them.
	second, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.RevokeWRPRCToken(context.Background(), "wrprc-seven", "test"); err != nil {
		t.Fatal(err)
	}
	if got := revokedIndices(t, second); len(got) != 1 || got[0] != 7 {
		t.Fatalf("the instance that revoked the token reports %v, want [7]", got)
	}

	// The revocation is in the history of the organisation, saved with it.
	rec, _ := second.GetWRP(id)
	now := time.Now().UTC()
	c := rec.Clone()
	for i := range c.Certificates {
		if c.Certificates[i].ID == "wrprc-nine" {
			c.Certificates[i].Status, c.Certificates[i].RevokedAt = "REVOKED", &now
		}
	}
	if err := second.SaveWRP(c); err != nil {
		t.Fatal(err)
	}
	// The process restarts: the revocation of the token that was recorded in the history stays.
	third, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := revokedIndices(t, third); len(got) != 1 || got[0] != 9 {
		t.Errorf("after a restart the revoked positions are %v, want [9] (the history says the certificate is revoked)", got)
	}
	if got := revokedIndices(t, second); len(got) != 2 || got[0] != 7 || got[1] != 9 {
		t.Errorf("the instance that revoked one and saved the history of the other: %v, want [7 9]", got)
	}
}

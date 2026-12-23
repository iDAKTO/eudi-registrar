// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func statusListSizeOf(t *testing.T, svc *issuance.Service) int {
	t.Helper()
	_, size, err := crypto.ExtractStatusListFromJWT(svc.GetStatusList())
	if err != nil {
		t.Fatalf("decoding status list: %v", err)
	}
	return size
}

// When the next index does not fit in the list, issuance fails with a clear error and nothing
// is registered: no certificate holds an index that the list cannot represent.
func TestIssuance_FailsWhenTheStatusListIsFull(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	// The list published at start-up has the default size; a smaller setting cannot shrink it.
	for i := 0; i < crypto.DefaultStatusListSize; i++ {
		if _, err := repo.AllocateStatusListIndex(context.Background(), "test"); err != nil {
			t.Fatal(err)
		}
	}
	wrp := regressionWRP("000000109", "Late Organisation", false, "auth.late.example")
	req := regressionRequest(t, repo, "req-late", wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	err := svc.ApplyAcceptedRequest(req, "operator1")
	if !errors.Is(err, issuance.ErrStatusListFull) {
		t.Fatalf("expected ErrStatusListFull, got %v", err)
	}
	if got, gerr := repo.GetWRP(wrp.Identifier); gerr == nil && got != nil && len(got.Certificates) > 0 {
		t.Errorf("certificates were recorded although issuance failed: %+v", got.Certificates)
	}
}

// A published list may grow, never shrink: lowering the setting keeps the size of the list
// already published, so the indices handed out stay valid.
func TestStatusList_GrowsButNeverShrinks(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	grown := 2 * crypto.DefaultStatusListSize
	cfg.WRPRC.StatusListSize = grown
	register(t, svc, repo, "req-first", regressionWRP("000000109", "First", false, "auth.first.example"))
	if got := statusListSizeOf(t, svc); got != grown {
		t.Fatalf("list size %d, want the configured %d", got, grown)
	}

	cfg.WRPRC.StatusListSize = crypto.LegacyStatusListSize
	register(t, svc, repo, "req-second", regressionWRP("000000117", "Second", false, "auth.second.example"))
	if got := statusListSizeOf(t, svc); got != grown {
		t.Fatalf("the list shrank to %d entries", got)
	}
}

// Changes applied without review are limited per organisation; a change an operator accepted is not,
// and does not count towards the limit of the changes that follow.
func TestAutoAppliedChanges_AreLimitedPerOrganisation(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.WRPRC.ReissueBudget = 3

	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp) // one WRPRC issued, by an operator's decision: not counted

	change := func(n int, decidedBy string) error {
		reg, err := repo.GetWRP(wrp.Identifier)
		if err != nil {
			t.Fatal(err)
		}
		prop := *reg
		prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
		prop.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
		prop.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: strings.Repeat("p", n)}}
		req := regressionRequest(t, repo, "req-change-"+strings.Repeat("x", n), prop)
		req.Type = model.ReqTypeUpdateTransparency
		req.Decision = &model.Decision{DecidedBy: decidedBy, Outcome: "ACCEPTED", DecidedAt: time.Now()}
		return svc.ApplyAcceptedRequest(req, decidedBy)
	}

	for n := 1; n <= 3; n++ {
		if err := change(n, "system"); err != nil {
			t.Fatalf("change %d within the budget: %v", n, err)
		}
	}
	if err := change(4, "system"); !errors.Is(err, issuance.ErrReissueBudgetExceeded) {
		t.Fatalf("expected ErrReissueBudgetExceeded beyond the budget, got %v", err)
	}
	if err := change(5, "operator1"); err != nil {
		t.Fatalf("a change decided by an operator must not be limited: %v", err)
	}
	if err := change(6, "operator1"); err != nil {
		t.Fatalf("a change decided by an operator must not be limited: %v", err)
	}
	// What the operator issued does not use up the allowance of the changes applied without review.
	if err := change(7, "system"); !errors.Is(err, issuance.ErrReissueBudgetExceeded) {
		t.Fatalf("the unreviewed allowance of the day is used up, got %v", err)
	}
}

// storedIndex returns the status list index inside a stored WRPRC.
func storedIndex(t *testing.T, repo repository.Repository, wrpID, wrprcID string) int {
	t.Helper()
	raw, err := repo.GetWRPRCJWS(wrpID, wrprcID)
	if err != nil {
		t.Fatalf("GetWRPRCJWS(%s): %v", wrprcID, err)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Status map[string]any `json:"status"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	idx, _, err := crypto.ParseWRPRCStatus(claims.Status)
	if err != nil {
		t.Fatalf("status claim: %v", err)
	}
	return idx
}

// Resume allocates its indices like any issuance: they never collide with another
// organisation's, and the list that is published is built from the stored state.
func TestResume_UsesTheAllocatorAndPublishesTheStoredState(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"
		cfg.Server.PublicURL = "https://registrar.example.test"
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		first := regressionWRP("000000109", "First", false, "auth.first.example")
		register(t, svc, repo, "req-resume-first", first)
		oldIdx := storedIndex(t, repo, first.Identifier, validWRPRCs(t, repo, first.Identifier)[0].ID)

		if err := svc.RevokeAllForWRP(first.Identifier, "suspension", "operator1"); err != nil {
			t.Fatalf("RevokeAllForWRP: %v", err)
		}
		suspended, _ := repo.GetWRP(first.Identifier)
		suspended.Status = model.WRPStatusSuspended
		if err := repo.SaveWRP(suspended); err != nil {
			t.Fatal(err)
		}
		if err := svc.ResumeWRPAndIssueNewCertificates(first.Identifier, "operator1"); err != nil {
			t.Fatalf("Resume: %v", err)
		}
		valid := validWRPRCs(t, repo, first.Identifier)
		if len(valid) != 1 {
			t.Fatalf("expected one valid WRPRC after resume, got %d", len(valid))
		}
		revoked := revokedIndices(t, svc)
		if !revoked[oldIdx] {
			t.Errorf("the WRPRC revoked before the resume (index %d) is not revoked in the published list", oldIdx)
		}

		// An issuance for another organisation afterwards must not reuse an index.
		second := regressionWRP("000000117", "Second", false, "auth.second.example")
		register(t, svc, repo, "req-resume-second", second)
		secondIdx := storedIndex(t, repo, second.Identifier, validWRPRCs(t, repo, second.Identifier)[0].ID)
		idx := storedIndex(t, repo, first.Identifier, valid[0].ID)
		if idx == secondIdx || idx == oldIdx {
			t.Errorf("index %d of the resumed WRPRC collides (old %d, other organisation %d)", idx, oldIdx, secondIdx)
		}
		if revokedIndices(t, svc)[idx] {
			t.Errorf("the new WRPRC (index %d) is revoked in the published list", idx)
		}
	})
}

// Seeding takes its indices from the allocator, so that the counter is ahead of every index in use.
func TestSeed_UsesTheAllocator(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	for _, siren := range []string{"000000109", "000000117"} {
		w := regressionWRP(siren, "Seeded "+siren, false, "auth-"+siren+".example")
		w.Status = model.WRPStatusRegistered
		if err := repo.SaveWRP(&w); err != nil {
			t.Fatal(err)
		}
	}
	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}
	_, a := wrprcOf(t, repo, tempDir, "FR-SIREN-000000109")
	_, b := wrprcOf(t, repo, tempDir, "FR-SIREN-000000117")
	if a == b {
		t.Fatalf("both seeded certificates have index %d", a)
	}
	next, err := repo.AllocateStatusListIndex(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if next <= a || next <= b {
		t.Errorf("the allocator returned %d after indices %d and %d were handed out", next, a, b)
	}
}

// The file repository does not restart its counter at 0 after a restart: it resumes after the
// highest index found in the stored tokens.
func TestFileRepository_IndexCounterSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveWRPRCJWS("FR-SIREN-000000109", "wrprc-a", makeTestWRPRCJWS(41)); err != nil {
		t.Fatal(err)
	}
	restarted, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := restarted.AllocateStatusListIndex(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if idx <= 41 {
		t.Fatalf("allocated index %d after a restart, which is not past the stored index 41", idx)
	}
}

// A published list is signed again when it is older than the refresh threshold, with the same content.
func TestRefreshStatusList_SignsAgainAfterTheThreshold(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	now := time.Now().UTC()
	var mu sync.Mutex
	svc.SetClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })

	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	published := svc.GetStatusList()

	if err := svc.RefreshStatusList(context.Background()); err != nil {
		t.Fatalf("RefreshStatusList: %v", err)
	}
	if got := svc.GetStatusList(); got != published {
		t.Errorf("a recent list must not be signed again")
	}

	mu.Lock()
	now = now.Add(48 * time.Hour)
	mu.Unlock()
	if err := svc.RefreshStatusList(context.Background()); err != nil {
		t.Fatalf("RefreshStatusList: %v", err)
	}
	refreshed := svc.GetStatusList()
	if refreshed == published {
		t.Fatalf("the list was not signed again after the threshold")
	}
	if rec, err := repo.GetStatusList("wrprc"); err != nil || rec.CurrentJWT != refreshed {
		t.Errorf("the refreshed list was not stored: %v", err)
	}
}

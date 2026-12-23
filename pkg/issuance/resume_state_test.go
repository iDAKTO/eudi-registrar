// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"sync"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func setStatus(t *testing.T, repo repository.Repository, id, status string) {
	t.Helper()
	w, err := repo.GetWRP(id)
	if err != nil {
		t.Fatal(err)
	}
	w.Status = status
	if err := repo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
}

// A resumption lifts a suspension and nothing else, whoever calls it: on a cancelled organisation,
// whose cancellation is final, and on a registered one, it issues nothing and changes nothing.
func TestResume_RefusedUnlessTheStoredRecordIsSuspended(t *testing.T) {
	for _, status := range []string{model.WRPStatusCancelled, model.WRPStatusRegistered} {
		t.Run(status, func(t *testing.T) {
			svc, repo, _, _, tempDir := setupTestEnvironment(t)
			defer os.RemoveAll(tempDir)
			wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
			register(t, svc, repo, "req-create", wrp)
			if status == model.WRPStatusCancelled {
				if err := svc.RevokeAllForWRP(wrp.Identifier, "cancellation", "operator1"); err != nil {
					t.Fatal(err)
				}
			}
			setStatus(t, repo, wrp.Identifier, status)
			before, _ := repo.GetWRP(wrp.Identifier)

			err := svc.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1")
			if !errors.Is(err, issuance.ErrWRPNotSuspended) || !errors.Is(err, repository.ErrConflict) {
				t.Fatalf("expected ErrWRPNotSuspended (a conflict), got %v", err)
			}
			after, _ := repo.GetWRP(wrp.Identifier)
			if after.Status != status || len(after.Certificates) != len(before.Certificates) || after.Version != before.Version {
				t.Errorf("the refused resumption changed the record: status %s, %d certificates (was %d), version %d (was %d)",
					after.Status, len(after.Certificates), len(before.Certificates), after.Version, before.Version)
			}
			wantValid := 1
			if status == model.WRPStatusCancelled {
				wantValid = 0
			}
			if n := len(validWRPACs(t, repo, wrp.Identifier)); n != wantValid {
				t.Errorf("want %d valid access certificate(s), got %d", wantValid, n)
			}
		})
	}
}

// Two resumptions at the same moment: the stored record is read again under the issuance lock, so
// one of them resumes and the other is refused. Nothing is issued twice.
func TestResume_TwoAtTheSameMomentIssueOnce(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	other, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := svc.RevokeAllForWRP(wrp.Identifier, "suspension", "operator1"); err != nil {
		t.Fatal(err)
	}
	setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, s := range []*issuance.Service{svc, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1")
		}()
	}
	wg.Wait()
	ok := 0
	for _, e := range errs {
		if e == nil {
			ok++
		} else if !errors.Is(e, repository.ErrConflict) {
			t.Errorf("the second resumption must be a conflict, got %v", e)
		}
	}
	if ok != 1 {
		t.Fatalf("exactly one resumption must succeed, got %d (%v)", ok, errs)
	}
	if n := len(validWRPACs(t, repo, wrp.Identifier)); n != 1 {
		t.Errorf("want one valid access certificate, got %d", n)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 1 {
		t.Errorf("want one valid registration certificate, got %d", n)
	}
}

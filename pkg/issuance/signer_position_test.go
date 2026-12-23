// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// remoteWRPRCIssuer signs everything locally except the registration certificates, which it asks of
// a remote signer that the test controls.
type remoteWRPRCIssuer struct {
	issuance.Issuer
	remote *issuance.RemoteIssuer
}

func (r *remoteWRPRCIssuer) SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, use *model.IntendedUse, idx int, publicURL string, ac *x509.Certificate, interm *model.WalletRelyingParty, id string) (string, error) {
	return r.remote.SignWRPRC(ctx, wrp, service, use, idx, publicURL, ac, interm, id)
}

func orphanRows(t *testing.T, repo repository.Repository, wrpID string) int {
	t.Helper()
	rows, err := repo.ListAudit(repository.AuditFilter{Action: "ORPHAN_CERTIFICATE", TargetID: wrpID})
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

// With a remote signer, a status list position is given back only when it is certain that nothing
// was signed: the request was never sent, or the signer answered with a definite refusal. In every
// ambiguous case (a server error, a timeout) the position stays consumed and the audit row of an
// orphan certificate is written.
func TestRemoteSigner_StatusPositionIsGivenBackOnlyWhenNothingWasSigned(t *testing.T) {
	cases := []struct {
		name     string
		server   func() (url string, stop func())
		released bool
	}{
		{"definite refusal (400)", func() (string, func()) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusBadRequest) }))
			return s.URL, s.Close
		}, true},
		{"nothing listens (connection refused)", func() (string, func()) {
			s := httptest.NewServer(http.NotFoundHandler())
			url := s.URL
			s.Close()
			return url, func() {}
		}, true},
		{"server error (500)", func() (string, func()) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }))
			return s.URL, s.Close
		}, false},
		{"timeout", func() (string, func()) {
			done := make(chan struct{})
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
				}
			}))
			return s.URL, func() { close(done); s.Close() }
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc, repo, _, _, tempDir := setupTestEnvironment(t)
			defer os.RemoveAll(tempDir)
			wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
			register(t, svc, repo, "req-create", wrp)
			before := maxStatusIndex(t, repo, wrp.Identifier)

			url, stop := c.server()
			defer stop()
			local := svc.Issuer()
			svc.SetIssuer(&remoteWRPRCIssuer{Issuer: local, remote: issuance.NewRemoteIssuer(url, 200*time.Millisecond)})
			change := func(w *model.WalletRelyingParty) {
				w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "description"}}
			}
			if err := update(t, svc, repo, "req-failing", wrp.Identifier, model.ReqTypeUpdateIdentity, change); err == nil {
				t.Fatal("expected the signing call to fail")
			}
			svc.SetIssuer(local)
			if err := update(t, svc, repo, "req-ok", wrp.Identifier, model.ReqTypeUpdateIdentity, change); err != nil {
				t.Fatal(err)
			}
			want := before + 1
			if !c.released {
				want = before + 2
			}
			if got := maxStatusIndex(t, repo, wrp.Identifier); got != want {
				t.Errorf("the next certificate got position %d, want %d", got, want)
			}
			wantRows := 0
			if !c.released {
				wantRows = 1
			}
			if got := orphanRows(t, repo, wrp.Identifier); got != wantRows {
				t.Errorf("%d orphan audit row(s), want %d", got, wantRows)
			}
			if !c.released {
				// The consumed position is revoked: a token that was signed and not recorded shows as revoked.
				if revoked := revokedIndices(t, svc); !revoked[before+1] {
					t.Errorf("the position %d that may have been signed must be revoked in the status list: %v", before+1, revoked)
				}
			}
		})
	}
}

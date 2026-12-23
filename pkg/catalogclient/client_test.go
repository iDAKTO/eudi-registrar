// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/catalogclient"
)

func TestClient_GetVersion_And_ETagCache(t *testing.T) {
	var requestCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		if r.URL.Path != "/api/v1/catalog/version" {
			http.NotFound(w, r)
			return
		}

		etag := `"v2026.10.15"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(catalogclient.VersionResponse{
			CatalogVersion: "2026.10.15",
			GeneratedAt:    time.Now().Format(time.RFC3339),
			DoctypesCount:  2,
			Doctypes:       []string{"eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.pseudonym.age_over_18.1"},
		})
	}))
	defer server.Close()

	client, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: server.URL,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	// Call 1: initial fetch, expect HTTP 200, count = 1
	ctx := context.Background()
	v1, err := client.GetVersion(ctx)
	if err != nil {
		t.Fatalf("first GetVersion failed: %v", err)
	}
	if v1.CatalogVersion != "2026.10.15" {
		t.Errorf("expected version 2026.10.15, got %s", v1.CatalogVersion)
	}
	if atomic.LoadInt32(&requestCount) != 1 {
		t.Errorf("expected 1 request, got %d", atomic.LoadInt32(&requestCount))
	}

	// Call 2: second fetch with ETag in cache, expect 304 handled seamlessly, count = 2
	v2, err := client.GetVersion(ctx)
	if err != nil {
		t.Fatalf("second GetVersion failed: %v", err)
	}
	if v2.CatalogVersion != "2026.10.15" {
		t.Errorf("expected version 2026.10.15 from cached response, got %s", v2.CatalogVersion)
	}
	if atomic.LoadInt32(&requestCount) != 2 {
		t.Errorf("expected 2 requests, got %d", atomic.LoadInt32(&requestCount))
	}
}

func TestClient_ListAttestations_And_ETagCache(t *testing.T) {
	var requestCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		if r.URL.Path != "/api/v1/catalog/attestations" {
			http.NotFound(w, r)
			return
		}

		etag := `"list-v1"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(catalogclient.AttestationListResponse{
			CatalogVersion: "2026.10.15",
			Attestations: []catalogclient.AttestationSummary{
				{
					Doctype:              "eu.europa.ec.eudi.pid.1",
					Format:               "dc+sd-jwt",
					ValidityDays:         365,
					MandatoryClaimsCount: 5,
					OptionalClaimsCount:  10,
					TotalClaimsCount:     15,
				},
			},
		})
	}))
	defer server.Close()

	client, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: server.URL,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	list1, err := client.ListAttestations(context.Background())
	if err != nil {
		t.Fatalf("first ListAttestations failed: %v", err)
	}
	if len(list1.Attestations) != 1 {
		t.Fatalf("expected 1 attestation, got %d", len(list1.Attestations))
	}

	list2, err := client.ListAttestations(context.Background())
	if err != nil {
		t.Fatalf("second ListAttestations failed: %v", err)
	}
	if len(list2.Attestations) != 1 {
		t.Fatalf("expected 1 attestation from cache, got %d", len(list2.Attestations))
	}
	if atomic.LoadInt32(&requestCount) != 2 {
		t.Errorf("expected 2 requests sent to server, got %d", atomic.LoadInt32(&requestCount))
	}
}

func TestClient_MissingBaseURL(t *testing.T) {
	_, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: "",
	})
	if err == nil {
		t.Fatal("expected error when BaseURL is empty, got nil")
	}
}

func TestClient_UnavailableError(t *testing.T) {
	// Point to closed/dead port
	client, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: "http://127.0.0.1:59999",
		Timeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx := context.Background()
	_, err = client.Validate(ctx, &catalogclient.ValidateRequest{
		Credentials: []catalogclient.DCQLCredential{
			{
				ID:     "c1",
				Format: "dc+sd-jwt",
				Meta:   catalogclient.DCQLMeta{DoctypeValue: "eu.europa.ec.eudi.pid.1"},
			},
		},
	})

	if err == nil {
		t.Fatal("expected error when catalog is down, got nil")
	}
}

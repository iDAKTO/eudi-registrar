// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/model"
)

var (
	ErrCatalogUnavailable = errors.New("attestation catalogue unreachable")
	// ErrInvalidAnswer is returned when the catalogue answers with something that is out of bounds
	// or does not match the question: it is not stored.
	ErrInvalidAnswer = errors.New("the attestation catalogue answered with an invalid answer")
	// ErrInvalidDoctype is returned for a doctype that does not match doctypePattern.
	ErrInvalidDoctype = errors.New("invalid doctype")
)

const (
	// maxResponseBytes bounds the body read from the catalogue.
	maxResponseBytes = 4 << 20
	// maxErrorBodyBytes bounds the part of an error body kept in an error message.
	maxErrorBodyBytes = 512
	// maxCacheEntries bounds the ETag/response cache.
	maxCacheEntries = 256
	maxDoctypeLen   = 128
)

// doctypePattern accepts letters, digits and . _ - : + only.
var doctypePattern = regexp.MustCompile(`^[A-Za-z0-9._:+-]+$`)

// validDoctype reports whether a doctype can be put in a URL path element.
func validDoctype(doctype string) bool {
	return len(doctype) >= 1 && len(doctype) <= maxDoctypeLen &&
		doctype != "." && doctype != ".." && doctypePattern.MatchString(doctype)
}

// Config holds client settings.
type Config struct {
	BaseURL string
	Timeout time.Duration
}

// Client is a pure HTTP client for the attestations catalog API.
type Client struct {
	baseURL    string
	httpClient *http.Client
	mu         sync.RWMutex
	etags      map[string]string // url -> etag
	cache      map[string][]byte // url -> body
	order      []string          // cached URLs, oldest first
}

// NewClient creates an initialized catalog client.
// Returns an error if BaseURL is not provided (mandatory).
func NewClient(cfg Config) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return nil, errors.New("catalog base URL is required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: timeout,
			// The catalogue is a configured address and is not expected to redirect: following
			// a redirect would send the registrar to an address nobody configured.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("catalogue client: the catalogue answered with an HTTP redirect, which is refused")
			},
		},
		etags: make(map[string]string),
		cache: make(map[string][]byte),
	}, nil
}

// ValidateRequest represents the DCQL payload sent to /api/v1/catalog/validate.
type ValidateRequest struct {
	Credentials []DCQLCredential `json:"credentials"`
}

type DCQLCredential = model.DCQLCredential
type DCQLMeta = model.DCQLMeta
type DCQLClaim = model.DCQLClaim

// ValidateResponse represents the result from /api/v1/catalog/validate.
type ValidateResponse struct {
	CatalogVersion string                `json:"catalog_version"`
	Valid          bool                  `json:"valid"`
	Credentials    []ValidatedCredential `json:"credentials"`
}

type ValidatedCredential struct {
	ID            string           `json:"id"`
	Doctype       string           `json:"doctype"`
	KnownDoctype  bool             `json:"known_doctype"`
	FormatMatches bool             `json:"format_matches"`
	Claims        []ValidatedClaim `json:"claims"`
}

type ValidatedClaim struct {
	Path   []any  `json:"path"`
	Status string `json:"status"`
}

// VersionResponse represents the version endpoint response.
type VersionResponse struct {
	CatalogVersion string   `json:"catalog_version"`
	GeneratedAt    string   `json:"generated_at"`
	DoctypesCount  int      `json:"doctypes_count"`
	Doctypes       []string `json:"doctypes"`
}

type AttestationLabel struct {
	FR string `json:"fr"`
	EN string `json:"en"`
}

// AttestationSummary represents an entry from /api/v1/catalog/attestations.
type AttestationSummary struct {
	Doctype              string            `json:"doctype"`
	Format               string            `json:"format"`
	Type                 string            `json:"type,omitempty"`
	Label                *AttestationLabel `json:"label,omitempty"`
	ValidityDays         int               `json:"validity_days"`
	MandatoryClaimsCount int               `json:"mandatory_claims_count"`
	OptionalClaimsCount  int               `json:"optional_claims_count"`
	TotalClaimsCount     int               `json:"total_claims_count"`
}

type AttestationListResponse struct {
	CatalogVersion string               `json:"catalog_version"`
	Attestations   []AttestationSummary `json:"attestations"`
}

type CatalogChildClaim struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Mandatory bool   `json:"mandatory"`
}

type CatalogClaim struct {
	Namespace string              `json:"namespace"`
	Element   string              `json:"element"`
	Path      any                 `json:"path"`
	Type      string              `json:"type"`
	Mandatory bool                `json:"mandatory"`
	Children  []CatalogChildClaim `json:"children"`
}

type ClaimsResponse struct {
	CatalogVersion string         `json:"catalog_version"`
	Doctype        string         `json:"doctype"`
	Claims         []CatalogClaim `json:"claims"`
}

// Validate calls POST /api/v1/catalog/validate without degraded fallback.
func (c *Client) Validate(ctx context.Context, req *ValidateRequest) (*ValidateResponse, error) {
	endpoint := fmt.Sprintf("%s/api/v1/catalog/validate", c.baseURL)

	payloadBytes, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("serialise DCQL request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, fmt.Errorf("create catalogue HTTP request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("%w: HTTP status %d: %q", ErrCatalogUnavailable, resp.StatusCode, string(body))
	}

	var res ValidateResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&res); err != nil {
		return nil, fmt.Errorf("decode catalogue validation response: %w", err)
	}

	if err := CheckValidateResponse(req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// GetVersion retrieves catalog version with ETag cache.
func (c *Client) GetVersion(ctx context.Context) (*VersionResponse, error) {
	body, err := c.doGetWithETag(ctx, fmt.Sprintf("%s/api/v1/catalog/version", c.baseURL))
	if err != nil {
		return nil, err
	}

	var ver VersionResponse
	if err := json.Unmarshal(body, &ver); err != nil {
		return nil, fmt.Errorf("decode catalogue version: %w", err)
	}
	if err := CheckVersionResponse(&ver); err != nil {
		return nil, err
	}
	return &ver, nil
}

// ListAttestations retrieves list of attestations with ETag cache.
func (c *Client) ListAttestations(ctx context.Context) (*AttestationListResponse, error) {
	body, err := c.doGetWithETag(ctx, fmt.Sprintf("%s/api/v1/catalog/attestations", c.baseURL))
	if err != nil {
		return nil, err
	}

	var list AttestationListResponse
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("decode attestation list: %w", err)
	}
	if err := CheckAttestationList(&list); err != nil {
		return nil, err
	}
	return &list, nil
}

// GetAttestationClaims retrieves the claims for a given doctype.
func (c *Client) GetAttestationClaims(ctx context.Context, doctype string) (*ClaimsResponse, error) {
	if !validDoctype(doctype) {
		return nil, ErrInvalidDoctype
	}
	body, err := c.doGetWithETag(ctx, fmt.Sprintf("%s/api/v1/catalog/attestations/%s/claims", c.baseURL, url.PathEscape(doctype)))
	if err != nil {
		return nil, err
	}

	var res ClaimsResponse
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("decode catalogue claims: %w", err)
	}
	if !validCatalogVersion(res.CatalogVersion) {
		return nil, fmt.Errorf("%w: the catalogue version is not acceptable", ErrInvalidAnswer)
	}
	return &res, nil
}

func (c *Client) doGetWithETag(ctx context.Context, endpoint string) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GET request: %w", err)
	}
	httpReq.Header.Set("Accept", "application/json")

	c.mu.RLock()
	cachedETag := c.etags[endpoint]
	cachedBody := c.cache[endpoint]
	c.mu.RUnlock()

	if cachedETag != "" {
		httpReq.Header.Set("If-None-Match", cachedETag)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && len(cachedBody) > 0 {
		return cachedBody, nil
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("%w: HTTP status %d: %q", ErrCatalogUnavailable, resp.StatusCode, string(body))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read catalogue response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("catalogue response larger than %d bytes", maxResponseBytes)
	}

	if etag := resp.Header.Get("ETag"); etag != "" {
		c.store(endpoint, etag, data)
	}

	return data, nil
}

// store caches a response, dropping the oldest entries beyond maxCacheEntries.
func (c *Client) store(endpoint, etag string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.etags[endpoint]; !ok {
		c.order = append(c.order, endpoint)
	}
	c.etags[endpoint] = etag
	c.cache[endpoint] = data
	for len(c.order) > maxCacheEntries {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.etags, oldest)
		delete(c.cache, oldest)
	}
}

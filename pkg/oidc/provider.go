// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/config"

	"github.com/go-jose/go-jose/v4"
)

var (
	ErrTokenExpired     = errors.New("id_token expired")
	ErrTokenFuture      = errors.New("id_token issued in the future")
	ErrIssuerMismatch   = errors.New("issuer mismatch")
	ErrAudienceMismatch = errors.New("audience mismatch (expected client_id missing)")
	ErrNonceMismatch    = errors.New("nonce mismatch")
	ErrInvalidSignature = errors.New("invalid ID token signature")
	ErrKeyNotFound      = errors.New("public key not found in the provider's JWKS")
	ErrEmailNotVerified = errors.New("the e-mail address has not been verified by the identity provider")
	ErrDomainNotAllowed = errors.New("user domain not allowed")
	ErrTenantMismatch   = errors.New("tenant ID does not match the configured Microsoft Entra ID tenant")
	ErrUnsupportedAlg   = errors.New("signature algorithm not allowed (only RS256 and ES256 are accepted)")
	ErrSubjectInvalid   = errors.New("the ID token has no usable subject (sub)")
	ErrResponseTooLarge = errors.New("response of the identity provider is too large")
)

// Bounds on what is read from an identity provider: a discovery document, a key set and a token
// response are a few kilobytes; a body past the bound is refused, not read to the end.
const (
	maxProviderResponseBytes = 1 << 20 // discovery document, JWKS, token endpoint response
	maxProviderErrorBytes    = 2 << 10 // body quoted in an error message
	maxSubjectLen            = 255     // OpenID Connect Core 1.0 §2: sub is at most 255 ASCII characters
)

// readLimited reads a response body of at most limit bytes.
func readLimited(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}

// errorSnippet returns the beginning of an error response body, for an error message.
func errorSnippet(body io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(body, maxProviderErrorBytes))
	return string(data)
}

// Allowed signing algorithms: strictly asymmetric public-key algorithms (no none, no HS256)
var allowedSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.PS256,
	jose.PS384,
	jose.PS512,
}

// Provider manages interaction with an external OpenID Connect identity provider.
type Provider struct {
	id         string
	cfg        *config.OIDCProviderConfig
	httpClient *http.Client

	mu           sync.RWMutex
	discovery    *DiscoveryDoc
	discoveryExp time.Time
	jwks         *jose.JSONWebKeySet
	jwksExp      time.Time
}

// noRedirectClient returns the client to use for the requests to an identity provider: the given
// one (a default one when nil), with HTTP redirects refused unless the caller set its own policy.
// The discovery, key set and token endpoints are configured addresses; none of them is expected
// to redirect, and following a redirect would let a compromised or misconfigured endpoint send
// the registrar to another address (and the authorisation code and client secret with it).
func noRedirectClient(client *http.Client) *http.Client {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if client.CheckRedirect != nil {
		return client
	}
	cp := *client
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("oidc: the identity provider answered with an HTTP redirect, which is refused")
	}
	return &cp
}

// NewProvider creates a new OIDC Provider instance.
func NewProvider(id string, cfg *config.OIDCProviderConfig, client *http.Client) *Provider {
	client = noRedirectClient(client)
	return &Provider{
		id:         id,
		cfg:        cfg,
		httpClient: client,
	}
}

// ID returns the provider identifier.
func (p *Provider) ID() string {
	return p.id
}

// Config returns the provider configuration.
func (p *Provider) Config() *config.OIDCProviderConfig {
	return p.cfg
}

// GetDiscovery returns cached discovery doc or fetches it.
func (p *Provider) GetDiscovery(ctx context.Context) (*DiscoveryDoc, error) {
	p.mu.RLock()
	if p.discovery != nil && time.Now().Before(p.discoveryExp) {
		doc := p.discovery
		p.mu.RUnlock()
		return doc, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	// Double check
	if p.discovery != nil && time.Now().Before(p.discoveryExp) {
		return p.discovery, nil
	}

	discoURL := strings.TrimRight(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating discovery request for %s: %w", p.id, err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discovery request %s (%s): %w", p.id, discoURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery request %s (%s) code %d: %s", p.id, discoURL, resp.StatusCode, errorSnippet(resp.Body))
	}

	raw, err := readLimited(resp.Body, maxProviderResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("reading discovery %s: %w", p.id, err)
	}
	var doc DiscoveryDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decoding discovery %s: %w", p.id, err)
	}
	// The document must describe the issuer it was fetched for (OpenID Connect Discovery 1.0 §4.3).
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(p.cfg.Issuer, "/") {
		return nil, fmt.Errorf("%w: discovery document of %s names issuer %q, configured issuer is %q", ErrIssuerMismatch, p.id, doc.Issuer, p.cfg.Issuer)
	}

	p.discovery = &doc
	p.discoveryExp = time.Now().Add(1 * time.Hour)
	return &doc, nil
}

// GetJWKS returns the cached JWKS or fetches it.
func (p *Provider) GetJWKS(ctx context.Context, forceReload bool) (*jose.JSONWebKeySet, error) {
	p.mu.RLock()
	if !forceReload && p.jwks != nil && time.Now().Before(p.jwksExp) {
		jwks := p.jwks
		p.mu.RUnlock()
		return jwks, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	if !forceReload && p.jwks != nil && time.Now().Before(p.jwksExp) {
		return p.jwks, nil
	}

	var jwksURI string
	if p.discovery != nil && p.discovery.JWKSURI != "" {
		jwksURI = p.discovery.JWKSURI
	} else {
		p.mu.Unlock()
		doc, err := p.GetDiscovery(ctx)
		p.mu.Lock()
		if err != nil {
			return nil, err
		}
		jwksURI = doc.JWKSURI
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("creating JWKS request for %s: %w", p.id, err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("JWKS request %s (%s): %w", p.id, jwksURI, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS request %s (%s) code %d: %s", p.id, jwksURI, resp.StatusCode, errorSnippet(resp.Body))
	}

	raw, err := readLimited(resp.Body, maxProviderResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("reading JWKS %s: %w", p.id, err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("decoding JWKS %s: %w", p.id, err)
	}

	p.jwks = &set
	p.jwksExp = time.Now().Add(1 * time.Hour)
	return &set, nil
}

// BuildAuthURL constructs the authorization redirect URL with PKCE parameters.
func (p *Provider) BuildAuthURL(ctx context.Context, state, nonce, codeChallenge string) (string, error) {
	disco, err := p.GetDiscovery(ctx)
	if err != nil {
		return "", err
	}

	authEndpoint := disco.AuthorizationEndpoint
	parsed, err := url.Parse(authEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid authorisation URL (%s): %w", authEndpoint, err)
	}

	q := parsed.Query()
	q.Set("client_id", p.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile email")
	q.Set("redirect_uri", p.cfg.RedirectURI)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// ExchangeCode performs the authorization code exchange at the token endpoint.
func (p *Provider) ExchangeCode(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	disco, err := p.GetDiscovery(ctx)
	if err != nil {
		return nil, err
	}

	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("redirect_uri", p.cfg.RedirectURI)
	data.Set("client_id", p.cfg.ClientID)
	data.Set("code_verifier", codeVerifier)
	if p.cfg.ClientSecret != "" {
		data.Set("client_secret", p.cfg.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disco.TokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("creating token exchange request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("appel token endpoint (%s): %w", disco.TokenEndpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint failure (code %d): %s", resp.StatusCode, errorSnippet(resp.Body))
	}

	bodyBytes, err := readLimited(resp.Body, maxProviderResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("reading token endpoint response: %w", err)
	}

	var tokResp TokenResponse
	if err := json.Unmarshal(bodyBytes, &tokResp); err != nil {
		return nil, fmt.Errorf("decoding token endpoint response: %w", err)
	}

	if tokResp.IDToken == "" {
		return nil, errors.New("no id_token returned by the token endpoint")
	}

	return &tokResp, nil
}

// VerifyIDToken strictly validates an ID Token according to OpenID Connect Core 1.0 §3.1.3.7.
func (p *Provider) VerifyIDToken(ctx context.Context, rawToken string, expectedNonce string) (*IDTokenClaims, error) {
	// Parse JWS signature with allowed asymmetric algorithms
	parsedJWS, err := jose.ParseSigned(rawToken, allowedSignatureAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedAlg, err)
	}

	// 1. Signature Verification via JWKS
	jwks, err := p.GetJWKS(ctx, false)
	if err != nil {
		return nil, err
	}

	var verifiedPayload []byte
	var sigErr error

	// Try with cached JWKS
	for _, sig := range parsedJWS.Signatures {
		keys := jwks.Key(sig.Header.KeyID)
		if len(keys) == 0 && sig.Header.KeyID == "" && len(jwks.Keys) == 1 {
			// Single key in JWKS without kid matching
			keys = jwks.Keys
		}
		for _, k := range keys {
			if payload, err := parsedJWS.Verify(k); err == nil {
				verifiedPayload = payload
				sigErr = nil
				break
			} else {
				sigErr = err
			}
		}
		if verifiedPayload != nil {
			break
		}
	}

	// If verification failed and key might have rotated, force reload JWKS once
	if verifiedPayload == nil {
		jwks, err = p.GetJWKS(ctx, true)
		if err == nil {
			for _, sig := range parsedJWS.Signatures {
				keys := jwks.Key(sig.Header.KeyID)
				if len(keys) == 0 && sig.Header.KeyID == "" && len(jwks.Keys) == 1 {
					keys = jwks.Keys
				}
				for _, k := range keys {
					if payload, err := parsedJWS.Verify(k); err == nil {
						verifiedPayload = payload
						sigErr = nil
						break
					} else {
						sigErr = err
					}
				}
				if verifiedPayload != nil {
					break
				}
			}
		}
	}

	if verifiedPayload == nil {
		if sigErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, sigErr)
		}
		return nil, ErrKeyNotFound
	}

	// 2. Decode Claims
	var claims IDTokenClaims
	if err := json.Unmarshal(verifiedPayload, &claims); err != nil {
		return nil, fmt.Errorf("decoding ID token claims: %w", err)
	}

	// 3. OpenID Connect Core 1.0 §3.1.3.7 Validations
	now := time.Now().Unix()

	// 3.1 Issuer validation
	normTokenIss := strings.TrimRight(claims.Issuer, "/")
	normExpectedIss := strings.TrimRight(p.cfg.Issuer, "/")
	if normTokenIss != normExpectedIss {
		return nil, fmt.Errorf("%w: expected %q, got %q", ErrIssuerMismatch, normExpectedIss, normTokenIss)
	}

	// 3.2 Audience validation. With several audiences the token must name its authorised party,
	// and an authorised party that is present must be this client (Core §3.1.3.7, steps 3 to 5).
	if !claims.HasAudience(p.cfg.ClientID) {
		return nil, fmt.Errorf("%w: expected client_id %q not present in %v", ErrAudienceMismatch, p.cfg.ClientID, claims.Audiences())
	}
	if len(claims.Audiences()) > 1 && claims.AuthorizedParty == "" {
		return nil, fmt.Errorf("%w: several audiences and no azp claim", ErrAudienceMismatch)
	}
	if claims.AuthorizedParty != "" && claims.AuthorizedParty != p.cfg.ClientID {
		return nil, fmt.Errorf("%w: azp %q does not match client_id %q", ErrAudienceMismatch, claims.AuthorizedParty, p.cfg.ClientID)
	}

	// 3.2b The subject identifies the account at the provider: it must exist and be bounded.
	if strings.TrimSpace(claims.Subject) == "" || len(claims.Subject) > maxSubjectLen {
		return nil, ErrSubjectInvalid
	}

	// 3.3 Expiration validation
	if claims.Expiration <= now {
		return nil, fmt.Errorf("%w: exp=%d, now=%d", ErrTokenExpired, claims.Expiration, now)
	}

	// 3.4 Clock skew tolerance (60s max)
	if claims.IssuedAt > now+60 {
		return nil, fmt.Errorf("%w: iat=%d, now=%d", ErrTokenFuture, claims.IssuedAt, now)
	}

	// 3.5 Nonce validation
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, fmt.Errorf("%w: expected %q, got %q", ErrNonceMismatch, expectedNonce, claims.Nonce)
	}

	// 4. Provider-specific security validations
	switch p.id {
	case ProviderEntraID:
		// Strict single-tenant validation
		if p.cfg.TenantID != "" && claims.TenantID != p.cfg.TenantID {
			return nil, fmt.Errorf("%w: expected %q, got %q", ErrTenantMismatch, p.cfg.TenantID, claims.TenantID)
		}
		// The domain is checked on the very address later used to find and link the account.
		userDomain := extractDomain(claims.EntraAddress())
		if len(p.cfg.AllowedDomains) > 0 && !containsString(p.cfg.AllowedDomains, userDomain) {
			return nil, fmt.Errorf("%w: domain %q is not in the allowed list %v", ErrDomainNotAllowed, userDomain, p.cfg.AllowedDomains)
		}

	case ProviderKeycloak:
		// Require email_verified to be explicitly true
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			return nil, ErrEmailNotVerified
		}

	case ProviderGoogle:
		// Require email_verified to be explicitly true
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			return nil, ErrEmailNotVerified
		}
		// Check Hosted Domain (hd) whitelist if configured
		if len(p.cfg.AllowedHd) > 0 {
			if claims.HD == "" || !containsString(p.cfg.AllowedHd, claims.HD) {
				return nil, fmt.Errorf("%w: google hd %q is not in the allowed list %v", ErrDomainNotAllowed, claims.HD, p.cfg.AllowedHd)
			}
		}

	default:
		// No specific rule for this provider id: do not skip the checks.
		if claims.EmailVerified == nil || !*claims.EmailVerified {
			return nil, ErrEmailNotVerified
		}
	}

	return &claims, nil
}

// GeneratePKCE creates a cryptographic code_verifier and S256 code_challenge.
func GeneratePKCE() (verifier string, challenge string, err error) {
	randomBytes, err := generateRandomBytes(32)
	if err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(randomBytes)
	h := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(h[:])
	return verifier, challenge, nil
}

func extractDomain(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) == 2 {
		return strings.ToLower(strings.TrimSpace(parts[1]))
	}
	return ""
}

func containsString(slice []string, val string) bool {
	val = strings.ToLower(strings.TrimSpace(val))
	for _, item := range slice {
		if strings.ToLower(strings.TrimSpace(item)) == val {
			return true
		}
	}
	return false
}

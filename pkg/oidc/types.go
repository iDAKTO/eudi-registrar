// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"strings"
	"time"
)

// Supported OIDC Providers
const (
	ProviderEntraID  = "entraid"
	ProviderKeycloak = "keycloak"
	ProviderGoogle   = "google"
)

// Session cookie names
const (
	SessionCookieName = "eudi_registrar_session"
	FlowCookiePrefix  = "oidc_flow_"
)

// DiscoveryDoc represents the OpenID Connect discovery document (/.well-known/openid-configuration).
type DiscoveryDoc struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	JWKSURI                          string   `json:"jwks_uri"`
	EndSessionEndpoint               string   `json:"end_session_endpoint,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

// TokenResponse represents the JSON response from the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token"`
}

// IDTokenClaims holds standard and custom claims from verified OIDC ID Tokens.
type IDTokenClaims struct {
	// Standard Claims (OIDC Core 1.0)
	Issuer            string `json:"iss"`
	Subject           string `json:"sub"`
	Audience          any    `json:"aud"` // string or []string
	Expiration        int64  `json:"exp"`
	IssuedAt          int64  `json:"iat"`
	Nonce             string `json:"nonce,omitempty"`
	AuthorizedParty   string `json:"azp,omitempty"`
	Email             string `json:"email,omitempty"`
	EmailVerified     *bool  `json:"email_verified,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Name              string `json:"name,omitempty"`

	// Provider-specific claims
	TenantID string `json:"tid,omitempty"` // Microsoft Entra ID
	HD       string `json:"hd,omitempty"`  // Google Hosted Domain
}

// EntraAddress returns the single claim used for Entra ID, both for the allowed-domain check and for
// finding and linking the account: preferred_username (the UPN). The email claim is never used:
// Entra does not verify it, and a tenant user can set it to an address of someone else.
func (c *IDTokenClaims) EntraAddress() string {
	return strings.TrimSpace(c.PreferredUsername)
}

// Audiences returns the audience claims as a slice of strings.
func (c *IDTokenClaims) Audiences() []string {
	switch v := c.Audience.(type) {
	case string:
		return []string{v}
	case []any:
		res := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				res = append(res, s)
			}
		}
		return res
	case []string:
		return v
	default:
		return nil
	}
}

// HasAudience checks if target audience is present.
func (c *IDTokenClaims) HasAudience(target string) bool {
	for _, aud := range c.Audiences() {
		if aud == target {
			return true
		}
	}
	return false
}

// FlowState holds the transient PKCE and state parameters during an authorization flow.
type FlowState struct {
	ProviderID   string    `json:"providerId"`
	State        string    `json:"state"`
	Nonce        string    `json:"nonce"`
	CodeVerifier string    `json:"codeVerifier"`
	TargetURL    string    `json:"targetUrl,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

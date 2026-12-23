// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// JWK represents a public key in JSON Web Key format (RFC 7517).
type JWK struct {
	Kty string   `json:"kty"`
	Crv string   `json:"crv"`
	X   string   `json:"x"`
	Y   string   `json:"y"`
	Use string   `json:"use"`
	Alg string   `json:"alg"`
	Kid string   `json:"kid"`
	X5c []string `json:"x5c,omitempty"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWSHeader represents the protected header of a TS5 JWS response.
type JWSHeader struct {
	Alg string   `json:"alg"`           // "ES256"
	Typ string   `json:"typ"`           // "JWT" (RFC 7515 §4.1.9)
	Kid string   `json:"kid"`           // Key ID
	X5c []string `json:"x5c"`           // Certificate chain in base64 DER
	JKU string   `json:"jku,omitempty"` // URL to JWKS (RFC 7515 §4.1.2)
}

// ResponseLifetime is the default time a signed response is valid after its issue time (claim
// exp). The TS5 specification does not fix a lifetime (it requires a JWS; its payload schemas
// require iss, iat and data and do not forbid other claims), so it is a setting
// (REGISTRAR_RESPONSE_LIFETIME, in seconds).
const ResponseLifetime = time.Hour

// CheckResponseLifetime is the default lifetime of the answer of the intended-use check
// (REGISTRAR_CHECK_RESPONSE_LIFETIME, in seconds). It is shorter than ResponseLifetime: a
// positive answer must not outlive a suspension of the organisation by long.
const CheckResponseLifetime = 5 * time.Minute

// ResponsePayload wraps the TS5 API response structure.
type ResponsePayload struct {
	Iss        string          `json:"iss"`
	Iat        int64           `json:"iat"`
	Exp        int64           `json:"exp"` // iat + the lifetime of the response: a response is a statement about a moment
	Data       any             `json:"data"`
	Pagination *PaginationMeta `json:"pagination,omitempty"`
}

// PaginationMeta provides cursor pagination metadata conforming to TS5 openapi.yml.
type PaginationMeta struct {
	NextCursor  string `json:"next_cursor,omitempty"`
	HasNextPage bool   `json:"has_next_page"`
	Total       int    `json:"total,omitempty"`
}

// Signer signs public API responses using the National Register API private key.
type Signer struct {
	cert       *x509.Certificate
	privateKey *ecdsa.PrivateKey
	chain      []*x509.Certificate
	kid        string
	publicURL  string
	jwksURL    string
	x5cB64     []string
	// lifetime and checkLifetime are the validity of the signed responses (claim exp): the list
	// and the records, and the answer of the intended-use check.
	lifetime      time.Duration
	checkLifetime time.Duration
}

// SetLifetimes sets the validity of the signed responses: the list and the records, and the
// answer of the intended-use check. A value that is not positive keeps the default.
func (s *Signer) SetLifetimes(general, check time.Duration) {
	if general > 0 {
		s.lifetime = general
	}
	if check > 0 {
		s.checkLifetime = check
	}
}

// NewSigner creates a new Signer for the Register API.
func NewSigner(cert *x509.Certificate, key *ecdsa.PrivateKey, chain []*x509.Certificate, publicURL string) (*Signer, error) {
	if cert == nil || key == nil {
		return nil, errors.New("certificate and private key must not be nil")
	}
	// The responses are signed with ES256 (ECDSA on P-256, a 64-byte signature) and the JWKS
	// announces that curve: another curve would produce signatures nobody can verify.
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("the API signing key must be an ECDSA P-256 key (ES256), got %s", key.Curve.Params().Name)
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the API signing certificate must carry the ECDSA P-256 public key of the signing key")
	}

	h := sha256.Sum256(cert.Raw)
	kid := fmt.Sprintf("%x", h[:16])

	var fullChain []*x509.Certificate
	fullChain = append(fullChain, cert)
	for _, c := range chain {
		if !c.Equal(cert) {
			fullChain = append(fullChain, c)
		}
	}

	x5cB64 := make([]string, len(fullChain))
	for i, c := range fullChain {
		x5cB64[i] = base64.StdEncoding.EncodeToString(c.Raw)
	}

	jwksURL := strings.TrimRight(publicURL, "/") + "/.well-known/jwks.json"

	return &Signer{
		cert:       cert,
		privateKey: key,
		chain:      fullChain,
		kid:        kid,
		publicURL:  publicURL,
		jwksURL:    jwksURL,
		x5cB64:     x5cB64,

		lifetime:      ResponseLifetime,
		checkLifetime: CheckResponseLifetime,
	}, nil
}

// KeyID returns the signer's key identifier.
func (s *Signer) KeyID() string {
	return s.kid
}

// JwksURL returns the JWKS URL.
func (s *Signer) JwksURL() string {
	return s.jwksURL
}

// SignResponse marshals and signs data into an ES256 JWS string (typ: JWT).
func (s *Signer) SignResponse(data any, pagination *PaginationMeta) (string, error) {
	return s.sign(data, pagination, s.lifetime)
}

// SignCheckResponse signs the answer of the intended-use check, which is valid for a shorter time.
func (s *Signer) SignCheckResponse(data any) (string, error) {
	return s.sign(data, nil, s.checkLifetime)
}

func (s *Signer) sign(data any, pagination *PaginationMeta, lifetime time.Duration) (string, error) {
	now := time.Now().UTC()
	payload := ResponsePayload{
		Iss:        s.publicURL,
		Iat:        now.Unix(),
		Exp:        now.Add(lifetime).Unix(),
		Data:       data,
		Pagination: pagination,
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshalling response payload: %w", err)
	}

	header := JWSHeader{
		Alg: "ES256",
		Typ: "JWT",
		Kid: s.kid,
		X5c: s.x5cB64,
		JKU: s.jwksURL,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshalling JWS header: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64

	hash := sha256.Sum256([]byte(signingInput))
	r, sBig, err := ecdsa.Sign(rand.Reader, s.privateKey, hash[:])
	if err != nil {
		return "", fmt.Errorf("signing with ECDSA: %w", err)
	}

	// Format signature as 64 bytes (IEEE P1363 for ES256)
	rBytes := r.Bytes()
	sBytes := sBig.Bytes()
	sigBytes := make([]byte, 64)
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	sigB64 := base64.RawURLEncoding.EncodeToString(sigBytes)
	return signingInput + "." + sigB64, nil
}

// GetJWKS generates the JWKS representation of the signer's public key.
func (s *Signer) GetJWKS() JWKS {
	pub := &s.privateKey.PublicKey
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()

	// Pad to 32 bytes if needed
	xPadded := make([]byte, 32)
	yPadded := make([]byte, 32)
	copy(xPadded[32-len(xBytes):], xBytes)
	copy(yPadded[32-len(yBytes):], yBytes)

	return JWKS{
		Keys: []JWK{
			{
				Kty: "EC",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(xPadded),
				Y:   base64.RawURLEncoding.EncodeToString(yPadded),
				Use: "sig",
				Alg: "ES256",
				Kid: s.kid,
				X5c: s.x5cB64,
			},
		},
	}
}

// ParsedJWS holds the components of a decoded and verified JWS.
type ParsedJWS struct {
	HeaderRaw  map[string]any
	PayloadRaw map[string]any
	Cert       *x509.Certificate
}

// VerifyJWS verifies a JWS token against the certificate embedded in x5c (or provided public key).
func VerifyJWS(token string) (*ParsedJWS, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWS compact format: expected 3 parts")
	}

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decoding header base64: %w", err)
	}

	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("parsing header json: %w", err)
	}

	alg, _ := header["alg"].(string)
	if alg != "ES256" {
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}

	x5cList, ok := header["x5c"].([]any)
	if !ok || len(x5cList) == 0 {
		return nil, errors.New("missing or empty x5c in JWS header")
	}

	leafB64, ok := x5cList[0].(string)
	if !ok {
		return nil, errors.New("invalid x5c element format")
	}

	derBytes, err := base64.StdEncoding.DecodeString(leafB64)
	if err != nil {
		return nil, fmt.Errorf("decoding leaf certificate DER: %w", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing leaf certificate: %w", err)
	}

	pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("leaf certificate public key is not ECDSA")
	}

	// Verify signature
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decoding signature base64: %w", err)
	}
	if len(sigBytes) != 64 {
		return nil, fmt.Errorf("invalid ES256 signature length: %d (expected 64)", len(sigBytes))
	}

	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])

	signingInput := parts[0] + "." + parts[1]
	hash := sha256.Sum256([]byte(signingInput))

	if !ecdsa.Verify(pubKey, hash[:], r, s) {
		return nil, errors.New("invalid ECDSA signature")
	}

	// Decode payload
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding payload base64: %w", err)
	}

	var payload map[string]any
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return nil, fmt.Errorf("parsing payload json: %w", err)
	}

	return &ParsedJWS{
		HeaderRaw:  header,
		PayloadRaw: payload,
		Cert:       cert,
	}, nil
}

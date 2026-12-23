// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// LegacyStatusListSize is the size, in entries, of the status lists published before the
	// size became a setting. A published list is never made smaller than it was.
	LegacyStatusListSize = 16384
	// DefaultStatusListSize is the size, in entries, of a new status list (16 KiB before
	// compression).
	DefaultStatusListSize = 131072
	// MaxStatusListSize bounds the size a configuration can ask for (2 MiB before compression).
	MaxStatusListSize = 1 << 24
	// statusListValidity is how long a signed status list stays valid. The registrar signs it
	// again long before, with the periodic refresh.
	statusListValidity = 180 * 24 * time.Hour
)

// ErrStatusIndexOutOfRange is returned when a revoked index does not fit in the status list.
var ErrStatusIndexOutOfRange = errors.New("status list index outside the list")

// StatusListPayload represents the payload of an IETF Token Status List (typ: statuslist+jwt).
type StatusListPayload struct {
	Iss        string         `json:"iss"`
	Sub        string         `json:"sub"`
	Iat        int64          `json:"iat"`
	Exp        int64          `json:"exp"`
	TTL        int            `json:"ttl"`
	StatusList StatusListBits `json:"status_list"`
}

// StatusListBits encapsulates the bitstring representation of status entries.
type StatusListBits struct {
	Bits int    `json:"bits"` // 1 bit per status (0=valid, 1=revoked)
	Lst  string `json:"lst"`  // Deflate compressed + base64url
}

// StatusListHeader represents the JOSE header for a statuslist+jwt token.
type StatusListHeader struct {
	Alg string   `json:"alg"`
	Typ string   `json:"typ"`
	Kid string   `json:"kid"`
	X5c []string `json:"x5c"`
}

// NormalizeStatusListSize returns the size, in entries, to use for a status list: the
// default when none is set, rounded up to a whole number of bytes. It refuses a size below the
// legacy size or above the maximum.
func NormalizeStatusListSize(size int) (int, error) {
	if size == 0 {
		size = DefaultStatusListSize
	}
	if size < LegacyStatusListSize {
		return 0, fmt.Errorf("status list size %d is below the minimum of %d entries", size, LegacyStatusListSize)
	}
	if size > MaxStatusListSize {
		return 0, fmt.Errorf("status list size %d is above the maximum of %d entries", size, MaxStatusListSize)
	}
	return (size + 7) / 8 * 8, nil
}

type statusListSizeKey struct{}

// ContextWithStatusListSize returns a context that asks the issuers to build the status list
// with the given number of entries. Without it the default size is used.
func ContextWithStatusListSize(ctx context.Context, size int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, statusListSizeKey{}, size)
}

// StatusListSizeFromContext returns the size set by ContextWithStatusListSize, or the default.
func StatusListSizeFromContext(ctx context.Context) int {
	if ctx != nil {
		if n, ok := ctx.Value(statusListSizeKey{}).(int); ok && n > 0 {
			return n
		}
	}
	return DefaultStatusListSize
}

// BuildStatusListPayload constructs the StatusListPayload for an IETF Token Status List with
// the default size.
func BuildStatusListPayload(publicURL string, revokedIndices []int, now time.Time) (*StatusListPayload, error) {
	return BuildStatusListPayloadSized(publicURL, revokedIndices, now, DefaultStatusListSize)
}

// BuildStatusListPayloadSized constructs the payload of a status list of sizeEntries entries.
// A revoked index outside the list is an error: it would otherwise be left out of the list
// silently, and the certificate it belongs to would never show as revoked.
func BuildStatusListPayloadSized(publicURL string, revokedIndices []int, now time.Time, sizeEntries int) (*StatusListPayload, error) {
	sizeEntries, err := NormalizeStatusListSize(sizeEntries)
	if err != nil {
		return nil, err
	}
	rawBits := make([]byte, sizeEntries/8)
	for _, idx := range revokedIndices {
		if idx < 0 || idx >= sizeEntries {
			return nil, fmt.Errorf("%w: index %d, list of %d entries", ErrStatusIndexOutOfRange, idx, sizeEntries)
		}
		rawBits[idx/8] |= 1 << (idx % 8)
	}

	// ZLIB compression (RFC 1950 format containing DEFLATE)
	var compressedBuf bytes.Buffer
	zlibWriter := zlib.NewWriter(&compressedBuf)
	if _, err := zlibWriter.Write(rawBits); err != nil {
		return nil, fmt.Errorf("compressing status list bits: %w", err)
	}
	if err := zlibWriter.Close(); err != nil {
		return nil, fmt.Errorf("closing zlib writer: %w", err)
	}

	lstB64 := base64.RawURLEncoding.EncodeToString(compressedBuf.Bytes())

	sub := fmt.Sprintf("%s/status/wrprc.jwt", publicURL)
	return &StatusListPayload{
		Iss: publicURL,
		Sub: sub,
		Iat: now.Unix(),
		Exp: now.Add(statusListValidity).Unix(),
		TTL: 3600,
		StatusList: StatusListBits{
			Bits: 1,
			Lst:  lstB64,
		},
	}, nil
}

// GenerateTokenStatusList creates and signs a valid IETF Token Status List of the default size.
func GenerateTokenStatusList(statusSigner *CAEntity, publicURL string, revokedIndices []int) (string, error) {
	return GenerateTokenStatusListSized(statusSigner, publicURL, revokedIndices, DefaultStatusListSize)
}

// GenerateTokenStatusListSized creates and signs a status list of sizeEntries entries.
func GenerateTokenStatusListSized(statusSigner *CAEntity, publicURL string, revokedIndices []int, sizeEntries int) (string, error) {
	if statusSigner == nil || statusSigner.Certificate == nil || statusSigner.PrivateKey == nil {
		return "", fmt.Errorf("status list signer entity is required")
	}

	now := time.Now().UTC()
	payload, err := BuildStatusListPayloadSized(publicURL, revokedIndices, now, sizeEntries)
	if err != nil {
		return "", err
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshalling status list payload: %w", err)
	}

	h := sha256.Sum256(statusSigner.Certificate.Raw)
	kid := fmt.Sprintf("%x", h[:16])

	// x5c: leaf certificate
	x5c := []string{base64.StdEncoding.EncodeToString(statusSigner.Certificate.Raw)}

	header := StatusListHeader{
		Alg: "ES256",
		Typ: "statuslist+jwt",
		Kid: kid,
		X5c: x5c,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshalling status list header: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64

	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, statusSigner.PrivateKey, hash[:])
	if err != nil {
		return "", fmt.Errorf("signing status list JWT: %w", err)
	}

	rBytes := r.Bytes()
	sBytes := s.Bytes()
	sigBytes := make([]byte, 64)
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	sigB64 := base64.RawURLEncoding.EncodeToString(sigBytes)
	return signingInput + "." + sigB64, nil
}

// ExtractRevokedIndicesFromStatusListJWT decodes an IETF Token Status List JWT
// and extracts all bit indices that are set to 1 (revoked).
func ExtractRevokedIndicesFromStatusListJWT(jwtStr string) ([]int, error) {
	revoked, _, err := ExtractStatusListFromJWT(jwtStr)
	return revoked, err
}

// ExtractStatusListFromJWT decodes an IETF Token Status List JWT and returns the indices that
// are set to 1 (revoked) and the number of entries of the list.
func ExtractStatusListFromJWT(jwtStr string) (revoked []int, sizeEntries int, err error) {
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return nil, 0, fmt.Errorf("invalid token status list JWT format: expected 3 parts, got %d", len(parts))
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payloadJSON, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, 0, fmt.Errorf("decoding status list JWT payload: %w", err)
		}
	}

	var payload StatusListPayload
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return nil, 0, fmt.Errorf("unmarshalling status list JWT payload: %w", err)
	}

	if payload.StatusList.Lst == "" {
		return nil, 0, fmt.Errorf("empty status_list.lst in JWT payload")
	}

	compressedBits, err := base64.RawURLEncoding.DecodeString(payload.StatusList.Lst)
	if err != nil {
		compressedBits, err = base64.URLEncoding.DecodeString(payload.StatusList.Lst)
		if err != nil {
			return nil, 0, fmt.Errorf("decoding status list base64url bitstring: %w", err)
		}
	}

	zlibReader, err := zlib.NewReader(bytes.NewReader(compressedBits))
	if err != nil {
		return nil, 0, fmt.Errorf("creating zlib reader for status list bits: %w", err)
	}
	defer zlibReader.Close()

	// The list comes from the registrar's own storage; the limit only keeps a damaged value
	// from exhausting memory.
	rawBits, err := io.ReadAll(io.LimitReader(zlibReader, MaxStatusListSize/8+1))
	if err != nil {
		return nil, 0, fmt.Errorf("decompressing status list bits: %w", err)
	}
	if len(rawBits) > MaxStatusListSize/8 {
		return nil, 0, fmt.Errorf("status list larger than %d entries", MaxStatusListSize)
	}

	for byteIdx, b := range rawBits {
		if b == 0 {
			continue
		}
		for bitOffset := 0; bitOffset < 8; bitOffset++ {
			if (b & (1 << bitOffset)) != 0 {
				revoked = append(revoked, byteIdx*8+bitOffset)
			}
		}
	}
	return revoked, len(rawBits) * 8, nil
}

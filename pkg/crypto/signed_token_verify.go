// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// VerifySignedToken checks a compact JWS returned by a signer that is not trusted blindly: it must
// be an ES256 token of the expected type, signed by the configured signer certificate (the x5c
// header, when present, starts with that certificate), and its payload must be exactly the claims
// that were sent for signing.
func VerifySignedToken(token string, signer *x509.Certificate, wantTyp string, sent any) error {
	if signer == nil {
		return errors.New("no signer certificate is configured to verify the token against")
	}
	pub, ok := signer.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("the configured signer certificate does not carry a P-256 key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("the token is not a compact JWS")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("the token header is not base64url")
	}
	var header struct {
		Alg string   `json:"alg"`
		Typ string   `json:"typ"`
		X5c []string `json:"x5c"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return errors.New("the token header is not JSON")
	}
	if header.Alg != "ES256" {
		return fmt.Errorf("the token is signed with %q, want ES256", header.Alg)
	}
	if header.Typ != wantTyp {
		return fmt.Errorf("the token has type %q, want %q", header.Typ, wantTyp)
	}
	if len(header.X5c) > 0 {
		leaf, err := base64.StdEncoding.DecodeString(header.X5c[0])
		if err != nil || !bytes.Equal(leaf, signer.Raw) {
			return errors.New("the token is signed with a certificate other than the configured signer")
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return errors.New("the token signature is not a 64-byte ES256 signature")
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("the token signature does not verify with the configured signer certificate")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("the token payload is not base64url")
	}
	same, err := sameJSON(payload, sent)
	if err != nil {
		return err
	}
	if !same {
		return errors.New("the token payload is not the one that was sent for signing")
	}
	return nil
}

// sameJSON reports whether the JSON document has the same content as the value (keys in any order).
func sameJSON(doc []byte, v any) (bool, error) {
	sentJSON, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	var a, b any
	if err := json.Unmarshal(doc, &a); err != nil {
		return false, errors.New("the token payload is not JSON")
	}
	if err := json.Unmarshal(sentJSON, &b); err != nil {
		return false, err
	}
	ca, _ := json.Marshal(a)
	cb, _ := json.Marshal(b)
	return bytes.Equal(ca, cb), nil
}

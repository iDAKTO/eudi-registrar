// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// GenerateECP256Key generates a new ECDSA P-256 private key.
func GenerateECP256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// EncodeECPrivateKeyToPEM encodes an ECDSA private key into PEM format.
func EncodeECPrivateKeyToPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshalling EC private key: %w", err)
	}
	block := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}
	return pem.EncodeToMemory(block), nil
}

// ParseECPrivateKeyFromPEM parses a PEM-encoded ECDSA private key.
func ParseECPrivateKeyFromPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	// Fallback to PKCS#8
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if ecKey, ok := key.(*ecdsa.PrivateKey); ok {
			return ecKey, nil
		}
		return nil, errors.New("PKCS#8 key is not ECDSA")
	}
	return nil, errors.New("failed to parse ECDSA private key")
}

// deriveKEKBytes extracts a 32-byte AES-256 key from kekSecret.
// 1. If kekSecret is valid base64 (std or URL-safe) decoding to 32 bytes, it is used directly (preferred for REGISTRAR_KEK).
// 2. If kekSecret is exactly 32 raw bytes, it is used directly.
// 3. Otherwise (e.g. text passphrase), it derives 32 bytes using scrypt with a domain salt (N=32768, r=8, p=1).
func deriveKEKBytes(kekSecret string) ([]byte, error) {
	s := strings.TrimSpace(kekSecret)
	if s == "" {
		return nil, errors.New("empty KEK secret")
	}

	// 1. Try base64 decodings (44 chars -> 32 bytes)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}

	// 2. Raw 32 bytes
	if len(s) == 32 {
		return []byte(s), nil
	}

	// 3. Robust KDF fallback with domain-specific salt
	salt := []byte("eudi-registrar-kek-domain-salt-v1")
	return scrypt.Key([]byte(s), salt, 32768, 8, 1, 32)
}

// keyCiphertextV2 starts a ciphertext that is bound to its organisation and certificate: the
// magic, then the nonce, then the AES-256-GCM ciphertext of the DER key. The organisation
// identifier and the certificate serial are the additional authenticated data (keyAAD), so a
// ciphertext moved to another organisation or another serial does not decrypt. A ciphertext
// without the magic is the older format: the nonce, then the ciphertext, with no additional data.
var keyCiphertextV2 = []byte("EKB2")

// keyAAD returns the additional authenticated data that binds a stored key to its
// organisation and serial (both in lower case, so that the spelling of a lookup key does not
// matter: the identifiers are unique whatever their case).
func keyAAD(orgID, serialHex string) []byte {
	return []byte("eudi-registrar/wrpac-key/v2\x00" + strings.ToLower(orgID) + "\x00" + strings.ToLower(serialHex))
}

func keyGCM(kekSecret string) (cipher.AEAD, error) {
	aesKey, err := deriveKEKBytes(kekSecret)
	if err != nil {
		return nil, fmt.Errorf("deriving KEK: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptKeyAESGCM encrypts an ECDSA private key using AES-256-GCM and a KEK secret. The
// ciphertext is bound to the organisation identifier and the certificate serial (see
// keyCiphertextV2): DecryptKeyAESGCM must be given the same two values.
func EncryptKeyAESGCM(key *ecdsa.PrivateKey, kekSecret, orgID, serialHex string) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	gcm, err := keyGCM(kekSecret)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, keyCiphertextV2...), nonce...)
	return gcm.Seal(out, nonce, der, keyAAD(orgID, serialHex)), nil
}

// DecryptKeyAESGCM decrypts an ECDSA private key from an AES-256-GCM ciphertext using the KEK
// secret. A ciphertext of the current format must be read with the organisation identifier and
// the serial it was written for; a ciphertext of the older format (no additional data) is still
// read, whatever the two values (it carries no binding: IsLegacyKeyCiphertext tells it, so that
// a caller can write it again in the current format).
func DecryptKeyAESGCM(encBytes []byte, kekSecret, orgID, serialHex string) (*ecdsa.PrivateKey, error) {
	gcm, err := keyGCM(kekSecret)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(encBytes) >= len(keyCiphertextV2)+nonceSize && bytes.HasPrefix(encBytes, keyCiphertextV2) {
		body := encBytes[len(keyCiphertextV2):]
		der, err := gcm.Open(nil, body[:nonceSize], body[nonceSize:], keyAAD(orgID, serialHex))
		if err == nil {
			return x509.ParseECPrivateKey(der)
		}
		// Four random bytes of an older ciphertext can equal the magic (one in 2^32): try
		// the older format before refusing.
		if legacy, lerr := decryptLegacyKey(gcm, encBytes); lerr == nil {
			return legacy, nil
		}
		return nil, fmt.Errorf("decrypting key: %w", err)
	}
	return decryptLegacyKey(gcm, encBytes)
}

// IsLegacyKeyCiphertext reports whether a stored key is in the older format, which is not
// bound to an organisation and a serial.
func IsLegacyKeyCiphertext(encBytes []byte) bool {
	return !bytes.HasPrefix(encBytes, keyCiphertextV2)
}

func decryptLegacyKey(gcm cipher.AEAD, encBytes []byte) (*ecdsa.PrivateKey, error) {
	nonceSize := gcm.NonceSize()
	if len(encBytes) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	der, err := gcm.Open(nil, encBytes[:nonceSize], encBytes[nonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypting key: %w", err)
	}
	return x509.ParseECPrivateKey(der)
}

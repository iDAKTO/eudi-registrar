// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/scrypt"

	"eudi-registrar/pkg/crypto"
)

func TestGenerateAndEncodeECKey(t *testing.T) {
	key, err := crypto.GenerateECP256Key()
	if err != nil {
		t.Fatalf("GenerateECP256Key failed: %v", err)
	}

	if key.Curve != elliptic.P256() {
		t.Errorf("expected P-256 curve, got %v", key.Curve.Params().Name)
	}

	pemBytes, err := crypto.EncodeECPrivateKeyToPEM(key)
	if err != nil {
		t.Fatalf("EncodeECPrivateKeyToPEM failed: %v", err)
	}

	parsedKey, err := crypto.ParseECPrivateKeyFromPEM(pemBytes)
	if err != nil {
		t.Fatalf("ParseECPrivateKeyFromPEM failed: %v", err)
	}

	if parsedKey.D.Cmp(key.D) != 0 {
		t.Errorf("parsed key D does not match original")
	}
}

func TestEncryptDecryptAESGCM_Base64AndScrypt(t *testing.T) {
	key, err := crypto.GenerateECP256Key()
	if err != nil {
		t.Fatalf("GenerateECP256Key failed: %v", err)
	}

	// 1. Test with 32-byte random key base64 encoded (REGISTRAR_KEK production mode)
	raw32 := make([]byte, 32)
	rand.Read(raw32)
	base64KEK := base64.StdEncoding.EncodeToString(raw32)

	ct1, err := crypto.EncryptKeyAESGCM(key, base64KEK, "FR-SIREN-1", "0a1b")
	if err != nil {
		t.Fatalf("EncryptKeyAESGCM (base64) failed: %v", err)
	}
	dec1, err := crypto.DecryptKeyAESGCM(ct1, base64KEK, "FR-SIREN-1", "0A1B")
	if err != nil {
		t.Fatalf("DecryptKeyAESGCM (base64) failed: %v", err)
	}
	if dec1.D.Cmp(key.D) != 0 {
		t.Errorf("decrypted key (base64) does not match original")
	}

	// 2. Test with text passphrase using scrypt KDF
	passphrase := "my-secret-passphrase-with-scrypt"
	ct2, err := crypto.EncryptKeyAESGCM(key, passphrase, "FR-SIREN-1", "0a1b")
	if err != nil {
		t.Fatalf("EncryptKeyAESGCM (scrypt) failed: %v", err)
	}
	dec2, err := crypto.DecryptKeyAESGCM(ct2, passphrase, "FR-SIREN-1", "0a1b")
	if err != nil {
		t.Fatalf("DecryptKeyAESGCM (scrypt) failed: %v", err)
	}
	if dec2.D.Cmp(key.D) != 0 {
		t.Errorf("decrypted key (scrypt) does not match original")
	}

	// 3. Failure with wrong KEK
	_, err = crypto.DecryptKeyAESGCM(ct1, "wrong-key-secret", "FR-SIREN-1", "0a1b")
	if err == nil {
		t.Errorf("expected error decrypting with wrong key, got nil")
	}
}

// A stored key is bound to its organisation and its serial: moved to another organisation or
// another serial it does not decrypt. A key written before the binding existed (no additional
// data) is still read.
func TestKeyCiphertextIsBoundToOrganisationAndSerial(t *testing.T) {
	key, _ := crypto.GenerateECP256Key()
	const kek = "a-passphrase-for-the-test"
	ct, err := crypto.EncryptKeyAESGCM(key, kek, "FR-SIREN-1", "0a1b")
	if err != nil {
		t.Fatal(err)
	}
	if crypto.IsLegacyKeyCiphertext(ct) {
		t.Error("a new ciphertext must be of the current format")
	}
	if _, err := crypto.DecryptKeyAESGCM(ct, kek, "FR-SIREN-1", "0a1b"); err != nil {
		t.Fatalf("same organisation and serial: %v", err)
	}
	if _, err := crypto.DecryptKeyAESGCM(ct, kek, "FR-SIREN-2", "0a1b"); err == nil {
		t.Error("a key moved to another organisation must not decrypt")
	}
	if _, err := crypto.DecryptKeyAESGCM(ct, kek, "FR-SIREN-1", "0a1c"); err == nil {
		t.Error("a key moved to another serial must not decrypt")
	}
	// Removing the marker does not turn it into a key without binding.
	if _, err := crypto.DecryptKeyAESGCM(ct[4:], kek, "FR-SIREN-2", "0a1b"); err == nil {
		t.Error("a ciphertext without its marker must not decrypt")
	}

	// The older format: nonce, then ciphertext, no additional data.
	der, _ := x509.MarshalECPrivateKey(key)
	aesKey, _ := scrypt.Key([]byte(kek), []byte("eudi-registrar-kek-domain-salt-v1"), 32768, 8, 1, 32)
	block, _ := aes.NewCipher(aesKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	legacy := gcm.Seal(nonce, nonce, der, nil)
	if !crypto.IsLegacyKeyCiphertext(legacy) {
		t.Error("an older ciphertext must be recognised")
	}
	got, err := crypto.DecryptKeyAESGCM(legacy, kek, "FR-SIREN-9", "ffff")
	if err != nil || got.D.Cmp(key.D) != 0 {
		t.Fatalf("an older ciphertext must still decrypt: %v", err)
	}
}

// The legacy PKCS#12 encoding (3DES and RC2 with SHA-1 key derivation) is not available in
// this package: the PKCS#12 files the registrar writes use the modern PBES2 profile
// (pkcs12.Modern), at the call site.
func TestNoLegacyPKCS12Encoder(t *testing.T) {
	var offenders []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, legacy := range []string{"pkcs12.Encode(", "pkcs12.LegacyRC2", "pkcs12.LegacyDES", "PackagePKCS12"} {
			if strings.Contains(string(src), legacy) {
				offenders = append(offenders, path+": "+legacy)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("the legacy PKCS#12 encoder is back in pkg/crypto: %v", offenders)
	}
}

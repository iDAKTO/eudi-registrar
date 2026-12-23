// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// MAC returns a message authentication code (HMAC-SHA256, hexadecimal) of the parts under the
// secret of the service, for the given purpose. The purpose separates the uses of the key: a code
// made for one purpose is never valid for another, and none is a CSRF token or a session token.
// The parts are length-prefixed, so that ("ab", "c") and ("a", "bc") give different codes.
func (s *Service) MAC(purpose string, parts ...string) string {
	h := hmac.New(sha256.New, s.secretKey)
	h.Write([]byte("mac:" + purpose))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(lengthPrefix(len(p))))
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyMAC reports whether code is the MAC of the parts for the purpose, in constant time.
func (s *Service) VerifyMAC(code, purpose string, parts ...string) bool {
	if code == "" {
		return false
	}
	return hmac.Equal([]byte(s.MAC(purpose, parts...)), []byte(code))
}

// MACFor returns a MAC bound to a subject (an account identifier) and to an expiry: the code and
// the expiry (Unix seconds) that the verifier must be given back. It is valid for ttl.
func (s *Service) MACFor(purpose, subject string, ttl time.Duration, parts ...string) (code string, expires int64) {
	expires = time.Now().Add(ttl).Unix()
	return s.MAC(purpose, boundParts(subject, expires, parts)...), expires
}

// VerifyMACFor reports whether code is the MAC that MACFor made for the same subject, parts and
// expiry, and whether the expiry has not passed. A code made for another subject is refused.
func (s *Service) VerifyMACFor(code, purpose, subject string, expires int64, parts ...string) bool {
	if subject == "" || time.Now().Unix() > expires {
		return false
	}
	return s.VerifyMAC(code, purpose, boundParts(subject, expires, parts)...)
}

func boundParts(subject string, expires int64, parts []string) []string {
	return append([]string{subject, strconv.FormatInt(expires, 10)}, parts...)
}

func lengthPrefix(n int) string {
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(n)
		n >>= 8
	}
	return string(b[:])
}

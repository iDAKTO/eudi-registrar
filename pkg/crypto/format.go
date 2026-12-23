// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os/exec"
	"strings"
	"time"
)

// opensslTimeout bounds one run of the openssl command.
const opensslTimeout = 5 * time.Second

// FormatCertOpenSSLText returns the standard OpenSSL textual description
// (`openssl x509 -text -noout`) of a PEM-encoded X.509 certificate.
// If the openssl command is not available or fails, it falls back to a Go-based
// structured representation of the certificate.
func FormatCertOpenSSLText(certPEM []byte) string {
	if len(certPEM) == 0 {
		return ""
	}

	// Try running openssl x509 -text -noout
	ctx, cancel := context.WithTimeout(context.Background(), opensslTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "openssl", "x509", "-text", "-noout")
	cmd.Stdin = bytes.NewReader(certPEM)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil && out.Len() > 0 {
		return strings.TrimSpace(out.String())
	}

	// Fallback pure Go formatter
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Sprintf("Error decoding certificate: %v", err)
	}

	var sb strings.Builder
	sb.WriteString("Certificate:\n")
	sb.WriteString("    Data:\n")
	sb.WriteString(fmt.Sprintf("        Version: %d (0x%x)\n", cert.Version, cert.Version-1))
	sb.WriteString(fmt.Sprintf("        Serial Number:\n            %s\n", formatBigIntHex(cert.SerialNumber)))
	sb.WriteString(fmt.Sprintf("        Signature Algorithm: %s\n", cert.SignatureAlgorithm.String()))
	sb.WriteString(fmt.Sprintf("        Issuer: %s\n", cert.Issuer.String()))
	sb.WriteString("        Validity\n")
	sb.WriteString(fmt.Sprintf("            Not Before: %s\n", cert.NotBefore.UTC().Format(time.RFC1123)))
	sb.WriteString(fmt.Sprintf("            Not After : %s\n", cert.NotAfter.UTC().Format(time.RFC1123)))
	sb.WriteString(fmt.Sprintf("        Subject: %s\n", cert.Subject.String()))
	sb.WriteString("        Subject Public Key Info:\n")
	sb.WriteString(fmt.Sprintf("            Public Key Algorithm: %s\n", cert.PublicKeyAlgorithm.String()))
	if len(cert.DNSNames) > 0 || len(cert.URIs) > 0 || len(cert.IPAddresses) > 0 || len(cert.EmailAddresses) > 0 {
		sb.WriteString("        X509v3 extensions:\n")
		sb.WriteString("            X509v3 Subject Alternative Name:\n")
		var sanParts []string
		for _, dns := range cert.DNSNames {
			sanParts = append(sanParts, fmt.Sprintf("DNS:%s", dns))
		}
		for _, uri := range cert.URIs {
			sanParts = append(sanParts, fmt.Sprintf("URI:%s", uri.String()))
		}
		for _, email := range cert.EmailAddresses {
			sanParts = append(sanParts, fmt.Sprintf("email:%s", email))
		}
		for _, ip := range cert.IPAddresses {
			sanParts = append(sanParts, fmt.Sprintf("IP Address:%s", ip.String()))
		}
		sb.WriteString("                " + strings.Join(sanParts, ", ") + "\n")
	}
	return sb.String()
}

func formatBigIntHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	b := n.Bytes()
	var hexParts []string
	for _, byteVal := range b {
		hexParts = append(hexParts, fmt.Sprintf("%02x", byteVal))
	}
	return strings.Join(hexParts, ":")
}

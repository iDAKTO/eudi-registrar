// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// EnvProduction is the normalised name reported for every environment that is
// not an explicit local, development or test one.
const EnvProduction = "production"

// DevPKIMarker is the token the generated development PKI (pkg/devpki) puts in
// the organisation and common names of its certificates. A production registrar
// refuses certificates that carry it.
const DevPKIMarker = "DEMO"

// Environment returns the normalised deployment environment. The sources are REGISTRAR_ENV
// and the generic ENV that a platform may set for its own purposes, then configValue (the "env"
// setting of the configuration file, or APP_ENV; Config.Env), which is read only when neither
// variable is set.
//
// REGISTRAR_ENV is the registrar's own variable and wins over ENV. When the two disagree the
// result is never a development environment that one of them did not ask for: if either says
// production (an empty or unrecognised value is not an explicit choice and is skipped), the
// environment is production. An empty or unrecognised final value is reported as "production":
// the registrar is secure by default and development relaxations must be asked for explicitly.
// "development" is reported as "dev".
func Environment(configValue string) string {
	var chosen []string
	for _, v := range []string{os.Getenv("REGISTRAR_ENV"), os.Getenv("ENV")} {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			chosen = append(chosen, v)
		}
	}
	if len(chosen) == 0 {
		chosen = []string{strings.ToLower(strings.TrimSpace(configValue))}
	}
	env := chosen[0]
	for _, v := range chosen {
		if normaliseEnvironment(v) == EnvProduction {
			return EnvProduction
		}
	}
	return normaliseEnvironment(env)
}

// normaliseEnvironment maps a lower-case environment name to local, dev, test or production.
func normaliseEnvironment(env string) string {
	switch env {
	case "local", "test":
		return env
	case "dev", "development":
		return "dev"
	default:
		return EnvProduction
	}
}

// EnvironmentConflict describes a disagreement between REGISTRAR_ENV and the generic ENV, or ""
// when there is none. The server logs it at start-up: the environment is then the stricter one.
func EnvironmentConflict() string {
	registrar := strings.ToLower(strings.TrimSpace(os.Getenv("REGISTRAR_ENV")))
	generic := strings.ToLower(strings.TrimSpace(os.Getenv("ENV")))
	if registrar == "" || generic == "" || normaliseEnvironment(registrar) == normaliseEnvironment(generic) {
		return ""
	}
	return fmt.Sprintf("REGISTRAR_ENV=%q and ENV=%q disagree: the registrar runs as %q (a disagreement never selects a development environment that either variable did not ask for)",
		registrar, generic, Environment(""))
}

// IsProductionEnv reports whether the environment resolved by Environment is
// production, which is everything except an explicit local, dev, development or
// test. It is the single place that decides whether a development relaxation
// (file storage, debug tools, test API, seed data, ephemeral key-encryption
// key, mock sign-in) is allowed.
func IsProductionEnv(configValue string) bool {
	return Environment(configValue) == EnvProduction
}

// IsLoopbackHost reports whether host is exactly "localhost" or a loopback IP
// address in its canonical written form. Substring and prefix tests are not
// equivalent: they accept "localhost.example.org" and "127.evil.example".
//
// This is the test that grants a development relaxation (plain HTTP, mock
// sign-in, TLS disabled towards the database, "migrate down"), so it is the
// narrow one: "localhost." with a trailing dot, "*.localhost", "127.1", hexadecimal
// forms and unspecified addresses ("0.0.0.0", "::") are NOT loopback here. A
// resolver or a library does not always read them as the local machine, and an
// unspecified address is a listening address, not a destination. Use
// IsLocalOnlyHost to refuse them.
func IsLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackURL reports whether the host name of rawURL is localhost or a
// loopback IP address (see IsLoopbackHost). An URL that does not parse is not local.
func IsLoopbackURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	return IsLoopbackHost(u.Hostname())
}

// IsLocalOnlyHost reports whether host can only designate the machine itself, or
// no valid peer at all, under any of the spellings a name resolver, a browser or
// a library accepts: "localhost" with a trailing dot, any "*.localhost" name
// (RFC 6761), a loopback address, the unspecified addresses "0.0.0.0" and "::",
// and the legacy IPv4 spellings that stand for them ("127.1", "0x7f.1",
// "0177.0.0.1", "2130706433", "0"). It is the broad test, used to REFUSE a value
// in production (a public URL cannot be local); it is never used to grant a
// relaxation, which is what IsLoopbackHost is for.
func IsLocalOnlyHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 { // IPv6 zone
		host = host[:i]
	}
	host = strings.TrimRight(host, ".")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if v4, ok := parseLegacyIPv4(host); ok {
		return v4[0] == 127 || v4[0] == 0 // 127.0.0.0/8 and "this network" 0.0.0.0/8
	}
	return false
}

// IsLocalOnlyURL is IsLocalOnlyHost applied to the host of an absolute URL. An URL that
// does not parse, or that has no host, is not reported as local here: the callers
// refuse it for other reasons (it is not an HTTPS address).
func IsLocalOnlyURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	return IsLocalOnlyHost(u.Hostname())
}

// parseLegacyIPv4 reads an IPv4 address the way inet_aton does: one to four parts, each
// decimal, octal (leading 0) or hexadecimal (0x), the last part filling the remaining
// bytes ("127.1" is 127.0.0.1, "2130706433" is 127.0.0.1).
func parseLegacyIPv4(host string) ([4]byte, bool) {
	var out [4]byte
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return out, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return out, false
		}
		base := 10
		switch {
		case strings.HasPrefix(p, "0x"):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		if p == "" { // a bare "0x"
			return out, false
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return out, false
		}
		vals[i] = v
	}
	last := len(vals) - 1
	var addr uint64
	for i := 0; i < last; i++ {
		if vals[i] > 255 {
			return out, false
		}
		addr |= vals[i] << (8 * uint(3-i))
	}
	if vals[last] >= 1<<(8*uint(4-last)) {
		return out, false
	}
	addr |= vals[last]
	out = [4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}
	return out, true
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"bytes"
	"go/scanner"
	"go/token"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// A number written as an example of a SIREN must not be a number that could belong to a real
// company: a nine-digit group that passes the Luhn check is one. The catalogues, the templates,
// the scripts of the pages, the seed data and the documentation are scanned for a nine-digit
// group that follows the word SIREN, and any that passes the check is refused unless it is in
// the fictitious range of the seed data.
func TestExampleSirenNumbersFailTheLuhnCheck(t *testing.T) {
	root := filepath.Join("..", "..")
	// sirenExample finds "SIREN" followed, on the same line, by a group of nine digits that may be
	// written 3-3-3 with spaces, dots or hyphens.
	sirenExample := regexp.MustCompile(`(?i)SIREN[^0-9\n]{0,40}?(\d(?:[ .\-\x{00a0}]?\d){8})(?:[^0-9]|$)`)

	// allowed: the numbers of the seed data and of the test vectors. They start with a run of
	// zeros, which no company has, so none of them can be a real company's number although each
	// passes the check on purpose (the vectors need a valid number).
	allowed := func(digits string) (string, bool) {
		if strings.HasPrefix(digits, "0000000") {
			return "fictitious range of the seed data", true
		}
		return "", false
	}

	dirs := []string{"pkg/i18n/locales", "pkg/ui/templates", "pkg/ui/static/js", "data/seed", "docs", "README.md"}
	skip := func(path string) bool {
		p := filepath.ToSlash(path)
		return slices.ContainsFunc(notScanned, func(dir string) bool { return strings.HasPrefix(p, dir) })
	}
	scanned := 0
	for _, d := range dirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			if skip(rel) {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			scanned++
			for n, line := range strings.Split(string(b), "\n") {
				for _, m := range sirenExample.FindAllStringSubmatch(line, -1) {
					digits := strings.NewReplacer(" ", "", ".", "", "-", "", "\u00a0", "").Replace(m[1])
					if _, ok := allowed(digits); ok {
						continue
					}
					if VerifyLuhn(digits) {
						t.Errorf("%s:%d: %q is shown as a SIREN and passes the Luhn check, so it could be a real company: use a number that fails it (for instance 123 456 789)", filepath.ToSlash(rel), n+1, m[1])
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scanning %s: %v", d, err)
		}
	}
	if scanned < 50 {
		t.Fatalf("only %d files scanned: the paths of the test are wrong", scanned)
	}
	if VerifyLuhn("123456789") {
		t.Error("the example 123 456 789 must fail the Luhn check")
	}
}

// trackedTextFiles returns the text files of the repository: those that git tracks, or, where
// git is not available, those under the root that are not in a directory of tools.
func trackedTextFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = root
	if out, err := cmd.Output(); err == nil {
		for _, f := range strings.Split(string(out), "\x00") {
			if f != "" {
				files = append(files, f)
			}
		}
		return files
	}
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if n := e.Name(); path != root && (n == "dev" || n == "node_modules" || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// notARegistrationNumber lists the numbers of nine or fourteen digits that pass the Luhn check
// and are provably not the registration number of a company, each with the file where it stands
// and why. Everything else that looks like a SIREN or a SIRET must be in the fictitious range.
// moduleStamp is written in two parts so that this file does not carry the number itself (and the
// scan of telephone numbers does not read a part of it as one).
const moduleStamp = "20240606" + "120523"

var notARegistrationNumber = []struct{ file, digits, why string }{
	{"go.mod", moduleStamp, "the time stamp (UTC, 14 digits) of a module version"},
	{"go.sum", moduleStamp, "the time stamp (UTC, 14 digits) of a module version"},
	{"THIRD-PARTY-NOTICES.md", moduleStamp, "the time stamp (UTC, 14 digits) of a module version"},
}

// No text file of the repository carries a number that could be the registration number of a real
// company: a group of nine digits (a SIREN) or fourteen (a SIRET) that passes the Luhn check is
// one, wherever it is written (a Go test, a test vector, a document, with or without the word
// SIREN next to it). The numbers of the project are in the fictitious range of the seed data: a run of zeros that no
// company has (0000000xx in the seed, 000000xxx in some tests).
func TestNoFileCarriesAPossibleRegistrationNumber(t *testing.T) {
	root := filepath.Join("..", "..")
	// A run of 9 or 14 digits that no letter, digit or base64 character touches; a SIREN may be
	// written 3-3-3 and a SIRET 3-3-3-5 with spaces, dots or hyphens.
	number := regexp.MustCompile(`(?:^|[^0-9A-Za-z+/=_])(\d{9}(?:\d{5})?|\d{3}[ .\x{00a0}]\d{3}[ .\x{00a0}]\d{3}(?:[ .\x{00a0}]\d{5})?)(?:[^0-9A-Za-z+/=_]|$)`)
	used := make([]bool, len(notARegistrationNumber))
	scanned := 0
	for _, rel := range trackedTextFiles(t, root) {
		if slices.ContainsFunc(notScanned, func(dir string) bool { return strings.HasPrefix(rel, dir) }) {
			continue // not ours to change here
		}
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil || bytes.IndexByte(b, 0) >= 0 || len(b) > 4<<20 {
			continue // missing, binary or very large: not a text to read
		}
		scanned++
		for n, line := range strings.Split(string(b), "\n") {
			for _, m := range number.FindAllStringSubmatch(line, -1) {
				digits := strings.NewReplacer(" ", "", ".", "", "\u00a0", "").Replace(m[1])
				if strings.HasPrefix(digits, "000000") || !VerifyLuhn(digits) {
					continue
				}
				ok := false
				for i, a := range notARegistrationNumber {
					if a.file == rel && a.digits == digits {
						ok, used[i] = true, true
					}
				}
				if !ok {
					t.Errorf("%s:%d: %s passes the Luhn check and is outside the fictitious range 0000000xx, so it could be a real company's number: use a number of the range (or one that fails the check where the test wants an invalid number)", rel, n+1, m[1])
				}
			}
		}
	}
	if scanned < 200 {
		t.Fatalf("only %d files scanned: the paths of the test are wrong", scanned)
	}
	for i, a := range notARegistrationNumber {
		if !used[i] {
			t.Errorf("the exception for %s in %s (%s) matches nothing: remove it", a.digits, a.file, a.why)
		}
	}
}

// notScanned lists the directories whose files the scans of this file do not read: the
// specifications, which are copied from their source.
var notScanned = []string{"spec/"}

// Examples that a stranger reads must not be names or numbers that belong to someone. Every host
// name that is written in a tracked text, in a URL or on its own, is judged by an allow-list of
// the names reserved for documentation and testing (see hostReserved), never by a list of words
// that a real name could avoid; an e-mail address is under such a name too, except the one
// invented name that the production-mode tests need (see inventedMailDomains); and a telephone
// number, in national or in international form, is in a range reserved for fiction (see
// phoneIsFiction).
//
// What the scan cannot see: a host name or a number that is built at run time (concatenated or
// formatted); a host written without a scheme under a top-level name that is not in bareHostTLDs
// (the short ones that are also words or keys, such as .in, .no, .at, .info, .app, are left out
// on purpose) or next to a letter that is not ASCII (an internationalised name); a name with a
// single label; an IP address outside a URL; a number in another country's form (the scan
// refuses every international number except +33 and +1 555 01xx, and reads national numbers of
// the French shape only); a number written in words or in groups of another shape; the Go code
// itself (only the comments and the string literals of a Go file are read); and everything in the
// directories that are not scanned.
func TestNoFileCarriesAHostNameOrNumberThatMayBelongToSomeone(t *testing.T) {
	root := filepath.Join("..", "..")
	// An e-mail address: its domain is judged.
	mailAddress := regexp.MustCompile(`[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})`)
	// A reserved name is one of the list that the declared names, the account addresses and the
	// notice addresses all use (model.ReservedNames): .example, .test, .invalid, example.org...,
	// and the internal names that the tests of the refusal use (.internal, .local, .lan...).
	reservedMail := func(host string) bool {
		if slices.ContainsFunc(strings.Split(host, "."), func(l string) bool { return strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") }) {
			return true // a malformed name, written to be refused
		}
		return slices.ContainsFunc(model.ReservedNames(true), func(r string) bool { return host == r || strings.HasSuffix(host, "."+r) })
	}
	// The production-mode tests need a name that the production rules do not refuse as reserved,
	// so a reserved name cannot stand there: this name is invented, used in tests only, and no
	// mail is ever sent to it.
	inventedMailDomains := []string{"fixture-notices.eu"}
	usedHosts := make([]bool, len(documentedHosts))
	scanned := 0
	for _, rel := range trackedTextFiles(t, root) {
		if slices.ContainsFunc(notScanned, func(dir string) bool { return strings.HasPrefix(rel, dir) }) ||
			rel == "go.sum" || rel == "go.mod" || rel == "THIRD-PARTY-NOTICES.md" || rel == "LICENSE" || strings.HasPrefix(rel, "docs/i18n/review-") {
			continue // the directories that are not scanned, the module files, the generated review sheets
		}
		if rel == "pkg/validator/example_identifiers_test.go" {
			continue // it lists the names that it excuses and plants the samples that it must see
		}
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil || bytes.IndexByte(b, 0) >= 0 || len(b) > 4<<20 {
			continue
		}
		scanned++
		text := string(b)
		if strings.HasSuffix(rel, ".go") {
			text = goProse(text)
		}
		for n, line := range strings.Split(text, "\n") {
			for _, h := range hostsIn(line) {
				if hostReserved(h) || hostDocumented(rel, h, usedHosts) {
					continue
				}
				t.Errorf("%s:%d: the host %q is not under a name reserved for documentation (example.org, example.com, example.net, .example, .test, .invalid, localhost): use one, or, if the name must be real, add it with its reason to documentedHosts (example_identifiers_test.go)", rel, n+1, h)
			}
			for _, m := range mailAddress.FindAllStringSubmatch(line, -1) {
				host := strings.ToLower(m[1])
				if !reservedMail(host) && !slices.ContainsFunc(inventedMailDomains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) }) {
					t.Errorf("%s:%d: the address %q is not under a name reserved for documentation: use .example, example.org or example.net", rel, n+1, m[0])
				}
			}
			for _, num := range phonesIn(line) {
				if !phoneIsFiction(num) {
					t.Errorf("%s:%d: the number %q is not in a range reserved for fiction (+33 or 0 then 1 99 00 xx xx, 2 61 91, 3 53 01, 4 65 71, 5 36 49, 6 39 98 xx xx; +1 555 01xx): use one", rel, n+1, num)
				}
			}
		}
	}
	if scanned < 200 {
		t.Fatalf("only %d files scanned: the paths of the test are wrong", scanned)
	}
	for i, d := range documentedHosts {
		if !usedHosts[i] {
			t.Errorf("the exception for %s in %s (%s) matches nothing: remove it", d.host, d.file, d.why)
		}
	}
}

// The scan sees a host name that belongs to someone, whatever words it is made of, and a number
// that is not in a range reserved for fiction, in national or in international form; it lets the
// reserved names and ranges through. These are the planted samples.
func TestExampleScanSeesWhatItMustSee(t *testing.T) {
	for _, c := range []struct {
		line string
		want []string
	}{
		{`url = "https://acme-industries.com/portal"`, []string{"acme-industries.com"}},
		{`contact support at helpdesk.acme.fr or call`, []string{"helpdesk.acme.fr"}},
		{`https://user@registrar.gouv.fr:8443/x`, []string{"registrar.gouv.fr"}},
		{`https://203.0.113.9/x https://8.8.8.8/x`, []string{"8.8.8.8"}},
		{`https://example.org https://a.example.net/x https://b.example.com https://x.example https://y.test https://z.invalid http://localhost:8080 http://127.0.0.1:1 https://[::1]/`, nil},
		{`https://acme.example/ and shop.example.org and registrar.localhost`, nil},
		{`see big.Int, s.at, strings.Contains and config.json`, nil},
	} {
		var got []string
		for _, h := range hostsIn(c.line) {
			if !hostReserved(h) {
				got = append(got, h)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: hosts %v, want %v", c.line, got, c.want)
		}
	}
	for _, c := range []struct {
		line string
		want []string // the numbers that are not fiction
	}{
		{`call 01 53 73 22 22`, []string{"01 53 73 22 22"}},
		{`call 0153732222`, []string{"0153732222"}},
		{`call +33 1 53 73 22 22`, []string{"+33 1 53 73 22 22"}},
		{`call 06.12.34.56.78 or 07-12-34-56-78`, []string{"06.12.34.56.78", "07-12-34-56-78"}},
		{`call +49 30 1234567`, []string{"+49 30 1234567"}},
		{`call +1 212 555 0142`, nil},
		{`call +1 212 555 1234`, []string{"+1 212 555 1234"}},
		{`call 01 99 00 12 34, 02 61 91 12 34, 03 53 01 12 34, 04 65 71 12 34, 05 36 49 12 34, 06 39 98 12 34`, nil},
		{`call +33 1 99 00 12 34 or +33199001234 or +33 (0)6 39 98 12 34`, nil},
		{`the digits 0123456789 in order`, nil},
	} {
		var got []string
		for _, n := range phonesIn(c.line) {
			if !phoneIsFiction(n) {
				got = append(got, n)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%q: numbers %v, want %v", c.line, got, c.want)
		}
	}
}

// The names that a host may have in a text of the repository: the ones that the standards reserve
// for documentation and tests, and the loopback name.
// ReservedNames (the special-use and internal names that the product refuses) are reserved too.
var hostReservedNames = []string{"example.org", "example.com", "example.net", "example", "test", "invalid", "localhost"}

// hostReserved reports whether a host name is one of the reserved names or under one.
func hostReserved(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ipReserved(ip)
	}
	// The odd spellings of the loopback address (127.1, 0x7f.0.0.1, 2130706433) that the tests of
	// the refusal of an address write.
	if slices.ContainsFunc([]string{"127.", "0x7f", "2130706433", "0177."}, func(p string) bool { return strings.HasPrefix(host, p) }) {
		return true
	}
	if slices.ContainsFunc(model.ReservedNames(true), func(r string) bool { return host == r || strings.HasSuffix(host, "."+r) }) {
		return true // the special-use and internal names that the product refuses: .internal, .local...
	}
	return slices.ContainsFunc(hostReservedNames, func(r string) bool { return host == r || strings.HasSuffix(host, "."+r) })
}

// ipReserved reports whether an address is loopback, private, link-local, unspecified or in a
// documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
func ipReserved(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, cidr := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		if _, n, _ := net.ParseCIDR(cidr); n.Contains(ip) {
			return true
		}
	}
	return false
}

// documentedHosts are the real host names that a file of the repository may carry, each with its
// reason. A name that is not reserved and is not here fails the scan. The file is "*" (any file),
// a path, a directory ending in "/", or a suffix such as ".go"; the host covers its subdomains.
var documentedHosts = []struct{ file, host, why string }{
	// What the texts cite: the publications of the regulations and of the standards, and the
	// identifiers that the specifications define as URIs.
	{"*", "europa.eu", "the official publications of the European Union that the texts cite (regulations, guides)"},
	{"*", "etsi.org", "ETSI: the documents that the texts cite, and the URIs that ETSI TS 119 475 defines as identifiers (uri.etsi.org)"},
	{"*", "w3.org", "W3C: an XML namespace and the specifications that the texts cite"},
	{"*", "openid.net", "OpenID Foundation: the specifications that the pages cite"},

	{"*", "creativecommons.org", "the address of a licence text"},
	{"*", "scripts.sil.org", "the address of the Open Font License"},
	{"docs/i18n/", "gov.gr", "the Greek government guides that the translation glossary cites"},
	{"docs/i18n/", "unicode.org", "the Unicode data file that the glossary cites"},
	{"docs/i18n/", "aka.ms", "the style guide that the glossary cites"},
	{"docs/i18n/", "microsoft.com", "the style guide that the glossary cites"},
	{"docs/i18n/", "dpa.gr", "the Greek data-protection authority, as a glossary entry"},
	{"docs/REFERENCES.md", "githubusercontent.com", "the address of a cited source file"},
	// Tools and dependencies of the project.
	{".go", "github.com", "a module path or an address of a dependency named in a comment or a message"},
	{".go", "golang.org", "a module path or the Go documentation named in a comment or a message"},

	{".go", "go.uber.org", "a module path named in a comment or a message"},
	{".go", "sslmate.com", "a module path named in a comment or a message"},

	{"docs/", "github.com", "the address of a dependency or of a cited project"},
	{"pkg/ui/static/idakto/fonts/", "github.com", "the address of a font project in its licence text"},
	{"docker/keycloak/compose.yaml", "quay.io", "the registry of the Keycloak container image"},
	{"docs/NOTIFICATIONS.md", "axllent.org", "the mail catcher that the documentation recommends"},

	{"pkg/ui/static/idakto/tokens.css", "idakto.com", "the site that the brand colours were taken from"},
	// Identity providers that the configuration names by default, and a client identifier of the
	// shape that one of them issues.
	{"pkg/config/", "login.microsoftonline.com", "the issuer address of the Microsoft identity platform, as the default of its sign-in"},
	{"pkg/config/", "accounts.google.com", "the issuer address of Google sign-in, as the default of its sign-in"},
	{"docs/AUTH.md", "login.microsoftonline.com", "the issuer address of the Microsoft identity platform"},
	{"docs/AUTH.md", "accounts.google.com", "the issuer address of Google sign-in"},
	{"pkg/oidc/google_test.go", "googleusercontent.com", "the shape of a Google client identifier, with a zero number"},
	// The data-protection authorities that the form proposes and that the demonstration data names.
	{"pkg/ui/static/js/new-request.js", "cnil.fr", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "garanteprivacy.it", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "dpa.gr", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "bfdi.bund.de", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "autoriteprotectiondonnees.be", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "autoriteitpersoonsgegevens.nl", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "aepd.es", "a data-protection authority that the form proposes, with its public address"},
	{"pkg/ui/static/js/new-request.js", "cnpd.public.lu", "a data-protection authority that the form proposes, with its public address"},
	{"data/seed/", "cnil.fr", "the data-protection authority that the demonstration organisations name, with its public address"},
	{"testvectors/", "cnil.fr", "the data-protection authority that the demonstration organisations name, with its public address"},
	{"pkg/ui/supervisory_default_test.go", "cnil.fr", "the test says that the page does not name this authority by default"},
	{"pkg/i18n/locales/", "defenseurdesdroits.fr", "the competent authority that the legal text names, with its public address"},
}

func hostDocumented(file, host string, used []bool) bool {
	host = strings.ToLower(host)
	for i, d := range documentedHosts {
		if (d.file == "*" || d.file == file || strings.HasSuffix(d.file, "/") && strings.HasPrefix(file, d.file) || strings.HasPrefix(d.file, ".") && strings.HasSuffix(file, d.file)) && (host == d.host || strings.HasSuffix(host, "."+d.host)) {
			used[i] = true
			return true
		}
	}
	return false
}

// bareHostTLDs are the top-level names under which a host written without a scheme is read.
const bareHostTLDs = "com|net|org|fr|eu|gr|de|es|it|nl|be|uk|io|biz|dev|gov|edu|ch|pt|ie|lu|pl|cz|se|dk|fi|us|ca|ru|cn|jp|br|au|tv|cloud|tech|online|site|xyz"

var (
	// A URL: a scheme, then the host (after an optional user), up to a port, a path or a quote.
	urlHost = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:[^/\s@"'<>` + "`" + `]*@)?(\[[0-9a-f:]+\]|[a-z0-9.\-%{}$*]*)`)
	// A host name on its own: labels, then a top-level name of bareHostTLDs, not followed by a
	// letter, a digit or a name character (so that "a.com.json" or "x.go" is not read as a host).
	bareHost = regexp.MustCompile(`(?:^|[^\p{L}\p{N}.@_/\\-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:` + bareHostTLDs + `))(?:[^\p{L}\p{N}_.-]|\.(?:[^\p{L}\p{N}]|$)|-(?:[^\p{L}\p{N}]|$)|$)`)
)

// hostsIn returns the host names that a line writes, in URLs and on their own, without the host
// part of an e-mail address (judged apart) and without a placeholder that is not a name.
func hostsIn(line string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.Trim(strings.ToLower(h), ".")
		if h == "" || !strings.Contains(h, ".") && net.ParseIP(h) == nil || seen[h] || strings.ContainsAny(h, "{}$*%") && !strings.Contains(h, ".") {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range urlHost.FindAllStringSubmatch(line, -1) {
		add(strings.Trim(m[1], "[]"))
	}
	for _, m := range bareHost.FindAllStringSubmatch(line, -1) {
		add(m[1])
	}
	return out
}

// A telephone number: international (+, a country code, groups of digits) or French national
// (0, then nine digits in groups).
var (
	phoneInternational = regexp.MustCompile(`(?:^|[^0-9A-Za-z+/=_.-])(\+[1-9][0-9]{0,2}(?:[ .\-]?\(?[0-9]{1,4}\)?){2,6})(?:[^0-9]|$)`)
	phoneNational      = regexp.MustCompile(`(?:^|[^0-9A-Za-z+/=_.\-])(0[1-9](?:[ .\-]?[0-9]{2}){4})(?:[^0-9]|$)`)
)

// phonesIn returns the telephone numbers that a line writes, as written.
func phonesIn(line string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{phoneInternational, phoneNational} {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			if len(digitsOf(m[1])) >= 9 && digitsOf(m[1]) != "0123456789" { // the digits in order are not a number
				out = append(out, m[1])
			}
		}
	}
	return out
}

func digitsOf(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// frenchFictionPrefixes are the ranges that the French regulator reserves for fiction, written as
// the nine digits after the leading 0 (the area, then the first digits): 01 99 00, 02 61 91,
// 03 53 01, 04 65 71, 05 36 49 and 06 39 98 xx xx; 100000000 is the placeholder that the tests of
// the format already use.
var frenchFictionPrefixes = []string{"19900", "26191", "35301", "46571", "53649", "63998"}

// phoneIsFiction reports whether a number is in a range reserved for fiction: the French ranges
// (in national form or after +33), +1 555 01xx (North America), or a number that the tests of the
// format document (the digits 100000000 after +33).
func phoneIsFiction(num string) bool {
	d := digitsOf(num)
	switch {
	case strings.HasPrefix(num, "+33"):
		d = strings.TrimPrefix(d, "33")
		d = strings.TrimPrefix(d, "0") // +33 (0)1 ... is read too
	case strings.HasPrefix(num, "+1") && !strings.HasPrefix(num, "+1 0"):
		rest := strings.TrimPrefix(d, "1")
		return len(rest) == 10 && rest[3:6] == "555" && rest[6:8] == "01"
	case strings.HasPrefix(num, "+"):
		return false // another country: no range is documented
	default:
		d = strings.TrimPrefix(d, "0")
	}
	if d == "100000000" {
		return true
	}
	return slices.ContainsFunc(frenchFictionPrefixes, func(p string) bool { return strings.HasPrefix(d, p) })
}

// goProse keeps the comments and the literals of a Go source and blanks the code, line for line:
// a field access such as s.at or a package selector such as big.Int is not a host name.
func goProse(src string) string {
	out := []byte(src)
	for i, c := range out {
		if c != '\n' {
			out[i] = ' '
		}
	}
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var sc scanner.Scanner
	sc.Init(file, []byte(src), nil, scanner.ScanComments)
	for {
		pos, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT || tok == token.STRING || tok == token.CHAR {
			off := file.Offset(pos)
			copy(out[off:], src[off:off+len(lit)])
		}
	}
	return string(out)
}

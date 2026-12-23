// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package i18n

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// Nothing has been certified or audited, and an instance is an official register only when a Member
// State designates it. No text of the catalogue, in any language, may claim a conformity, a
// certification, an audit result or an official status: it says that the software implements or
// follows a specification, and that an operator publishes its own statements.
func TestCatalogueMakesNoClaimOfConformityOrAudit(t *testing.T) {
	banned := []*regexp.Regexp{
		regexp.MustCompile(`\b100 ?%`),
		// English
		regexp.MustCompile(`(?i)\bcompliant (with )?(the )?(regulations?|eidas|etsi|rfc|cir)\b`),
		regexp.MustCompile(`(?i)\b(etsi|eidas|rfc)[^.]*\bcompliant\b`),
		regexp.MustCompile(`(?i)\bcompliant (crl|catalogue)\b`),
		regexp.MustCompile(`(?i)\bofficial register\b`),
		regexp.MustCompile(`(?i)(partially|fully) compliant`),
		regexp.MustCompile(`(?i)\bcompliance status\b`),
		regexp.MustCompile(`(?i)\b(0|no|zero) (critical|serious)`),
		regexp.MustCompile(`(?i)\bcontrast ratios compliant\b`),
		regexp.MustCompile(`(?i)\bwas assessed with\b`),
		regexp.MustCompile(`(?i)\bfull keyboard navigation\b`),
		// French
		regexp.MustCompile(`(?i)\bconformes? (à|aux|au) (la |l'|les )?(ETSI|RFC|règlements?|eIDAS)`),
		regexp.MustCompile(`(?i)\bconformité (ETSI|eIDAS)`),
		regexp.MustCompile(`(?i)\bconforme eIDAS`),
		regexp.MustCompile(`(?i)\bregistre officiel\b`),
		regexp.MustCompile(`(?i)(partiellement|totalement) conforme`),
		regexp.MustCompile(`(?i)\bétat de conformité\b`),
		regexp.MustCompile(`(?i)\bconformes? aux critères de niveau\b`),
		regexp.MustCompile(`(?i)\bconformément à l'article 47\b`),
		regexp.MustCompile(`(?i)\bCRL conforme\b`),
		regexp.MustCompile(`(?i)\bprise en charge complète\b`),
		// Greek
		regexp.MustCompile(`Επίσημο μητρώο`),
		regexp.MustCompile(`Συμμόρφωση με (ETSI|eIDAS)`),
		regexp.MustCompile(`Σύμφωνη με τους κανονισμούς`),
		regexp.MustCompile(`Σύμφωνο με τα (ETSI|RFC)`),
		regexp.MustCompile(`σύμφωνα με το (ETSI|RFC)`),
		regexp.MustCompile(`μερική συμμόρφωση`),
		regexp.MustCompile(`Κατάσταση συμμόρφωσης`),
		regexp.MustCompile(`Πλήρης υποστήριξη πλοήγησης`),
	}
	// allowed: texts that match a pattern for a reason that is not a claim.
	allowed := map[string]string{
		"legal.notice.nature_message": "says that the demonstrator is NOT the official production register",
	}
	c := Default()
	for _, lang := range c.Langs() {
		for _, key := range c.Keys() {
			m := c.msgs[lang][key]
			if m == nil || allowed[key] != "" {
				continue
			}
			for _, text := range m.Texts() {
				for _, re := range banned {
					if re.MatchString(text) {
						t.Errorf("[%s] %s claims a conformity, a certification, an audit result or an official status (%s): %q", lang, key, re, text)
					}
				}
			}
		}
	}
}

// claimStems are the word stems of the statements that a demonstrator cannot back: a guarantee, a
// certification, an official status, an audit, a conformity, non-repudiation. They are searched
// in every text that a reader sees (the three catalogues, the templates of every theme, the
// scripts of the pages and the shell scripts, the string literals of the Go files that write
// pages, reasons and messages, the README files and the documents), whatever the sentence around
// them. A legitimate use is listed in claimAllowed with its reason: the exception must match the
// words of the stem itself, so a claim written next to an allowed phrase is still found. The
// glossaries of the translation review (docs/i18n) and the third-party licence texts are not
// scanned: they quote the official texts and licences.
var claimStems = []*regexp.Regexp{
	// English
	regexp.MustCompile(`(?i)\bguarant\p{L}*`),
	regexp.MustCompile(`(?i)\bcertif\p{L}*`),
	regexp.MustCompile(`(?i)\bofficial\p{L}*`),
	regexp.MustCompile(`(?i)\baudited\b`),
	regexp.MustCompile(`(?i)\bcomplian\p{L}*`),
	regexp.MustCompile(`(?i)\bcompl(?:y|ies|ied|ying)\b`),
	regexp.MustCompile(`(?i)\bin conformity\b|\bconformity\b|\bconform(?:s|ed|ing)? (?:to|with)\b`),
	regexp.MustCompile(`(?i)\baccredit\p{L}*`),
	regexp.MustCompile(`(?i)\bnon-repudiation\b`),
	// French
	regexp.MustCompile(`(?i)\bgarant\p{L}*`),
	regexp.MustCompile(`(?i)\bofficiel\p{L}*`),
	regexp.MustCompile(`(?i)\baudité\p{L}*`),
	regexp.MustCompile(`(?i)\bconformes?\b|\bconformité\p{L}*`),
	regexp.MustCompile(`(?i)\baccrédit\p{L}*`),
	regexp.MustCompile(`(?i)\bnon-répudiation\b`),
	// Greek
	regexp.MustCompile(`(?i)εγγυ\p{L}*`),
	regexp.MustCompile(`(?i)πιστοποι\p{L}*`),
	regexp.MustCompile(`(?i)επίσημ\p{L}*`),
	regexp.MustCompile(`(?i)ελεγμέν\p{L}*|ελεγχθ\p{L}*`),
	regexp.MustCompile(`(?i)συμμορφ\p{L}*`),
	regexp.MustCompile(`(?i)διαπιστευμέν\p{L}*|διαπίστευσ\p{L}*`),
	regexp.MustCompile(`(?i)(?:^|[^\p{L}])σύμφων(?:ος|η|ο|οι|ες)\s+με(?:[^\p{L}]|$)`),
	regexp.MustCompile(`(?i)αποποίηση\p{L}*`),
}

// claimProductTerms are removed from a text before the stems are searched: they are the names of
// what the product issues, not statements about it. A "certificate" is a certificate (and
// "certificat" in French, "πιστοποιητικό" in Greek); a "certification authority" is the body that
// issues them. "Certified", "certification" alone, "guarantee" and the rest stay visible.
var claimProductTerms = regexp.MustCompile(`(?i)certificat(?:e|es|s)?(?:[^\p{L}]|$)|\bcertificate(?:Id|Chain)\b|πιστοποιητικ\p{L}*|\bcertification (authorit(y|ies)|chains?|polic(y|ies))\b|\bautorités? de certification\b|\bchaînes? de certification\b|\bαρχ(ή|ές|ών|ής) πιστοποίησης\b`)

type claimAllowedUse struct {
	scope  string // a catalogue key, a path relative to the repository root, or "*" for any text
	phrase *regexp.Regexp
	why    string
}

func allow(scope, phrase, why string) claimAllowedUse {
	return claimAllowedUse{scope, regexp.MustCompile(`(?i)` + phrase), why}
}

// claimAllowed lists the legitimate uses of a stem, each as narrow as it can be: a phrase, and
// the one text (a catalogue key in any language, or a file) where it stands. Every entry must
// match at least once, so that a list that is no longer needed shrinks.
var claimAllowed = []claimAllowedUse{
	// What a field is called in the regulation: "official name", "official website"...
	allow("*", `official (names?|e-?mail|phone|website|url|identifiers?|postal address|domain name|identity|electronic|legal identifiers|contacts?|proper names|names of authorities|form of the provider|sources? insee|text of the means)`, "the field of an organisation's identity, as the regulation names it"),
	allow("*", `(nom|identifiant|identité|adresse [a-zé]+|numéro de téléphone|site( web)?|url|coordonnées électroniques|moyen de contact électronique|source|contacts électroniques|nom de domaine|identifiants légaux|identifiants) officiel(le|s|les)?\b|officielles? (url|adresse)|(IDENTIFIANTS LÉGAUX|SITE WEB) OFFICIELS?`, "the same fields, in French"),
	allow("*", `επίσημ\p{L}* (επωνυμία|διεύθυνση|αριθμός|ηλεκτρονικ|ιστότοπ|αναγνωριστικ|ταυτότητ|πηγή|ταχυδρομική|όνομα|URL|καταχωρίσεις)|(επίσημ|Επίσημ)\p{L}* (ονομα|όνομα) τομέα|Επίσημα ηλεκτρονικά στοιχεία|επίσημης πηγής|της αρχής προστασίας|URL του επίσημου ιστότοπου`, "the same fields, in Greek"),
	allow("*", `official journal`, "the name of the publication of the regulations"),
	// A statement that the software is not what the word says.
	allow("legal.notice.nature_message", `not the official government|ne constitue pas le registre officiel|δεν αποτελεί το επίσημο`, "says that the demonstrator is not the official register"),
	allow("legal.notice.nature_title", `non officiel|μη επίσημ`, "says that the service is unofficial"),
	allow("notify.demo_tag", `non officiel|μη επίσημ`, "says that the service is unofficial"),
	allow("theme.notice.text", `non officiel|μη επίσημ`, "says that the service is unofficial"),
	allow("legal.accessibility.status_title", `not audited|non audité|δεν έχει ελεγχθεί`, "says that no audit was done"),
	allow("server.title.accessibility", `not audited|non audité|δεν έχει ελεγχθεί`, "says that no audit was done"),
	allow("theme.footer.accessibility", `not audited|non audité|δεν έχει ελεγχθεί`, "says that no audit was done"),
	allow("theme.footer.demonstrator", `not a certified product|n'est pas un produit certifié|δεν αποτελεί πιστοποιημένο προϊόν`, "says that the software is not certified"),
	allow("legal.accessibility.lead", `does not claim conformity|ne revendique pas de conformité`, "says that no conformity is claimed"),
	allow("legal.accessibility.status_message", `no level of conformity|aucun niveau de conformité`, "says that no level is declared"),
	allow("README.md", `not a certified product|no certification, conformity assessment|statement of conformity|becomes an official register only when|23 official languages`, "the status box says what the project is not; the licence text names the languages"),
	allow("docs/AUDIT.md", `does not by itself give non-repudiation`, "says what the chain does not give"),
	allow("operator.instruction.criterion_1", `official source \(INSEE`, "what the operator checks the identity against: a register kept by the State"),
	allow("legal.policy.doc_no_double_registration", `επίσημη δέσμευση`, "Greek for a formal commitment, not an official status"),
	allow("operator.wrp.prop_prior_notice", `επίσημη όχληση`, "Greek for a formal notice, not an official status"),
	allow("docs/NOTIFICATIONS.md", `is not an official service`, "says that the service is unofficial"),
	// The grounds of a decision, as the regulation names them, and the relying party's own duties.
	allow("docs/WORKFLOW.md", `Non-compliance with the registration policy`, "a ground for a measure, Article 9(2)(b)"),
	allow("legal.access_policy.reporting_text", `non-compliant behaviour|comportement non conforme|μη σύμφωνη συμπεριφορά`, "what a relying party's user may report"),
	allow("legal.access_policy.commitment_heading", `compliance with the registered scope`, "the commitment of a relying party"),
	allow("legal.policy.lead", `compliance with Article 4|conformité à l'article 4`, "the conditions of the regulation"),
	allow("legal.policy.not_preauthorised_message", `ex-post compliance check|contrôle de conformité a posteriori`, "what the competent authorities do"),
	allow("declarant.request.refusal.default_reason", `not compliant with the requirements|non conforme aux exigences|δεν συμμορφώνεται με τις απαιτήσεις`, "the default reason of a refusal by an operator"),
	allow("newreq.dpa.no_other_oath", `I certify under oath|Je certifie sur l'honneur|Βεβαιώνω`, "the declarant's own statement"),
	// What a certificate certifies: the verb of the product.
	allow("operator.wrp.renewal_held_intro", `content it certified|contenu qu'il certifiait|certifiaient|they certified|πιστοποιούσ`, "what a registration certificate attests"),
	allow("operator.instruction.measure_changed_note", `would certify|certifierait|θα πιστοποιούσε`, "what a registration certificate would attest"),
	allow("docs/TEST-API.md", `the WRPAC certifies`, "an access certificate attests the key of the request"),
	allow("docs/WORKFLOW.md", `attestations a provider certificate certifies|does not certify the requested key|What the access certificate certifies, and what it does not`, "what a certificate attests, and what it does not"),
	allow("docs/AUTH.md", `Official Microsoft Learn source`, "the title of a cited source"),
	allow("docs/AUTH.md", `audited as`, "written to the audit log"),
	allow("docs/WORKFLOW.md", `(withdrawal|rebase) is audited \(`, "written to the audit log"),
	allow("docs/I18N.md", `official (Greek versions|French version)|nom officiel|as it appears in an official registration system`, "the glossary of the official texts of the regulations"),
	allow("docs/IHM.md", `official identifiers`, "the field of an organisation's identity"),
	allow("docs/WORKFLOW.md", `1 official name|change of official name`, "the fields of an organisation's identity"),
	allow("pkg/api/openapi.go", `official name`, "the field searched"),
	allow("pkg/api/testapi_spec.go", `WRPAC then certifies this key`, "an access certificate attests the key of the request"),
	allow("pkg/crypto/wrpac_verify.go", `does not certify the requested public key`, "an access certificate attests the key of the request"),
	allow("pkg/issuance/apply.go", `cannot certify a CSR`, "the issuer of access certificates cannot sign a request for one"),
	allow("pkg/issuance/periodic.go", `not the one it certified`, "what a registration certificate attested"),
	allow("pkg/issuance/targets.go", `Certified content changed`, "the reason of a revocation: the content that the registration certificate attested has changed"),
	allow("pkg/db/config.go", `encryption not guaranteed`, "the message says that a connection mode does not give a guarantee"),
	allow("pkg/dcqlcheck/checker.go", `references a non-compliant credential`, "the explanation of a rule of the check of a query; the test vectors pin it"),
	allow("pkg/validator/fields.go", `certified_values_valid`, "the identifier of an automatic check"),
	allow("pkg/ui/static/js/new-request.js", `Garante per la protezione dei dati personali|garanteprivacy`, "the name and the address of the Italian data-protection authority"),
}

// lined is a text that a reader sees, with the line of the file that each byte comes from, so that a
// finding names its line even after the text has been normalised.
type lined struct {
	text string
	line []int // line[i] is the 1-based line of text[i]
}

func (l lined) lineAt(offset int) int {
	if offset < 0 || offset >= len(l.line) {
		return 0
	}
	return l.line[offset]
}

// linedPlain is a text that starts at line 1 of its origin.
func linedPlain(text string) lined {
	line := make([]int, len(text))
	n := 1
	for i := 0; i < len(text); i++ {
		line[i] = n
		if text[i] == '\n' {
			n++
		}
	}
	return lined{text, line}
}

// Inline markup does not break a word for the reader: "compl<b>iant</b>" reads as one word. Any
// other tag separates words. A tag is read only when it looks like one (a name, then attributes).
var (
	htmlTag    = regexp.MustCompile(`^</?[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z:_@-][\w:.@-]*(?:=(?:"[^"]*"|'[^']*'|[^\s"'<>=]+))?)*\s*/?>`)
	htmlComent = regexp.MustCompile(`^<!--[\s\S]*?-->`)
	htmlEntity = regexp.MustCompile(`^&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});`)
	inlineTags = map[string]bool{"a": true, "abbr": true, "b": true, "bdi": true, "bdo": true, "cite": true, "code": true, "dfn": true, "em": true, "font": true, "i": true, "kbd": true, "mark": true, "q": true, "s": true, "samp": true, "small": true, "span": true, "strong": true, "sub": true, "sup": true, "u": true, "var": true, "wbr": true}
)

// invisible reports whether a rune is shown as nothing: a soft hyphen, a zero-width or a direction
// mark, a joiner, a word joiner, a byte-order mark.
func invisible(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x034F, r == 0x180E, r == 0xFEFF, r == 0x061C:
		return true
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x206F:
		return true
	}
	return false
}

// normalise turns the source of a text into what a reader reads, for the matching: the entities
// are decoded (&shy;, &#173;, &eacute;), the inline tags are dropped without a gap, the other tags
// become a space, and the invisible characters and the non-breaking spaces are removed or turned
// into spaces. A claim cut by markup or by a soft hyphen is found whole.
func normalise(in lined) lined {
	src := in.text
	out := make([]byte, 0, len(src))
	lines := make([]int, 0, len(src))
	put := func(s string, line int) {
		for i := 0; i < len(s); i++ {
			out = append(out, s[i])
			lines = append(lines, line)
		}
	}
	for i := 0; i < len(src); {
		line := in.line[i]
		switch c := src[i]; {
		case c == '<':
			if m := htmlComent.FindString(src[i:]); m != "" {
				put(" ", line)
				i += len(m)
				continue
			}
			if m := htmlTag.FindString(src[i:]); m != "" {
				name := strings.ToLower(strings.TrimLeft(m[1:], "/"))
				name = name[:strings.IndexAny(name+" ", " \t\r\n/>")]
				if !inlineTags[name] {
					put(" ", line)
				}
				i += len(m)
				continue
			}
		case c == '&':
			if m := htmlEntity.FindString(src[i:]); m != "" {
				decoded := html.UnescapeString(m)
				if decoded != m {
					for _, r := range decoded {
						switch {
						case invisible(r):
						case r == 0xA0 || r == 0x2009 || r == 0x202F:
							put(" ", line)
						default:
							put(string(r), line)
						}
					}
					i += len(m)
					continue
				}
			}
		}
		r, size := utf8.DecodeRuneInString(src[i:])
		switch {
		case invisible(r):
		case r == 0xA0 || r == 0x2009 || r == 0x202F:
			put(" ", line)
		default:
			put(src[i:i+size], line)
		}
		i += size
	}
	return lined{string(out), lines}
}

// templateAction is a {{ ... }} action of a template. Its code is not text for the reader, but a
// string literal that it holds is: {{ template "box" "Fully compliant" }} shows its argument.
var (
	templateAction = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	actionLiteral  = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`")
	keyLike        = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.\-/]*$`)
)

// templateText blanks the code of every action of a template and keeps the string literals that
// read as text: one that holds a space or a capital letter, or any other that is not a key of the
// catalogue or an identifier of the lowercase "a.b_c" shape. It keeps every byte in place.
func templateText(src string, isKey func(string) bool) string {
	return templateAction.ReplaceAllStringFunc(src, func(action string) string {
		out := []byte(strings.Repeat(" ", len(action)))
		for i := range action {
			if action[i] == '\n' {
				out[i] = '\n'
			}
		}
		for _, loc := range actionLiteral.FindAllStringIndex(action, -1) {
			lit := action[loc[0]+1 : loc[1]-1]
			if isKey(lit) || (keyLike.MatchString(lit) && strings.ContainsAny(lit, "._/-")) {
				continue
			}
			copy(out[loc[0]+1:], lit)
		}
		return string(out)
	})
}

// goLiterals returns the string literals of a Go source, one per line of the result, each with the
// line of the file where it starts. The code and the comments are not read.
func goLiterals(file, source string) (lined, error) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, source, 0)
	if err != nil {
		return lined{}, err
	}
	var text strings.Builder
	var lines []int
	ast.Inspect(parsed, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil {
				start := fset.Position(lit.Pos()).Line
				for i := 0; i < len(s); i++ {
					text.WriteByte(s[i])
					lines = append(lines, start)
					if s[i] == '\n' {
						start++
					}
				}
				text.WriteByte('\n')
				lines = append(lines, start)
			}
		}
		return true
	})
	return lined{text.String(), lines}, nil
}

// claimKinds are the files whose text a reader sees, by extension.
var claimExtensions = map[string]bool{".go": true, ".html": true, ".js": true, ".mjs": true, ".sh": true, ".css": true, ".md": true}

// claimNotRead lists what the walk of the tree leaves out, each with its reason. A directory ends
// with "/"; the rest are files. The paths that stay out of the public copy are added by
// a test file that stays out with them. The directories whose name starts with a dot, node_modules and
// vendor are never read.
var claimNotRead = []struct{ path, why string }{
	{"docs/i18n/", "the glossaries and the review sheets of the translation quote the official texts"},
	{"spec/ts5/", "the specifications are copied from their source"},
	{"THIRD-PARTY-NOTICES.md", "the licence texts of the dependencies"},
	{"pkg/ui/static/idakto/fonts/", "the licence texts of the fonts"},
	{"cmd/i18n/", "the translation tool holds the lists of words that it checks for"},
	{"pkg/i18n/lint/", "the linter holds the lists of words that it checks for"},
}

// claimTexts returns every text that a reader sees, by origin: the catalogue entries by language
// and key, then the files of the tree (a path relative to the repository root): the documents, the
// templates, the scripts of the pages, the shell scripts, the style sheets and the string literals
// of every Go file that is not a test.
func claimTexts(t *testing.T) map[string]lined {
	t.Helper()
	out := map[string]lined{}
	c := Default()
	keys := map[string]bool{}
	for _, key := range c.Keys() {
		keys[key] = true
	}
	for _, lang := range c.Langs() {
		for _, key := range c.Keys() {
			if m := c.msgs[lang][key]; m != nil {
				out["["+lang+"] "+key] = linedPlain(strings.Join(m.Texts(), "\n"))
			}
		}
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if e.IsDir() {
			if n := e.Name(); rel != "." && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "vendor") {
				return filepath.SkipDir
			}
			for _, x := range claimNotRead {
				if strings.HasSuffix(x.path, "/") && rel+"/" == x.path {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !claimExtensions[filepath.Ext(rel)] || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		for _, x := range claimNotRead {
			if rel == x.path {
				return nil
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text, err := readerText(rel, string(b), func(k string) bool { return keys[k] })
		if err != nil {
			return err
		}
		out[rel] = text
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// readerText returns the text that a reader sees in a file: the string literals of a Go file, the
// text and the string arguments of a template, the whole of the other files.
func readerText(rel, source string, isKey func(string) bool) (lined, error) {
	switch {
	case strings.HasSuffix(rel, ".go"):
		return goLiterals(rel, source)
	case strings.HasSuffix(rel, ".html"):
		return linedPlain(templateText(source, isKey)), nil
	}
	return linedPlain(source), nil
}

// coveringExceptions returns, for each exception that applies to the origin, the spans of the text
// that it matches. A stem is excused only when an exception matches the stem itself (the phrase
// holds the stem), never because an allowed phrase stands somewhere near it.
func coveringExceptions(origin, text string) map[int][][]int {
	spans := map[int][][]int{}
	for i, a := range claimAllowed {
		if a.scope == "*" || a.scope == origin || strings.HasSuffix(origin, " "+a.scope) {
			if m := a.phrase.FindAllStringIndex(text, -1); m != nil {
				spans[i] = m
			}
		}
	}
	return spans
}

// claimsIn returns the stems of a text that read as a claim and that no exception excuses; it
// marks in used the exceptions that excused one. The text is the source of what a reader sees: it
// is normalised first (see normalise), so a word cut by markup or by a soft hyphen is found.
func claimsIn(origin, text string, used []bool) []string {
	return claimsInLined(origin, linedPlain(text), used)
}

func claimsInLined(origin string, raw lined, used []bool) []string {
	in := normalise(raw)
	text := in.text
	// The product terms are blanked out, not removed: the stems are searched in the masked
	// text and the exceptions in the real one, at the same positions.
	masked := claimProductTerms.ReplaceAllStringFunc(text, func(m string) string { return strings.Repeat(" ", len(m)) })
	spans := coveringExceptions(origin, text)
	var found []string
	for _, re := range claimStems {
		for _, loc := range re.FindAllStringIndex(masked, -1) {
			allowed := false
			for i, matches := range spans {
				for _, m := range matches {
					if m[0] < loc[1] && loc[0] < m[1] {
						allowed, used[i] = true, true
					}
				}
			}
			if !allowed {
				from, to := max(loc[0]-50, 0), min(loc[1]+50, len(text))
				for from > 0 && !utf8.RuneStart(text[from]) {
					from--
				}
				for to < len(text) && !utf8.RuneStart(text[to]) {
					to++
				}
				found = append(found, fmt.Sprintf("line %d: %q reads as a claim: …%s…", in.lineAt(loc[0]), text[loc[0]:loc[1]], strings.ReplaceAll(text[from:to], "\n", " ")))
			}
		}
	}
	return found
}

// claimHint says what to do with a finding.
const claimHint = `reword the sentence so that it claims nothing; or, if the words are not a claim, add to claimAllowed (pkg/i18n/claims_test.go) an entry allow(scope, ` + "`the words`" + `, "why"), where the scope is the file or the catalogue key and the words are the narrowest phrase that holds the term`

// No text that a reader sees claims a guarantee, a certification, an audit, a conformity, an
// official status or non-repudiation: the software implements or follows a specification, and an
// operator publishes its own statements. The scan is by word stem, so a new sentence of the same
// kind is caught, not only the sentences that were once written.
//
// What it cannot see: a text that the code builds (a concatenation, a format verb such as
// fmt.Sprintf("%s is compliant", x), a value computed at run time) is a set of pieces, and each
// literal is read alone; a claim made of words that are written in separate literals is not seen,
// and neither is one that is written in a language, an image or a file of a kind that is not read
// (see claimExtensions and claimNotRead); the comments of the Go code are not read.
func TestTextsMakeNoClaimByStem(t *testing.T) {
	texts := claimTexts(t)
	origins := make([]string, 0, len(texts))
	for o := range texts {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	used := make([]bool, len(claimAllowed))
	for _, origin := range origins {
		for _, found := range claimsInLined(origin, texts[origin], used) {
			t.Errorf("%s, %s\n\tto fix: %s", origin, found, claimHint)
		}
	}
	for i, a := range claimAllowed {
		if !used[i] {
			t.Errorf("the exception for %q (%s) matches nothing: remove it", a.scope, a.why)
		}
	}
}

// The scan reads the files that it must read: every kind of text, in every package that writes
// to a reader, and a clean tree passes.
func TestClaimScanReadsTheWholeTree(t *testing.T) {
	texts := claimTexts(t)
	for _, want := range []string{
		"README.md", "docs/WORKFLOW.md", "pkg/ui/templates/", "pkg/ui/static/js/", "pkg/ui/static/style.css", "pkg/ui/static/idakto/idakto.css",
		"scripts/smoke-test.sh", "scripts/setup-keycloak.sh", "scripts/i18n-captures.mjs", "docker/keycloak/entrypoint.sh",
		"pkg/api/", "pkg/ui/", "pkg/validator/", "pkg/notify/", "pkg/workflow/",
		"pkg/issuance/", "pkg/model/", "pkg/auth/", "pkg/oidc/", "pkg/crypto/", "cmd/server/",
	} {
		found := false
		for origin := range texts {
			if strings.HasPrefix(origin, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("the scan reads no file under %q", want)
		}
	}
	for origin := range texts {
		if strings.HasSuffix(origin, "_test.go") {
			t.Errorf("the scan reads %s, which it must leave out", origin)
		}
	}
}

// Planted samples: each of these is a claim in a form that was once missed, and the scan must
// find it; the clean sentences next to them must pass.
func TestClaimScanSeesWhatItMustSee(t *testing.T) {
	isKey := func(k string) bool { return k == "legal.policy.lead" }
	const goHead = "package p\nfunc f() string {\n\treturn "
	for _, c := range []struct {
		name, origin, source string
		want                 string // a term that must be found; "" when the sample is clean
	}{
		{"word cut by an inline tag", "pkg/ui/templates/x.html", `<p>This service is compl<b>iant</b> with the rules.</p>`, "compl"},
		{"word cut by a soft hyphen", "README.md", "The registrar guaran\u00adtees the result.", "guaran"},
		{"word cut by an entity", "README.md", "The registrar guaran&shy;tees the result, and is cert&#173;ified.", "guaran"},
		{"word cut by a zero-width space", "README.md", "A cert\u200bified product.", "certif"},
		{"word cut by a tag with attributes", "pkg/ui/templates/x.html", `an <span class="x">offi</span>cial register`, "offi"},
		{"accented entity", "pkg/ui/templates/x.html", `un registre offici&eacute;l`, ""},
		{"block tags separate words", "pkg/ui/templates/x.html", `<p>fully</p><p>sure</p> and <li>cert</li><li>ain</li>`, ""},
		{"text given as an argument", "pkg/ui/templates/x.html", `{{ template "box" "Fully compliant with ETSI" }}`, "compliant"},
		{"text given as an argument, raw string", "pkg/ui/templates/x.html", "{{ template \"box\" `This is an official register` }}", "official"},
		{"key given as an argument", "pkg/ui/templates/x.html", `{{ t "legal.policy.lead" }} {{ template "box" "a.b_c" }} {{ if eq .Role "operator" }}x{{ end }}`, ""},
		{"go literal in issuance", "pkg/issuance/x.go", goHead + `"The certificate is guaranteed"` + "\n}\n", "guarant"},
		{"go literal in crypto", "pkg/crypto/x.go", goHead + "`accredited issuer`\n}\n", "accredited"},
		{"go code and comments are not read", "pkg/auth/x.go", "package p\n// guaranteed by the caller\nfunc guaranteed() {}\n", ""},
		{"style sheet", "pkg/ui/static/x.css", `.a::after { content: "Certified product"; }`, "Certified"},
		{"script", "scripts/setup-keycloak.sh", `echo "the register complies with the regulation"`, "complies"},
		{"in conformity with", "README.md", "Issued in conformity with the regulation.", "conformity"},
		{"complies with", "README.md", "It complies with Annex II.", "complies"},
		{"accredited", "README.md", "An accredited body.", "accredited"},
		{"French accredited", "README.md", "Un organisme accrédité.", "accrédit"},
		{"French in conformity", "README.md", "Émis en conformité avec le règlement, et conforme au texte.", "conformité"},
		{"Greek accredited", "README.md", "Διαπιστευμένος φορέας.", "Διαπιστευμέν"},
		{"Greek compliant with", "README.md", "Το σύστημα είναι σύμφωνο με το ETSI.", "σύμφωνο με"},
		{"Greek in accordance with is not a claim", "README.md", "Σύμφωνα με το άρθρο 4 του κανονισμού.", ""},
		{"clean", "README.md", "The registrar implements the specification and records what the operator decides.", ""},
	} {
		text, err := readerText(c.origin, c.source, isKey)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		used := make([]bool, len(claimAllowed))
		found := claimsInLined(c.origin, text, used)
		switch {
		case c.want == "" && len(found) > 0:
			t.Errorf("%s: a clean sample is reported: %v", c.name, found)
		case c.want != "" && !strings.Contains(strings.Join(found, "\n"), c.want):
			t.Errorf("%s: %q is not found (found: %v)", c.name, c.want, found)
		}
	}
	// The line of a finding is the line of the file, whatever was removed before it.
	text, _ := readerText("README.md", "one\n<b>two</b>\nthree\nguaran\u00adtee\n", isKey)
	if found := claimsInLined("README.md", text, make([]bool, len(claimAllowed))); len(found) != 1 || !strings.HasPrefix(found[0], "line 4:") {
		t.Errorf("the finding does not name line 4: %v", found)
	}
}

// An exception excuses the words of its own phrase, not the sentences that stand next to it: a
// claim added beside an allowed phrase is still found.
func TestClaimScanIsNotDefeatedByANeighbouringPhrase(t *testing.T) {
	for _, c := range []struct{ origin, text string }{
		{"README.md", "This is the official register of France."},
		{"README.md", "An instance becomes an official register only when a Member State designates it. This is the official register of France."},
		{"docs/WORKFLOW.md", "The registrar certifies that every organisation is compliant."},
		{"docs/AUDIT.md", "The registry is fully compliant with the official name field."},
		{"docs/AUDIT.md", "This registry is guaranteed and audited. Contact the official website."},
		{"pkg/api/openapi.go", "The registrar guarantees the official name."},
		{"README.md", "The registrar is the official registration system of France."},
		{"docs/I18N.md", "The registrar is the official registration system of France."},
	} {
		used := make([]bool, len(claimAllowed))
		if len(claimsIn(c.origin, c.text, used)) == 0 {
			t.Errorf("%s: %q passes the scan", c.origin, c.text)
		}
	}
	// And the phrase itself is still excused.
	used := make([]bool, len(claimAllowed))
	if got := claimsIn("docs/AUDIT.md", "Contact the official website.", used); len(got) != 0 {
		t.Errorf("an official website is a field of the identity: %v", got)
	}
}

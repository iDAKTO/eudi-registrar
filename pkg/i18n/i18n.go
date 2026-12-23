// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package i18n holds the registrar's translation catalogue: one directory per
// language (locales/<language>/), one JSON file per namespace (common, public,
// declarant, operator…), one stable key per text.
//
// English is the source language and the default language: its catalogue holds,
// for each key, the reference text, the context (where the text appears) and,
// where relevant, a maximum length and the "html" flag. The other languages
// hold only the translation, with a status (provisional, translated, reviewed).
//
// Parameters are positional: {1}, {2}… are replaced by the arguments in call
// order, at the position the translation gives them; no sentence is built by
// concatenation. Plurals follow the CLDR categories (one, other…) of each
// language.
//
// The catalogue is embedded in the binary and loaded at start-up.
package i18n

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Supported languages.
const (
	EN = "en"
	FR = "fr"
	EL = "el"
	// Source is the catalogue's source language and the registrar's default language.
	Source = EN
)

// Language describes a language offered by the selector.
type Language struct {
	Code  string // BCP 47 primary subtag (the document's lang attribute)
	Name  string // name of the language in the language itself
	Short string // short label in the selector
}

var languages = []Language{
	{Code: EN, Name: "English", Short: "EN"},
	{Code: FR, Name: "Français", Short: "FR"},
	{Code: EL, Name: "Ελληνικά", Short: "ΕΛ"},
}

// Languages returns the supported languages, in selector order.
func Languages() []Language {
	return append([]Language(nil), languages...)
}

// Codes returns the codes of the supported languages.
func Codes() []string {
	out := make([]string, len(languages))
	for i, l := range languages {
		out[i] = l.Code
	}
	return out
}

// Supported reports whether code is a supported language.
func Supported(code string) bool {
	for _, l := range languages {
		if l.Code == code {
			return true
		}
	}
	return false
}

// Entry statuses.
const (
	StatusSource      = "source"      // reference English text
	StatusProvisional = "provisional" // working translation, to be replaced
	StatusTranslated  = "translated"  // translated, to be reviewed
	StatusReviewed    = "reviewed"    // reviewed by a speaker of the language
)

var statuses = map[string]bool{StatusProvisional: true, StatusTranslated: true, StatusReviewed: true}

// CLDR plural categories accepted in the catalogue.
var pluralForms = []string{"zero", "one", "two", "few", "many", "other"}

// Message is a catalogue entry in one language.
type Message struct {
	Key  string
	Lang string
	// Text is the invariable form. Empty for a plural message.
	Text string
	// Forms holds the plural forms (one, other…); nil for an invariable message.
	Forms map[string]string
	// Source-language fields only.
	Context string
	Max     int
	HTML    bool
	// Status is source, provisional, translated or reviewed.
	Status string
	Note   string
	// File is the namespace (file name without .json).
	File string
}

// Plural reports whether the message has plural forms.
func (m *Message) Plural() bool { return m.Forms != nil }

// Texts returns all the texts of the message (invariable form or plural forms).
func (m *Message) Texts() []string {
	if m.Forms == nil {
		return []string{m.Text}
	}
	out := make([]string, 0, len(m.Forms))
	for _, f := range pluralForms {
		if t, ok := m.Forms[f]; ok {
			out = append(out, t)
		}
	}
	return out
}

// Meta is the "_meta" header of a catalogue file.
type Meta struct {
	Language string `json:"language,omitempty"`
	Status   string `json:"status,omitempty"`
	Notice   string `json:"notice,omitempty"`
}

// Catalog holds all the loaded languages.
type Catalog struct {
	msgs  map[string]map[string]*Message // language -> key -> message
	order []string                       // keys of the source language, in file order
	files map[string][]string            // language -> namespaces
	meta  map[string]map[string]Meta     // language -> namespace -> header
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9_:\-]+)+$`)

// Load reads the catalogue under root: one directory per language, one JSON
// file per namespace. Every key must start with the name of its file.
// Format errors (JSON, unknown field, duplicate key, key outside its
// namespace) are fatal; the completeness of translations is checked by
// Validate.
func Load(fsys fs.FS, root string) (*Catalog, error) {
	c := &Catalog{
		msgs:  map[string]map[string]*Message{},
		files: map[string][]string{},
		meta:  map[string]map[string]Meta{},
	}
	dirs, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, err
	}
	// The source language first: key order is its own.
	sort.SliceStable(dirs, func(i, j int) bool { return dirs[i].Name() == Source && dirs[j].Name() != Source })
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		lang := d.Name()
		if !Supported(lang) {
			return nil, fmt.Errorf("i18n: unknown language %q (directory %s)", lang, path.Join(root, lang))
		}
		c.msgs[lang] = map[string]*Message{}
		c.meta[lang] = map[string]Meta{}
		files, err := fs.Glob(fsys, path.Join(root, lang, "*.json"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		for _, f := range files {
			data, err := fs.ReadFile(fsys, f)
			if err != nil {
				return nil, err
			}
			ns := strings.TrimSuffix(path.Base(f), ".json")
			if err := c.loadFile(lang, ns, data); err != nil {
				return nil, fmt.Errorf("i18n: %s: %w", f, err)
			}
			c.files[lang] = append(c.files[lang], ns)
		}
	}
	if len(c.msgs[Source]) == 0 {
		return nil, fmt.Errorf("i18n: source catalogue (%s) empty or missing", Source)
	}
	return c, nil
}

type rawEntry struct {
	Text    *string `json:"text"`
	Zero    *string `json:"zero"`
	One     *string `json:"one"`
	Two     *string `json:"two"`
	Few     *string `json:"few"`
	Many    *string `json:"many"`
	Other   *string `json:"other"`
	Context string  `json:"context"`
	Max     int     `json:"max"`
	HTML    bool    `json:"html"`
	Status  string  `json:"status"`
	Note    string  `json:"note"`
}

func (c *Catalog) loadFile(lang, ns string, data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("a JSON object is expected")
	}
	meta := Meta{}
	type pending struct {
		key string
		raw json.RawMessage
	}
	var entries []pending
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if key == "_meta" {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.DisallowUnknownFields()
			if err := d.Decode(&meta); err != nil {
				return fmt.Errorf("_meta: %w", err)
			}
			continue
		}
		entries = append(entries, pending{key, raw})
	}
	if _, err := dec.Token(); err != nil && err != io.EOF {
		return err
	}
	if meta.Language != "" && meta.Language != lang {
		return fmt.Errorf("_meta.language %q in directory %q", meta.Language, lang)
	}
	if meta.Status != "" && !statuses[meta.Status] {
		return fmt.Errorf("unknown _meta.status: %q", meta.Status)
	}
	c.meta[lang][ns] = meta
	for _, e := range entries {
		m, err := parseEntry(lang, ns, e.key, e.raw, meta)
		if err != nil {
			return err
		}
		if _, dup := c.msgs[lang][e.key]; dup {
			return fmt.Errorf("duplicate key: %s", e.key)
		}
		c.msgs[lang][e.key] = m
		if lang == Source {
			c.order = append(c.order, e.key)
		}
	}
	return nil
}

func parseEntry(lang, ns, key string, raw json.RawMessage, meta Meta) (*Message, error) {
	if !keyRe.MatchString(key) {
		return nil, fmt.Errorf("malformed key: %q", key)
	}
	if !strings.HasPrefix(key, ns+".") {
		return nil, fmt.Errorf("key %q does not belong to namespace %q", key, ns)
	}
	m := &Message{Key: key, Lang: lang, File: ns}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		m.Text = s
	} else {
		var r rawEntry
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(&r); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		forms := map[string]string{}
		for name, p := range map[string]*string{"zero": r.Zero, "one": r.One, "two": r.Two, "few": r.Few, "many": r.Many, "other": r.Other} {
			if p != nil {
				forms[name] = *p
			}
		}
		switch {
		case r.Text != nil && len(forms) > 0:
			return nil, fmt.Errorf("%s: both \"text\" and plural forms", key)
		case r.Text != nil:
			m.Text = *r.Text
		case len(forms) > 0:
			if _, ok := forms["other"]; !ok {
				return nil, fmt.Errorf("%s: plural form \"other\" missing", key)
			}
			m.Forms = forms
		default:
			return nil, fmt.Errorf("%s: neither \"text\" nor plural forms", key)
		}
		if lang != Source && (r.Context != "" || r.Max != 0 || r.HTML) {
			return nil, fmt.Errorf("%s: context, max and html are only declared in the source language (%s)", key, Source)
		}
		if lang == Source && r.Status != "" {
			return nil, fmt.Errorf("%s: no status in the source language", key)
		}
		if r.Status != "" && !statuses[r.Status] {
			return nil, fmt.Errorf("%s: unknown status %q", key, r.Status)
		}
		m.Context, m.Max, m.HTML, m.Status, m.Note = r.Context, r.Max, r.HTML, r.Status, r.Note
	}
	switch {
	case lang == Source:
		m.Status = StatusSource
	case m.Status == "" && meta.Status != "":
		m.Status = meta.Status
	case m.Status == "":
		m.Status = StatusTranslated
	}
	return m, nil
}

// Keys returns the keys of the source language, in file order.
func (c *Catalog) Keys() []string { return append([]string(nil), c.order...) }

// Langs returns the loaded languages.
func (c *Catalog) Langs() []string {
	var out []string
	for _, l := range languages {
		if _, ok := c.msgs[l.Code]; ok {
			out = append(out, l.Code)
		}
	}
	return out
}

// Files returns the namespaces of a language.
func (c *Catalog) Files(lang string) []string { return append([]string(nil), c.files[lang]...) }

// MetaOf returns the header of a file.
func (c *Catalog) MetaOf(lang, ns string) Meta { return c.meta[lang][ns] }

// Get returns the entry of a language, without fallback, or nil.
func (c *Catalog) Get(lang, key string) *Message { return c.msgs[lang][key] }

// Source returns the entry of the source language, or nil.
func (c *Catalog) Source(key string) *Message { return c.msgs[Source][key] }

var (
	missingMu   sync.Mutex
	missingSeen = map[string]bool{}
)

func noteMissing(lang, key string) {
	missingMu.Lock()
	defer missingMu.Unlock()
	if missingSeen[lang+"\x00"+key] {
		return
	}
	missingSeen[lang+"\x00"+key] = true
	log.Printf("[i18n] key missing from catalogue (%s): %s", lang, key)
}

// lookup returns the entry in the requested language, otherwise in the source language.
func (c *Catalog) lookup(lang, key string) (*Message, string) {
	if m := c.msgs[lang][key]; m != nil {
		return m, lang
	}
	if m := c.msgs[Source][key]; m != nil {
		if lang != Source && Supported(lang) {
			noteMissing(lang, key)
		}
		return m, Source
	}
	noteMissing(Source, key)
	return nil, Source
}

// T translates a key; {1}, {2}… are replaced by args. A key missing from the
// language returns the English text; an unknown key returns the key itself.
func (c *Catalog) T(lang, key string, args ...any) string {
	m, l := c.lookup(lang, key)
	if m == nil {
		return key
	}
	text := m.Text
	if m.Forms != nil {
		text = m.Forms["other"]
	}
	return Format(l, text, args, false)
}

// N translates a plural message: the form is chosen from n and the language's
// rules; {1} is n (formatted for the language), {2}, {3}… are args.
func (c *Catalog) N(lang, key string, n int, args ...any) string {
	m, l := c.lookup(lang, key)
	if m == nil {
		return key
	}
	all := append([]any{n}, args...)
	if m.Forms == nil {
		return Format(l, m.Text, all, false)
	}
	text, ok := m.Forms[PluralCategory(l, n)]
	if !ok {
		text = m.Forms["other"]
	}
	return Format(l, text, all, false)
}

// HTML translates a key flagged "html": the catalogue text is safe (embedded in
// the binary) and the arguments are escaped. A key without the flag is escaped
// entirely.
func (c *Catalog) HTML(lang, key string, args ...any) template.HTML {
	m, l := c.lookup(lang, key)
	if m == nil {
		return template.HTML(template.HTMLEscapeString(key))
	}
	text := m.Text
	if m.Forms != nil {
		text = m.Forms["other"]
	}
	src := c.msgs[Source][key]
	if src == nil || !src.HTML {
		return template.HTML(template.HTMLEscapeString(Format(l, text, args, false)))
	}
	return template.HTML(Format(l, text, args, true))
}

// NHTML is like N, for a key flagged "html".
func (c *Catalog) NHTML(lang, key string, n int, args ...any) template.HTML {
	m, l := c.lookup(lang, key)
	if m == nil {
		return template.HTML(template.HTMLEscapeString(key))
	}
	all := append([]any{n}, args...)
	text := m.Text
	if m.Forms != nil {
		var ok bool
		if text, ok = m.Forms[PluralCategory(l, n)]; !ok {
			text = m.Forms["other"]
		}
	}
	src := c.msgs[Source][key]
	if src == nil || !src.HTML {
		return template.HTML(template.HTMLEscapeString(Format(l, text, all, false)))
	}
	return template.HTML(Format(l, text, all, true))
}

// IsHTML reports whether a key is flagged "html" in the source language.
func (c *Catalog) IsHTML(key string) bool {
	m := c.msgs[Source][key]
	return m != nil && m.HTML
}

// Prefix returns the texts ("other" form for a plural) of the keys that start
// with prefix, in the requested language with fallback to English: for the
// pages' JavaScript.
func (c *Catalog) Prefix(lang, prefix string) map[string]string {
	out := map[string]string{}
	for _, k := range c.order {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		m, _ := c.lookup(lang, k)
		if m == nil {
			continue
		}
		if m.Forms != nil {
			for f, t := range m.Forms {
				out[k+"#"+f] = t
			}
			out[k] = m.Forms["other"]
			continue
		}
		out[k] = m.Text
	}
	return out
}

var placeholderRe = regexp.MustCompile(`\{([1-9][0-9]?)\}`)

// Placeholders returns the parameter numbers of a text, sorted, without duplicates.
func Placeholders(text string) []int {
	seen := map[int]bool{}
	var out []int
	for _, m := range placeholderRe.FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[1])
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

// Format replaces {1}, {2}… with the arguments, formatted for the language; a
// parameter without an argument is left as is. With escape, the arguments are
// HTML-escaped (except those that are already template.HTML).
func Format(lang, text string, args []any, escape bool) string {
	if len(args) == 0 || !strings.Contains(text, "{") {
		return text
	}
	return placeholderRe.ReplaceAllStringFunc(text, func(p string) string {
		n, _ := strconv.Atoi(p[1 : len(p)-1])
		if n < 1 || n > len(args) {
			return p
		}
		a := args[n-1]
		if escape {
			if h, ok := a.(template.HTML); ok {
				return string(h)
			}
			return template.HTMLEscapeString(FormatArg(lang, a))
		}
		return FormatArg(lang, a)
	})
}

// FormatArg turns an argument into text for the language: grouped numbers,
// short dates, deferred messages translated.
func FormatArg(lang string, a any) string {
	switch v := a.(type) {
	case nil:
		return ""
	case string:
		return v
	case template.HTML:
		return string(v)
	case Msg:
		return v.Text(lang)
	case *Msg:
		if v == nil {
			return ""
		}
		return v.Text(lang)
	case int:
		return FormatInt(lang, int64(v))
	case int64:
		return FormatInt(lang, v)
	case int32:
		return FormatInt(lang, int64(v))
	case uint:
		return FormatInt(lang, int64(v))
	case uint32:
		return FormatInt(lang, int64(v))
	case uint64:
		return FormatInt(lang, int64(v))
	case float64:
		return FormatFloat(lang, v, -1)
	case float32:
		return FormatFloat(lang, float64(v), -1)
	case time.Time:
		return FormatDate(lang, v, StyleDate)
	case *time.Time:
		if v == nil {
			return ""
		}
		return FormatDate(lang, *v, StyleDate)
	case error:
		return Localize(lang, v)
	case fmt.Stringer:
		return v.String()
	}
	return fmt.Sprint(a)
}

// ---------------------------------------------------------------------------
// Embedded catalogue
// ---------------------------------------------------------------------------

//go:embed locales
var embedded embed.FS

var (
	defaultOnce sync.Once
	defaultCat  *Catalog
	defaultErr  error
)

// Default returns the embedded catalogue. A malformed catalogue stops the
// program: it is fixed at compile time and checked by the tests.
func Default() *Catalog {
	defaultOnce.Do(func() {
		defaultCat, defaultErr = Load(embedded, "locales")
		if defaultErr != nil {
			panic(defaultErr)
		}
	})
	return defaultCat
}

// EmbeddedFS returns the file system of the embedded catalogue (for tooling).
func EmbeddedFS() fs.FS { return embedded }

// T translates a key with the embedded catalogue.
func T(lang, key string, args ...any) string { return Default().T(lang, key, args...) }

// N translates a plural message with the embedded catalogue.
func N(lang, key string, n int, args ...any) string { return Default().N(lang, key, n, args...) }

// HTML translates a key flagged "html" with the embedded catalogue.
func HTML(lang, key string, args ...any) template.HTML { return Default().HTML(lang, key, args...) }

// Has reports whether a key is known to the source language.
func Has(key string) bool { return Default().Source(key) != nil }

// ---------------------------------------------------------------------------
// Deferred messages and translatable errors
// ---------------------------------------------------------------------------

// Msg is a message to translate later, once the recipient's language is known
// (service layer, errors). Error() returns the English text, so a Msg error
// reads normally in logs and tests.
type Msg struct {
	Key  string
	Args []any
}

// M builds a deferred message.
func M(key string, args ...any) Msg { return Msg{Key: key, Args: args} }

// Text translates the message.
func (m Msg) Text(lang string) string { return T(lang, m.Key, m.Args...) }

// Error returns the English text.
func (m Msg) Error() string { return m.Text(Source) }

// String returns the English text.
func (m Msg) String() string { return m.Text(Source) }

// Localizer is a value that can translate itself.
type Localizer interface {
	Localize(lang string) string
}

// Localize translates an error: a Msg (or an error that wraps one, or that can
// translate itself) in the requested language, otherwise its text.
func Localize(lang string, err error) string {
	if err == nil {
		return ""
	}
	var l Localizer
	if errors.As(err, &l) {
		return l.Localize(lang)
	}
	var m Msg
	if errors.As(err, &m) {
		return m.Text(lang)
	}
	var pm *Msg
	if errors.As(err, &pm) && pm != nil {
		return pm.Text(lang)
	}
	return err.Error()
}

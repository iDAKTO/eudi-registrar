// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package i18n

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Plurals (CLDR, whole numbers)
// ---------------------------------------------------------------------------

// PluralCategory returns the CLDR category of an integer in a language.
//   - English, Greek: one for 1, other otherwise;
//   - French: one for 0 and 1, other otherwise (the many category of round
//     millions is not used by the registrar).
func PluralCategory(lang string, n int) string {
	if n < 0 {
		n = -n
	}
	switch lang {
	case FR:
		if n == 0 || n == 1 {
			return "one"
		}
	default:
		if n == 1 {
			return "one"
		}
	}
	return "other"
}

// RequiredForms returns the plural forms a translation must provide.
func RequiredForms(lang string) []string {
	return []string{"one", "other"}
}

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

type numberSymbols struct{ group, decimal string }

var numbers = map[string]numberSymbols{
	EN: {group: ",", decimal: "."},
	FR: {group: "\u202f", decimal: ","}, // narrow no-break space (CLDR)
	EL: {group: ".", decimal: ","},
}

func symbols(lang string) numberSymbols {
	if s, ok := numbers[lang]; ok {
		return s
	}
	return numbers[Source]
}

// FormatInt writes an integer with the language's thousands separator. Numbers
// that are not quantities (years, identifiers) should be passed as strings.
func FormatInt(lang string, n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	if len(s) > 3 {
		sep := symbols(lang).group
		var b strings.Builder
		pre := len(s) % 3
		if pre > 0 {
			b.WriteString(s[:pre])
		}
		for i := pre; i < len(s); i += 3 {
			if b.Len() > 0 {
				b.WriteString(sep)
			}
			b.WriteString(s[i : i+3])
		}
		s = b.String()
	}
	if neg {
		return "-" + s
	}
	return s
}

// FormatFloat writes a decimal number according to the language; with
// decimals < 0, as few decimals as possible.
func FormatFloat(lang string, f float64, decimals int) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'f', decimals, 64)
	intPart, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return s
	}
	out := FormatInt(lang, n)
	if intPart == "-0" {
		out = "-0"
	}
	if frac != "" {
		out += symbols(lang).decimal + frac
	}
	return out
}

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

// Date styles.
const (
	StyleDate        = "date"         // 14/12/2026
	StyleDateTime    = "datetime"     // 14/12/2026 15:04
	StyleDateTimeSec = "datetime_sec" // 14/12/2026 15:04:05
	StyleDayMonth    = "day_month"    // 14/12 15:04
	StyleLong        = "long"         // 14 December 2026 · 14 décembre 2026 · 14 Δεκεμβρίου 2026
	StyleLongTime    = "long_time"    // 14 December 2026, 15:04
)

var monthNames = map[string][12]string{
	EN: {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
	FR: {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	// Genitive: the form used in dates (« 14 Δεκεμβρίου 2026 »).
	EL: {"Ιανουαρίου", "Φεβρουαρίου", "Μαρτίου", "Απριλίου", "Μαΐου", "Ιουνίου", "Ιουλίου", "Αυγούστου", "Σεπτεμβρίου", "Οκτωβρίου", "Νοεμβρίου", "Δεκεμβρίου"},
}

// Numeric formats: day/month/year and 24-hour time in all three languages
// (European usage for English).
var dateLayouts = map[string]map[string]string{
	EN: {StyleDate: "02/01/2006", StyleDateTime: "02/01/2006 15:04", StyleDateTimeSec: "02/01/2006 15:04:05", StyleDayMonth: "02/01 15:04"},
	FR: {StyleDate: "02/01/2006", StyleDateTime: "02/01/2006 15:04", StyleDateTimeSec: "02/01/2006 15:04:05", StyleDayMonth: "02/01 15:04"},
	EL: {StyleDate: "02/01/2006", StyleDateTime: "02/01/2006 15:04", StyleDateTimeSec: "02/01/2006 15:04:05", StyleDayMonth: "02/01 15:04"},
}

// FormatDate writes a date according to the language and style, in t's time zone.
func FormatDate(lang string, t time.Time, style string) string {
	if _, ok := monthNames[lang]; !ok {
		lang = Source
	}
	switch style {
	case StyleLong, StyleLongTime:
		day := strconv.Itoa(t.Day())
		if lang == FR && t.Day() == 1 {
			day = "1er"
		}
		s := day + " " + monthNames[lang][t.Month()-1] + " " + strconv.Itoa(t.Year())
		if style == StyleLongTime {
			s += ", " + t.Format("15:04")
		}
		return s
	}
	layout, ok := dateLayouts[lang][style]
	if !ok {
		layout = dateLayouts[lang][StyleDate]
	}
	return t.Format(layout)
}

// ---------------------------------------------------------------------------
// Language selection
// ---------------------------------------------------------------------------

// ParseAcceptLanguage returns the primary subtags of an Accept-Language
// header, by decreasing preference (q), without refused languages (q=0) or "*".
func ParseAcceptLanguage(header string) []string {
	type item struct {
		lang string
		q    float64
		pos  int
	}
	var items []item
	for i, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag, params, _ := strings.Cut(part, ";")
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			p = strings.TrimSpace(p)
			if v, ok := strings.CutPrefix(p, "q="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0 && f <= 1 {
					q = f
				} else {
					q = 0
				}
			}
		}
		primary, _, _ := strings.Cut(strings.TrimSpace(tag), "-")
		primary = strings.ToLower(primary)
		if q == 0 || primary == "" || primary == "*" {
			continue
		}
		items = append(items, item{primary, q, i})
	}
	sort.SliceStable(items, func(a, b int) bool { return items[a].q > items[b].q })
	var out []string
	seen := map[string]bool{}
	for _, it := range items {
		if !seen[it.lang] {
			seen[it.lang] = true
			out = append(out, it.lang)
		}
	}
	return out
}

// Negotiate picks the language of a request among allowed: the ?lang=
// parameter, then the cookie, then Accept-Language, then English.
func Negotiate(query, cookie, acceptLanguage string, allowed []string) string {
	ok := func(l string) bool {
		for _, a := range allowed {
			if a == l {
				return true
			}
		}
		return false
	}
	if l := strings.ToLower(strings.TrimSpace(query)); ok(l) {
		return l
	}
	if l := strings.ToLower(strings.TrimSpace(cookie)); ok(l) {
		return l
	}
	for _, l := range ParseAcceptLanguage(acceptLanguage) {
		if ok(l) {
			return l
		}
	}
	return Source
}

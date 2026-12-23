// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

// UI translation. The texts live in the pkg/i18n catalogue (one JSON file per
// language and namespace); this file links the catalogue to the handlers and
// templates: choice of the request language, template functions, labels for
// entitlements, attributes, attestation types, statuses and countries.

import (
	"fmt"
	"html/template"
	"net/http"
	"reflect"
	"strings"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// Supported languages (aliases of pkg/i18n).
const (
	LangEN = i18n.EN
	LangFR = i18n.FR
	LangEL = i18n.EL
)

// LangCookie is the cookie that keeps the language chosen with ?lang=.
const LangCookie = "lang"

// GetLang returns the language of a request among all supported languages:
// ?lang=, then the cookie, then Accept-Language, English by default.
func GetLang(r *http.Request) string {
	return negotiateLang(r, i18n.Codes())
}

func negotiateLang(r *http.Request, allowed []string) string {
	cookie := ""
	if c, err := r.Cookie(LangCookie); err == nil {
		cookie = c.Value
	}
	return i18n.Negotiate(r.URL.Query().Get("lang"), cookie, r.Header.Get("Accept-Language"), allowed)
}

// Langs returns the languages offered by the portal.
func (h *UIHandler) Langs() []string {
	return i18n.Codes()
}

// lang returns the request language among the languages offered by the portal.
func (h *UIHandler) lang(r *http.Request) string {
	return negotiateLang(r, h.Langs())
}

// rememberLang stores the language chosen with ?lang= in a cookie (one year).
func (h *UIHandler) rememberLang(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
	if q == "" {
		return
	}
	for _, l := range h.Langs() {
		if l != q {
			continue
		}
		if c, err := r.Cookie(LangCookie); err == nil && c.Value == q {
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: LangCookie, Value: q, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
		})
		return
	}
}

// LangOption is one language of the header selector.
type LangOption struct {
	Code    string
	Short   string
	Name    string
	Current bool
}

func (h *UIHandler) langOptions(current string) []LangOption {
	allowed := map[string]bool{}
	for _, l := range h.Langs() {
		allowed[l] = true
	}
	var out []LangOption
	for _, l := range i18n.Languages() {
		if allowed[l.Code] {
			out = append(out, LangOption{Code: l.Code, Short: l.Short, Name: l.Name, Current: l.Code == current})
		}
	}
	return out
}

// langHref builds a selector link that keeps the other page parameters.
func langHref(switchQuery any, code string) template.URL {
	q, _ := switchQuery.(string)
	return template.URL("?" + q + "lang=" + code)
}

// withPageDefaults completes page data for the layout: the language switch
// query (LangSwitchQuery) when the handler has not set it.
func withPageDefaults(r *http.Request, data any) any {
	switch d := data.(type) {
	case map[string]any:
		if _, ok := d["LangSwitchQuery"]; !ok {
			d["LangSwitchQuery"] = buildLangSwitchQuery(r)
		}
		return d
	}
	v := reflect.ValueOf(data)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() || v.Elem().Kind() != reflect.Struct {
			return data
		}
		if f := v.Elem().FieldByName("LangSwitchQuery"); f.IsValid() && f.Kind() == reflect.String && f.CanSet() && f.String() == "" {
			f.SetString(buildLangSwitchQuery(r))
		}
		return data
	}
	if v.Kind() != reflect.Struct {
		return data
	}
	if f := v.FieldByName("LangSwitchQuery"); !f.IsValid() || f.Kind() != reflect.String || f.String() != "" {
		return data
	}
	p := reflect.New(v.Type())
	p.Elem().Set(v)
	p.Elem().FieldByName("LangSwitchQuery").SetString(buildLangSwitchQuery(r))
	return p.Interface()
}

// Tr translates a catalogue key (alias of i18n.T).
func Tr(lang, key string, args ...any) string { return i18n.T(lang, key, args...) }

// tmplT is the T function of the templates. A key marked "html" renders safe
// HTML (catalogue text, escaped arguments); otherwise it renders text, escaped
// by the template engine.
func tmplT(lang any, key string, args ...any) any {
	l := langOf(lang)
	if i18n.Default().IsHTML(key) {
		return i18n.HTML(l, key, args...)
	}
	return i18n.T(l, key, args...)
}

// tmplTN is the TN function of the templates (plural; {1} = n).
func tmplTN(lang any, key string, n any, args ...any) any {
	l := langOf(lang)
	cnt := toInt(n)
	if i18n.Default().IsHTML(key) {
		return i18n.Default().NHTML(l, key, cnt, args...)
	}
	return i18n.N(l, key, cnt, args...)
}

func langOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return i18n.Source
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case int32:
		return int(n)
	case uint:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}

// toTime accepts time.Time and *time.Time; ok is false for nil.
func toTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case *time.Time:
		if t == nil {
			return time.Time{}, false
		}
		return *t, true
	}
	return time.Time{}, false
}

func dateFunc(style string) func(lang any, t any) string {
	return func(lang any, t any) string {
		tt, ok := toTime(t)
		if !ok {
			return ""
		}
		return i18n.FormatDate(langOf(lang), tt, style)
	}
}

func numFunc(lang any, n any) string {
	switch v := n.(type) {
	case float64:
		return i18n.FormatFloat(langOf(lang), v, -1)
	case float32:
		return i18n.FormatFloat(langOf(lang), float64(v), -1)
	}
	return i18n.FormatInt(langOf(lang), int64(toInt(n)))
}

// StatusLabel returns the label of a status (WRP, request, certificate), or
// the code itself when it is not in the catalogue.
func StatusLabel(lang, status string) string {
	if status == "" {
		return ""
	}
	if i18n.Has("common.status." + status) {
		return i18n.T(lang, "common.status."+status)
	}
	if up := strings.ToUpper(status); i18n.Has("common.status." + up) {
		return i18n.T(lang, "common.status."+up)
	}
	return status
}

// WRPStatusLabel returns the label of the registration status of a relying
// party (REGISTERED, SUSPENDED, CANCELLED). These labels have their own keys
// because some languages do not word them like the statuses of a certificate
// or of a service. The stored value is read in its normalised form (see
// model.CanonicalWRPStatus); a value that is none of the three is labelled
// "unknown status", never with the stored text.
func WRPStatusLabel(lang, status string) string {
	if !model.IsKnownWRPStatus(status) {
		return i18n.T(lang, "common.wrp_status.unknown")
	}
	return i18n.T(lang, "common.wrp_status."+model.CanonicalWRPStatus(status))
}

// RequestTypeLabel returns the label of a request type (CREATE,
// UPDATE_IDENTITY...), or the code itself.
func RequestTypeLabel(lang, typ string) string {
	if i18n.Has("common.request_type." + typ) {
		return i18n.T(lang, "common.request_type."+typ)
	}
	return typ
}

// PickLang picks, in data entered in several languages ([]model.LanguageString),
// the value in the page language, otherwise English, otherwise the first one.
// The data itself is never translated.
func PickLang(lang string, values []model.LanguageString) string {
	for _, want := range []string{lang, LangEN} {
		for _, v := range values {
			if strings.EqualFold(v.Lang, want) && v.Value != "" {
				return v.Value
			}
		}
	}
	for _, v := range values {
		if v.Value != "" {
			return v.Value
		}
	}
	return ""
}

// UserStatusLabel returns the label of an account status.
func UserStatusLabel(lang, status string) string {
	if i18n.Has("common.user_status." + status) {
		return i18n.T(lang, "common.user_status."+status)
	}
	return status
}

// CountryName returns the name of a country (ISO 3166-1 code, EL for Greece), or the code.
func CountryName(lang, code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "GR" {
		code = "EL"
	}
	if i18n.Has("common.country." + code) {
		return i18n.T(lang, "common.country."+code)
	}
	return code
}

// TrEntitlement returns the label of an entitlement of Annex I §12, or its code.
func TrEntitlement(lang, ent string) string {
	if i18n.Has("common.entitlement." + ent) {
		return i18n.T(lang, "common.entitlement."+ent)
	}
	return ent
}

// TrClaim returns the readable label of an attribute.
// It accepts a path as []any, []string, string or anything else.
func TrClaim(lang string, path any) string {
	if path == nil {
		return ""
	}
	var strPath string
	var leaf string

	switch p := path.(type) {
	case []any:
		if len(p) == 0 {
			return ""
		}
		if last := p[len(p)-1]; last != nil {
			leaf = fmt.Sprintf("%v", last)
		}
		strPath = model.FormatClaimPath(p)
	case []string:
		if len(p) == 0 {
			return ""
		}
		leaf = p[len(p)-1]
		var anySlice []any
		for _, s := range p {
			anySlice = append(anySlice, s)
		}
		strPath = model.FormatClaimPath(anySlice)
	case string:
		strPath = p
		leaf = p
	default:
		strPath = fmt.Sprintf("%v", path)
		leaf = strPath
	}

	// 1. Leaf of the path in the catalogue ("family_name").
	if leaf != "" && i18n.Has("common.claim."+leaf) {
		return i18n.T(lang, "common.claim."+leaf)
	}
	// 2. Full formatted path.
	if strPath != "" && i18n.Has("common.claim."+strPath) {
		return i18n.T(lang, "common.claim."+strPath)
	}
	// Fallback: the formatted leaf (or path).
	target := leaf
	if target == "" {
		target = strPath
	}
	clean := strings.ReplaceAll(target, "_", " ")
	if len(clean) > 0 {
		return strings.ToUpper(clean[:1]) + clean[1:]
	}
	return strPath
}

// TrCredentialType returns the readable name of an attestation type.
func TrCredentialType(lang, credType string) string {
	if i18n.Has("common.credential_type." + credType) {
		return i18n.T(lang, "common.credential_type."+credType)
	}
	parts := strings.Split(credType, ":")
	if len(parts) > 1 {
		return parts[len(parts)-1]
	}
	return credType
}

// withStringField sets the string field name of a view (a struct, a pointer to
// a struct or a map) when it is empty or absent, and returns the view to use. A
// view without such a field is returned as it is.
func withStringField(data any, name, value string) any {
	if m, ok := data.(map[string]any); ok {
		if cur, _ := m[name].(string); cur == "" {
			m[name] = value
		}
		return m
	}
	v := reflect.ValueOf(data)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() || v.Elem().Kind() != reflect.Struct {
			return data
		}
		if f := v.Elem().FieldByName(name); f.IsValid() && f.Kind() == reflect.String && f.CanSet() && f.String() == "" {
			f.SetString(value)
		}
		return data
	}
	if v.Kind() != reflect.Struct {
		return data
	}
	if f := v.FieldByName(name); !f.IsValid() || f.Kind() != reflect.String || f.String() != "" {
		return data
	}
	p := reflect.New(v.Type())
	p.Elem().Set(v)
	p.Elem().FieldByName(name).SetString(value)
	return p.Interface()
}

// viewString returns the string field (or map key) name of a view, "" when there is none.
func viewString(data any, name string) string {
	if m, ok := data.(map[string]any); ok {
		s, _ := m[name].(string)
		return s
	}
	v := reflect.ValueOf(data)
	for v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	if f := v.FieldByName(name); f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

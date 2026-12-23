// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"eudi-registrar/pkg/model"
)

// declarationControlCharacter looks for a control character in every string of a decoded JSON
// declaration (names, identifiers, addresses, domain names, the display names of claims, and the
// keys of maps). A line break and a tab are accepted, as in any free text; every other control
// character, a NUL above all, is refused. It returns the JSON path of the first string that holds
// one, "" when there is none.
//
// A declaration that fails the automatic checks is still saved, as a request that was refused, so
// a NUL character in it would reach the storage: PostgreSQL cannot store one (the save would end
// in an internal error) and the file storage would keep it. The check runs before anything is
// saved.
func declarationControlCharacter(v any) string {
	return controlCharacterPath(reflect.ValueOf(v), "")
}

func controlCharacterPath(v reflect.Value, path string) string {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return ""
		}
		return controlCharacterPath(v.Elem(), path)
	case reflect.String:
		if model.CheckText(v.String()) != nil {
			return pathOrRoot(path)
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" { // unexported: not part of the JSON document
				continue
			}
			name := f.Name
			if tag := f.Tag.Get("json"); tag != "" {
				if n, _, _ := strings.Cut(tag, ","); n == "-" {
					continue
				} else if n != "" {
					name = n
				}
			}
			if bad := controlCharacterPath(v.Field(i), path+"."+name); bad != "" {
				return bad
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return "" // raw bytes (a decoded base64 value), not a text
		}
		for i := 0; i < v.Len(); i++ {
			if bad := controlCharacterPath(v.Index(i), fmt.Sprintf("%s[%d]", path, i)); bad != "" {
				return bad
			}
		}
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			if k.Kind() == reflect.String && model.CheckText(k.String()) != nil {
				return pathOrRoot(path)
			}
			if bad := controlCharacterPath(v.MapIndex(k), fmt.Sprintf("%s[%v]", path, k)); bad != "" {
				return bad
			}
		}
	}
	return ""
}

func pathOrRoot(path string) string {
	if path == "" {
		return "."
	}
	return path
}

// declaredNameLine checks the names of a declaration that notices and pages show on a line of their
// own (the legal name, the trade name, the name of the legal representative and the trade names of the
// services) with model.CheckNameLine. It returns the first field that fails and why.
func declaredNameLine(wrp *model.WalletRelyingParty) (string, error) {
	check := func(field, name string) (string, error) {
		if err := model.CheckNameLine(name); err != nil {
			return field, err
		}
		return "", nil
	}
	names := []struct{ field, value string }{{"legalName", wrp.LegalName}, {"tradeName", wrp.TradeName}}
	if wrp.LegalRepresentative != nil {
		names = append(names, struct{ field, value string }{"legalRepresentative.name", wrp.LegalRepresentative.Name})
	}
	for i, srv := range wrp.Services {
		names = append(names, struct{ field, value string }{fmt.Sprintf("services[%d].serviceTradeName", i), srv.ServiceTradeName})
	}
	for _, n := range names {
		if field, err := check(n.field, n.value); err != nil {
			return field, err
		}
	}
	return "", nil
}

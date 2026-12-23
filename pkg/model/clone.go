// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "reflect"

// Clone returns a deep copy of the record: no slice, map or pointer of the copy shares memory with
// the original, so that writing into one never changes the other. The repository hands out copies of
// what it stores, the validator stamps the intended uses of the record it is given, and a life-cycle
// change writes the status of each service: none of them may reach the stored record or the index
// through shared arrays.
func (w *WalletRelyingParty) Clone() *WalletRelyingParty {
	if w == nil {
		return nil
	}
	return deepCopy(w)
}

// Clone returns a deep copy of the intended use (see WalletRelyingParty.Clone).
func (u IntendedUse) Clone() IntendedUse {
	return *deepCopy(&u)
}

func deepCopy[T any](v *T) *T {
	out := reflect.New(reflect.TypeOf(*v))
	out.Elem().Set(copyValue(reflect.ValueOf(v).Elem()))
	return out.Interface().(*T)
}

// copyValue copies a value deeply. A struct is first copied as a whole (so that unexported fields,
// such as those of time.Time, are kept as they are), then its exported fields are copied deeply.
func copyValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(copyValue(v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		for _, k := range v.MapKeys() {
			out.SetMapIndex(k, copyValue(v.MapIndex(k)))
		}
		return out
	case reflect.Ptr:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(copyValue(v.Elem()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(copyValue(v.Elem()))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(copyValue(v.Field(i)))
			}
		}
		return out
	default:
		return v
	}
}

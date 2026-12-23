// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Marshalled JSON embedded in a <script> element must not be able to close the
// element, whatever encoder options produced it.
func TestJSONForScript_EscapesWhatCouldLeaveTheScript(t *testing.T) {
	value := []string{`</script><script>alert(1)</script>`, `<!--`, `a&b`, "\u2028\u2029"}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // an encoder that does not escape by itself
	if err := enc.Encode(value); err != nil {
		t.Fatal(err)
	}
	got := jsonForScript(bytes.TrimSpace(buf.Bytes()))
	if strings.ContainsAny(got, "<>&\u2028\u2029") {
		t.Fatalf("unescaped character left in %q", got)
	}
	var back []string
	if err := json.Unmarshal([]byte(got), &back); err != nil {
		t.Fatalf("not JSON any more: %v", err)
	}
	for i := range value {
		if back[i] != value[i] {
			t.Errorf("value %d changed: %q", i, back[i])
		}
	}
}

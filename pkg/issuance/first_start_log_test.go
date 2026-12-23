// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// The first start on the demonstration data meets sample records that list certificates which
// were never issued. The log line about them must read as information about the sample data, not
// as a fault: it says why there is no token, and does not say that entries were "left out".
func TestFirstStart_SampleRecordsWithoutTokenAreExplained(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	setupTestEnvironment(t)

	var line string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "Status registry:") && strings.Contains(l, "WRPRC") && strings.Contains(l, "no stored token") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no line about the certificates without a stored token in the log of the first start:\n%s", out.String())
	}
	for _, bad := range []string{"left out", "no usable", "[WARN]", "ERROR", "failed"} {
		if strings.Contains(line, bad) {
			t.Errorf("the line reads as a fault (%q): %s", bad, line)
		}
	}
	if !strings.Contains(strings.ToLower(line), "sample") || !strings.Contains(line, "never issued") {
		t.Errorf("the line does not say that sample records list certificates that were never issued: %s", line)
	}
}

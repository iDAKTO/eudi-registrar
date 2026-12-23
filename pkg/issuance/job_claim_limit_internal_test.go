// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"testing"

	"eudi-registrar/pkg/db"
)

// The lowest idle-in-transaction limit the database settings accept covers the longest time a
// periodic job holds its claim open: a limit that cut the claim would let two replicas run the
// same job.
func TestJobTimeoutIsCoveredByTheIdleInTransactionLimit(t *testing.T) {
	if renewalJobTimeout >= db.MinIdleInTxTimeout {
		t.Fatalf("a job may hold its claim for %s, but the lowest idle-in-transaction limit accepted is %s", renewalJobTimeout, db.MinIdleInTxTimeout)
	}
}

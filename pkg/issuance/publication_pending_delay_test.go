// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"testing"

	"eudi-registrar/pkg/issuance"
)

// The answer of a pending publication says when the job tries again: the interval of the check, a
// setting, and not a number of the code.
func TestPublicationPending_ErrorCarriesTheCheckInterval(t *testing.T) {
	e := newPendingEnv(t)
	defer e.cleanup()
	e.hr.failStatusList = true
	err := e.a.RevokeCertificateWithReason(e.wrpID, e.wrpac.ID, "keyCompromise", "key stolen", "operator1")
	e.hr.failStatusList = false
	var pending *issuance.PublicationPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("the answer is a *PublicationPendingError, got %T: %v", err, err)
	}
	if pending.RetryWithin != e.a.CheckInterval() || pending.RetryWithin <= 0 {
		t.Errorf("the next attempt is within one check interval (%s), the answer says %s", e.a.CheckInterval(), pending.RetryWithin)
	}
}

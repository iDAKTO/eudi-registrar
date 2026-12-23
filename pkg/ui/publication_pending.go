// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"errors"
	"strconv"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/issuance"
)

// publicationRetryMinutes is the interval of the periodic check that publishes the lists again, in
// minutes rounded up: the banner of a withdrawal whose publication is pending says it. The issuance
// service gives it (it is a setting of the registrar); an error that does not carry it is answered
// with the default of the setting.
func publicationRetryMinutes(err error) string {
	within := config.DefaultConfig().CRL.CheckInterval
	var pending *issuance.PublicationPendingError
	if errors.As(err, &pending) && pending.RetryWithin > 0 {
		within = pending.RetryWithin
	}
	return strconv.Itoa(int((within + time.Minute - 1) / time.Minute))
}

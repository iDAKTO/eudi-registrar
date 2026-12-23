// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

// operatorOutcomeFlash lists the banners that tell an operator what a lift of a measure issued and
// what happened to the notice of the closing of a request; like operatorSuccessFlash, a banner is
// shown only when its link carries the signature of the server.
var operatorOutcomeFlash = map[string]bool{
	"server.operator.hold_lifted_access":                  true,
	"server.operator.hold_lifted_access_and_registration": true,
	"server.operator.closed":                              true,
	"server.operator.closed_no_address":                   true,
	"server.operator.closed_no_notifier":                  true,
	"server.operator.closed_not_queued":                   true,
}

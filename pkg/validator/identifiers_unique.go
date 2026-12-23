// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"fmt"

	"eudi-registrar/pkg/model"
)

// CheckIdentifiersAvailable checks that no other organisation of the register declares an
// identifier of the organisation (type and value). find returns the organisations other than the
// one given that share an identifier with it, and the identifier each shares. A register that cannot
// be read does not block the declaration (the check is made again when the request is applied): the
// check is a warning then.
func CheckIdentifiersAvailable(wrp *model.WalletRelyingParty, find func(*model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error)) []model.CheckResult {
	if wrp == nil || find == nil {
		return nil
	}
	others, shared, err := find(wrp)
	if err != nil {
		return []model.CheckResult{{
			ID: "identifiers_unique", Block: "identity", Title: "Identifiers not used by another organisation",
			Result: "WARN", Detail: "The register could not be read to check the identifiers; the check is made again when the request is applied",
		}}
	}
	if len(others) == 0 {
		return []model.CheckResult{{
			ID: "identifiers_unique", Block: "identity", Title: "Identifiers not used by another organisation", Result: "PASS",
			Detail: "No other organisation of the register declares these identifiers",
		}}
	}
	return []model.CheckResult{{
		ID: "identifiers_unique", Block: "identity", Title: "Identifiers not used by another organisation", Result: "FAIL", Blocking: true,
		Detail: fmt.Sprintf("Another organisation of the register already has the identifier %s %s", truncateForDetail(shared[0].Type), truncateForDetail(shared[0].Value)),
	}}
}

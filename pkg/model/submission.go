// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "time"

// ClearServerManagedFields resets, on a relying party received from a declarant, every
// field that only the registrar may set: the certificate and status histories, the status,
// the version and its dates, the registry URI, the organisation identifier computed from
// the identifiers, and the status and dates of the services and intended uses. A new
// registration starts with active services and intended uses created at now.
//
// It is meant for a first registration. An update is built from the registered record, not
// from the submitted one.
func (wrp *WalletRelyingParty) ClearServerManagedFields(now time.Time) {
	if wrp == nil {
		return
	}
	wrp.Certificates = nil
	wrp.StatusHistory = nil
	wrp.Status = ""
	wrp.Version = 0
	wrp.RegisteredAt = time.Time{}
	wrp.UpdatedAt = time.Time{}
	wrp.RegistryURI = ""
	wrp.OrganizationIdentifier = ""
	for i := range wrp.Services {
		srv := &wrp.Services[i]
		srv.Status = "ACTIVE"
		for j := range srv.IntendedUses {
			use := &srv.IntendedUses[j]
			use.Status = "ACTIVE"
			use.CreatedAt = now
			use.RevokedAt = nil
		}
	}
}

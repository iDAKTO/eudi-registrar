// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"crypto/sha256"
	"encoding/binary"
)

// advisoryKey derives the 64-bit advisory lock key of a name that a user can influence (an account
// name, an organisation identifier, a job name) from SHA-256 under a fixed namespace, so that
// nobody can choose a name whose key is the constant key of another lock (the audit chain, the CRL
// renewal, the administrator accounts, which are fixed numbers) or the key of another namespace:
// aiming at a given key means finding a preimage of 64 bits of SHA-256. The namespace comes first
// and is a fixed string, so a name cannot move the boundary between the two.
func advisoryKey(namespace, name string) int64 {
	sum := sha256.Sum256([]byte("eudi-registrar/advisory-lock/v2\x00" + namespace + "\x00" + name))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

// The namespaces of the advisory locks taken on names.
const (
	lockNamespaceAccountRequests      = "requests/account"
	lockNamespaceOrganisationRequests = "requests/organisation"
	lockNamespaceJob                  = "job"
	// lockNamespaceIdentifiers serialises the creation of organisations and the change of an
	// organisation identifier (one fixed name), so that the check that two organisations never
	// cross their identifier and organisation identifier is not a race.
	lockNamespaceIdentifiers = "identifiers"
)

// lockIdentifierNamespaces is the name of the one lock of lockNamespaceIdentifiers.
const lockIdentifierNamespaces = "organisations"

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import "testing"

// The keys derived from names never equal the fixed keys, differ between namespaces and between
// names, and do not change from one run to the next (replicas of one version must agree).
func TestAdvisoryKeys(t *testing.T) {
	fixed := map[int64]string{
		CRLRenewalAdvisoryLockKey: "CRL renewal", userAdminAdvisoryLockKey: "administrator accounts", auditChainAdvisoryLockKey: "audit chain",
	}
	seen := map[int64]string{}
	for _, ns := range []string{lockNamespaceAccountRequests, lockNamespaceOrganisationRequests, lockNamespaceJob, lockNamespaceIdentifiers} {
		for _, name := range []string{"", "alice", "alice\x00", "WRPAUDIT", "WRPACCRL", "WRPADMIN", "registrar/requests/alice", "FR-SIREN-000000018", lockIdentifierNamespaces} {
			k := advisoryKey(ns, name)
			if what, ok := fixed[k]; ok {
				t.Errorf("the key of %q in %q is the fixed key of the %s", name, ns, what)
			}
			if prev, ok := seen[k]; ok {
				t.Errorf("%q in %q and %s have the same key", name, ns, prev)
			}
			seen[k] = ns + "/" + name
			if advisoryKey(ns, name) != k {
				t.Errorf("the key of %q in %q is not stable", name, ns)
			}
		}
	}
	// A value fixed once, so that a change of the derivation (which would break the mutual exclusion
	// between replicas of two versions) is noticed.
	if got := advisoryKey(lockNamespaceAccountRequests, "alice"); got != 3341514081567503570 {
		t.Errorf("the derivation changed: key %d", got)
	}
}

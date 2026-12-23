// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

// AuditChained reports whether the audit log of this storage is hash-chained, and therefore
// verifiable. File storage is not (VerifyAuditChain answers ErrAuditChainUnavailable): a caller
// that wants to know without paying for a verification asks this question first. Storage that does
// not implement it (PostgreSQL) chains its log.
func (r *FileRepository) AuditChained() bool { return false }

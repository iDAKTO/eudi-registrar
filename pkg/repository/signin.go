// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"fmt"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
)

// Storage operations of the sign-in path. They change only what a sign-in changes, so that a
// sign-in never writes a stale copy of an account over a concurrent change of role or status
//, and expired sessions can be purged.

// ActivateInvitedUser moves the account from "invited" to "active" and records its sign-in time,
// in one conditional write: nothing else of the account is written. It reports false, and changes
// nothing, when the account is no longer in the invited state (it was disabled, re-invited or
// activated meanwhile).
func (r *PostgresRepository) ActivateInvitedUser(userID string, at time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tag, err := r.qe().Exec(ctx,
		`UPDATE users SET status = $2, updated_at = $3, last_login_at = $3 WHERE id = $1 AND status = $4`,
		userID, model.UserStatusActive, at, model.UserStatusInvited)
	if err != nil {
		return false, fmt.Errorf("activating account %s: %w", userID, err)
	}
	return tag.RowsAffected() == 1, nil
}

// ActivateInvitedUser: see PostgresRepository.ActivateInvitedUser.
func (r *FileRepository) ActivateInvitedUser(userID string, at time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.userIndex {
		if u.ID != userID && u.Username != userID {
			continue
		}
		if !strings.EqualFold(u.Status, model.UserStatusInvited) {
			return false, nil
		}
		cp := *u
		cp.Status = model.UserStatusActive
		cp.UpdatedAt = at
		cp.LastLoginAt = &at
		return true, r.saveUserLocked(&cp)
	}
	return false, nil
}

// DeleteExpiredSessions removes the sessions whose expiry is before the given time, and returns
// how many were removed.
func (r *PostgresRepository) DeleteExpiredSessions(before time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tag, err := r.qe().Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("purging expired sessions: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// DeleteExpiredSessions: see PostgresRepository.DeleteExpiredSessions.
func (r *FileRepository) DeleteExpiredSessions(before time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for k, s := range r.sessions {
		if s.ExpiresAt.Before(before) {
			delete(r.sessions, k)
			n++
		}
	}
	return n, nil
}

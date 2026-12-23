// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"eudi-registrar/pkg/model"
)

// LockRequest locks a request and returns a fresh copy of it, whatever its status. It is the
// variant of LockRequestForReview for the actions that are valid in more than one status (a
// comment, an assignment, an abandonment, a reply of the declarant): the caller checks the
// status of the returned copy, inside the same transaction, before it saves anything.
//
// With PostgreSQL the row is locked FOR UPDATE until the transaction ends. With file storage the
// lock is the one of WithTx.
func (r *PostgresRepository) LockRequest(ctx context.Context, requestID string) (*model.Request, error) {
	if hasNUL(requestID) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var data []byte
	var formatVer int
	err := r.qe().QueryRow(ctx, `SELECT data, format_version FROM registration_requests WHERE id = $1 FOR UPDATE`, requestID).Scan(&data, &formatVer)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("locking request %s: %w", requestID, err)
	}
	if !IsFormatVersionSupported(formatVer) {
		return nil, fmt.Errorf("unsupported format_version %d for request %s", formatVer, requestID)
	}
	var req model.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("unmarshalling locked request %s: %w", requestID, err)
	}
	return &req, nil
}

// LockRequest returns a copy of the stored request, whatever its status.
func (r *FileRepository) LockRequest(ctx context.Context, requestID string) (*model.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	req, ok := r.requestIndex[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *req
	return &cp, nil
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"eudi-registrar/pkg/model"
)

// ErrDuplicateOrganisation is returned when an organisation of the register already has one of the
// identifiers (or the organisation identifier) of the record that is saved: the identifiers of an
// organisation name one legal person and belong to one record.
var ErrDuplicateOrganisation = errors.New("another organisation of the register already has this identifier")

// sharingFinder is implemented by the storages that can look up the organisations sharing an
// identifier without reading the whole register.
type sharingFinder interface {
	findOtherWRPsSharingIdentifier(wrp *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error)
}

// FindOtherWRPsSharingIdentifier returns the organisations other than wrp (by Identifier) that
// declare an identifier of wrp, with the identifier they share. PostgreSQL answers from the
// normalised lookup table (an index, not a scan of the register); file storage compares in
// memory. Any other storage is read in full, once.
func FindOtherWRPsSharingIdentifier(repo Repository, wrp *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error) {
	if f, ok := repo.(sharingFinder); ok {
		return f.findOtherWRPsSharingIdentifier(wrp)
	}
	all, _, err := repo.ListWRPs(WRPFilter{})
	if err != nil {
		return nil, nil, fmt.Errorf("reading the register: %w", err)
	}
	return filterSharing(all, wrp)
}

// filterSharing keeps, among the candidates, the organisations other than wrp that share an
// identifier with it, and the identifier they share.
func filterSharing(candidates []*model.WalletRelyingParty, wrp *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error) {
	var found []*model.WalletRelyingParty
	var shared []model.Identifier
	for _, other := range candidates {
		if other.Identifier == wrp.Identifier {
			continue
		}
		if id, ok := model.SharedIdentifier(wrp, other); ok {
			found = append(found, other)
			shared = append(shared, id)
		}
	}
	return found, shared, nil
}

func (r *FileRepository) findOtherWRPsSharingIdentifier(wrp *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	candidates := make([]*model.WalletRelyingParty, 0, len(r.wrpIndex))
	for _, other := range r.wrpIndex {
		candidates = append(candidates, other)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Identifier < candidates[j].Identifier })
	found, shared, _ := filterSharing(candidates, wrp)
	for i, o := range found {
		cp := *o
		found[i] = &cp
	}
	return found, shared, nil
}

// findOtherWRPsSharingIdentifier looks the identifiers of wrp up in wrp_identifier_index (type
// in upper case, the value reduced to its ASCII letters and digits: the form in which
// model.SharedIdentifier compares them, computed by the database for both sides from an explicit
// set of characters, migration 10) and the organisation identifier in
// wrp_entities.sub, then confirms each candidate with model.SharedIdentifier.
func (r *PostgresRepository) findOtherWRPsSharingIdentifier(wrp *model.WalletRelyingParty) ([]*model.WalletRelyingParty, []model.Identifier, error) {
	types := make([]string, 0, len(wrp.Identifiers))
	values := make([]string, 0, len(wrp.Identifiers))
	for _, id := range wrp.Identifiers {
		if strings.TrimSpace(id.Value) == "" {
			continue
		}
		types = append(types, id.Type)
		values = append(values, id.Value)
	}
	org := wrp.ComputeOrganizationIdentifier()
	if len(types) == 0 && org == "" {
		return nil, nil, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const query = `
		SELECT e.data, e.format_version
		  FROM wrp_entities e
		 WHERE e.id <> $1
		   AND (
		        EXISTS (
		            SELECT 1
		              FROM unnest($2::text[], $3::text[]) AS w(t, v)
		              JOIN wrp_identifier_index i
		                ON i.id_type = wrp_normalize_identifier_type(w.t)
		               AND i.id_value = wrp_normalize_identifier_value(w.v)
		             WHERE i.entity_id = e.id)
		        OR ($4 <> '' AND wrp_normalize_identifier_value(e.sub) = wrp_normalize_identifier_value($4))
		   )
		 ORDER BY e.id COLLATE "C"`
	rows, err := r.qe().Query(ctx, query, wrp.Identifier, types, values, org)
	if err != nil {
		return nil, nil, fmt.Errorf("looking up the identifiers of %s: %w", wrp.Identifier, err)
	}
	defer rows.Close()
	var candidates []*model.WalletRelyingParty
	for rows.Next() {
		var raw []byte
		var formatVer int
		if err := rows.Scan(&raw, &formatVer); err != nil {
			return nil, nil, fmt.Errorf("reading an organisation: %w", err)
		}
		if !IsFormatVersionSupported(formatVer) {
			return nil, nil, fmt.Errorf("unsupported format_version %d in the register", formatVer)
		}
		var other model.WalletRelyingParty
		if err := json.Unmarshal(raw, &other); err != nil {
			return nil, nil, fmt.Errorf("decoding an organisation: %w", err)
		}
		candidates = append(candidates, &other)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return filterSharing(candidates, wrp)
}

// isUniqueViolation reports whether a PostgreSQL error is a unique-constraint violation (23505).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

type queryExecer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// CurrentFormatVersion represents the current JSONB document schema version written by this binary.
const CurrentFormatVersion int = 1

// SupportedFormatVersions defines all JSONB document schema versions readable by this binary.
var SupportedFormatVersions = map[int]bool{
	1: true,
}

// IsFormatVersionSupported returns true if the given format_version can be read by this binary.
func IsFormatVersionSupported(version int) bool {
	return SupportedFormatVersions[version]
}

func wrpSub(wrp *model.WalletRelyingParty) string {
	if wrp == nil {
		return ""
	}
	if sub := wrp.ComputeOrganizationIdentifier(); sub != "" {
		return sub
	}
	return wrp.Identifier
}

func reqApplicant(req *model.Request) (string, string) {
	if req == nil {
		return "", ""
	}
	email := req.SubmittedBy
	name := req.SubmittedBy
	if req.Proposed.Contact != nil && req.Proposed.Contact.Email != "" {
		email = req.Proposed.Contact.Email
	}
	if req.Proposed.LegalName != "" {
		name = req.Proposed.LegalName
	}
	return email, name
}

// PostgresRepository implements Repository using a PostgreSQL connection pool.
type PostgresRepository struct {
	pool *pgxpool.Pool
	tx   pgx.Tx
}

// NewPostgresRepository creates a new PostgresRepository.
func NewPostgresRepository(pool *pgxpool.Pool) *PostgresRepository {
	return &PostgresRepository{pool: pool}
}

// Pool returns the underlying pgxpool.Pool.
func (r *PostgresRepository) Pool() *pgxpool.Pool {
	return r.pool
}

func (r *PostgresRepository) qe() queryExecer {
	if r.tx != nil {
		return r.tx
	}
	return r.pool
}

// WithTx executes the given function within a database transaction.
// If the repository is already operating inside a transaction, the existing transaction is reused.
func (r *PostgresRepository) WithTx(ctx context.Context, fn func(txRepo Repository) error) error {
	if r.tx != nil {
		return fn(r)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	txRepo := &PostgresRepository{
		pool: r.pool,
		tx:   tx,
	}

	if err := fn(txRepo); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}

// Ping verifies connectivity to the PostgreSQL cluster.
func (r *PostgresRepository) Ping(ctx context.Context) error {
	if r.pool == nil {
		return errors.New("postgres connection pool is nil")
	}
	return r.pool.Ping(ctx)
}

// Reload is a no-op for PostgreSQL since state is queried directly from database.
func (r *PostgresRepository) Reload() error {
	return nil
}

// ============================================================================
// WRP Operations
// ============================================================================

func (r *PostgresRepository) GetWRP(identifier string) (*model.WalletRelyingParty, error) {
	if hasNUL(identifier) {
		return nil, ErrNotFound // PostgreSQL cannot compare with it: nothing is stored under it
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var data []byte
	var formatVer int
	err := r.qe().QueryRow(ctx, "SELECT data, format_version FROM wrp_entities WHERE id = $1", identifier).Scan(&data, &formatVer)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying wrp %s: %w", identifier, err)
	}

	if !IsFormatVersionSupported(formatVer) {
		return nil, fmt.Errorf("unsupported format_version %d for wrp %s", formatVer, identifier)
	}

	var wrp model.WalletRelyingParty
	if err := json.Unmarshal(data, &wrp); err != nil {
		return nil, fmt.Errorf("unmarshalling wrp %s: %w", identifier, err)
	}

	return &wrp, nil
}

func (r *PostgresRepository) GetWRPVersion(identifier string, version int) (*model.WalletRelyingParty, error) {
	if hasNUL(identifier) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Check if current version
	var curVersion int
	var curData []byte
	var curFormatVer int
	err := r.qe().QueryRow(ctx, "SELECT version, data, format_version FROM wrp_entities WHERE id = $1", identifier).Scan(&curVersion, &curData, &curFormatVer)
	if err == nil && curVersion == version {
		if !IsFormatVersionSupported(curFormatVer) {
			return nil, fmt.Errorf("unsupported format_version %d for wrp %s", curFormatVer, identifier)
		}
		var wrp model.WalletRelyingParty
		if err := json.Unmarshal(curData, &wrp); err == nil {
			return &wrp, nil
		}
	}

	// 2. Check snapshot history
	var snapshot []byte
	var snapFormatVer int
	err = r.qe().QueryRow(ctx, "SELECT snapshot, format_version FROM wrp_versions WHERE entity_id = $1 AND version = $2", identifier, version).Scan(&snapshot, &snapFormatVer)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying wrp version %s v%d: %w", identifier, version, err)
	}

	if !IsFormatVersionSupported(snapFormatVer) {
		return nil, fmt.Errorf("unsupported format_version %d for wrp version %s v%d", snapFormatVer, identifier, version)
	}

	var wrp model.WalletRelyingParty
	if err := json.Unmarshal(snapshot, &wrp); err != nil {
		return nil, fmt.Errorf("unmarshalling wrp version %s v%d: %w", identifier, version, err)
	}

	return &wrp, nil
}

func (r *PostgresRepository) ArchiveWRPVersion(identifier string, version int, wrp *model.WalletRelyingParty) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	snap, err := json.Marshal(wrp)
	if err != nil {
		return fmt.Errorf("marshalling wrp snapshot: %w", err)
	}

	createdAt := wrp.UpdatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	// Forward-only & immutable: snapshots are NEVER overwritten
	query := `
		INSERT INTO wrp_versions (entity_id, version, status, snapshot, created_at, format_version)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (entity_id, version) DO NOTHING
	`
	_, err = r.qe().Exec(ctx, query, identifier, version, string(wrp.Status), snap, createdAt, CurrentFormatVersion)
	if err != nil {
		return fmt.Errorf("archiving wrp version %s v%d: %w", identifier, version, err)
	}
	return nil
}

func (r *PostgresRepository) ListWRPVersions(identifier string) ([]int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `
		SELECT version FROM wrp_versions WHERE entity_id = $1
		UNION
		SELECT version FROM wrp_entities WHERE id = $1
		ORDER BY version ASC
	`
	rows, err := r.qe().Query(ctx, query, identifier)
	if err != nil {
		return nil, fmt.Errorf("listing wrp versions %s: %w", identifier, err)
	}
	defer rows.Close()

	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err == nil {
			versions = append(versions, v)
		}
	}
	return versions, rows.Err()
}

func (r *PostgresRepository) SaveWRP(wrp *model.WalletRelyingParty) error {
	if err := checkNoNUL(wrp); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if r.tx != nil {
		return r.saveWRPWithTx(ctx, r.tx, wrp)
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("starting tx for SaveWRP: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := r.saveWRPWithTx(ctx, tx, wrp); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepository) saveWRPWithTx(ctx context.Context, tx pgx.Tx, wrp *model.WalletRelyingParty) error {
	// Lock existing row if present
	var existingVersion int
	var existingData []byte
	var existingStatus, existingSub string
	err := tx.QueryRow(ctx, "SELECT version, status, data, sub FROM wrp_entities WHERE id = $1 FOR UPDATE", wrp.Identifier).Scan(&existingVersion, &existingStatus, &existingData, &existingSub)

	now := time.Now().UTC()
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Insert new WRP
			if wrp.Version <= 0 {
				wrp.Version = 1
			}
			if wrp.RegisteredAt.IsZero() {
				wrp.RegisteredAt = now
			}
			wrp.UpdatedAt = now
			if wrp.Status == "" {
				wrp.Status = model.WRPStatusRegistered
			}

			if err := checkIdentifierNamespaces(ctx, tx, wrp); err != nil {
				return err
			}

			payload, err := json.Marshal(wrp)
			if err != nil {
				return fmt.Errorf("marshalling wrp: %w", err)
			}

			insertSQL := `
				INSERT INTO wrp_entities (
					id, sub, country, legal_name, trade_name, status, version,
					is_psb, is_intermediary, registered_at, updated_at, data, format_version
				) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			`
			_, err = tx.Exec(ctx, insertSQL,
				wrp.Identifier,
				wrpSub(wrp),
				wrp.Country,
				wrp.LegalName,
				wrp.TradeName,
				wrp.Status,
				wrp.Version,
				wrp.IsPSB,
				wrp.IsIntermediary,
				wrp.RegisteredAt,
				wrp.UpdatedAt,
				payload,
				CurrentFormatVersion,
			)
			if err != nil {
				if isUniqueViolation(err) {
					return fmt.Errorf("%w: %s", ErrDuplicateOrganisation, wrp.Identifier)
				}
				return fmt.Errorf("inserting new wrp %s: %w", wrp.Identifier, err)
			}
			return nil
		}
		return fmt.Errorf("checking existing wrp %s: %w", wrp.Identifier, err)
	}

	// Optimistic locking: the caller read version N and writes N (or N+1). A higher stored
	// version means another change was saved after the caller read the record.
	if wrp.Version > 0 && wrp.Version < existingVersion {
		return ErrConflict
	}

	// Existing entity: archive previous snapshot in wrp_versions (never overwritten: DO NOTHING)
	archiveSQL := `
		INSERT INTO wrp_versions (entity_id, version, status, snapshot, created_at, format_version)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (entity_id, version) DO NOTHING
	`
	_, err = tx.Exec(ctx, archiveSQL, wrp.Identifier, existingVersion, existingStatus, existingData, now, CurrentFormatVersion)
	if err != nil {
		return fmt.Errorf("archiving wrp version %s v%d: %w", wrp.Identifier, existingVersion, err)
	}

	targetVersion := existingVersion + 1
	if wrp.Version > targetVersion {
		targetVersion = wrp.Version
	}
	wrp.Version = targetVersion
	wrp.UpdatedAt = now

	// A record already stored keeps being saved even if its stored data predates the rule; only a
	// change of the organisation identifier is checked.
	if wrpSub(wrp) != existingSub {
		if err := checkIdentifierNamespaces(ctx, tx, wrp); err != nil {
			return err
		}
	}

	payload, err := json.Marshal(wrp)
	if err != nil {
		return fmt.Errorf("marshalling updated wrp: %w", err)
	}

	updateSQL := `
		UPDATE wrp_entities SET
			sub = $1,
			country = $2,
			legal_name = $3,
			trade_name = $4,
			status = $5,
			version = $6,
			is_psb = $7,
			is_intermediary = $8,
			updated_at = $9,
			data = $10,
			format_version = $11
		WHERE id = $12 AND version = $13
	`
	tag, err := tx.Exec(ctx, updateSQL,
		wrpSub(wrp),
		wrp.Country,
		wrp.LegalName,
		wrp.TradeName,
		wrp.Status,
		wrp.Version,
		wrp.IsPSB,
		wrp.IsIntermediary,
		wrp.UpdatedAt,
		payload,
		CurrentFormatVersion,
		wrp.Identifier,
		existingVersion,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: %s", ErrDuplicateOrganisation, wrp.Identifier)
		}
		return fmt.Errorf("updating wrp %s: %w", wrp.Identifier, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: wrp %s concurrent modification detected", ErrConflict, wrp.Identifier)
	}

	return nil
}

// checkIdentifierNamespaces refuses an organisation whose identifier or organisation identifier
// (sub) equals, up to case, the identifier or the organisation identifier of another one: the two
// names are looked up by the same path of the register and must never designate two records. (The
// unique constraints keep two identifiers, and two organisation identifiers, apart for the same
// spelling only.) It first takes a transaction lock on a fixed key, so that two saves at the same
// moment, each with a name equal to the other's, are not both stored: the second waits for the
// first to commit and then sees it. A replica of a version that does not take the lock does not
// wait for it (docs/DB.md, rolling update).
func checkIdentifierNamespaces(ctx context.Context, tx pgx.Tx, wrp *model.WalletRelyingParty) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", advisoryKey(lockNamespaceIdentifiers, lockIdentifierNamespaces)); err != nil {
		return fmt.Errorf("locking the identifiers of %s: %w", wrp.Identifier, err)
	}
	var other string
	err := tx.QueryRow(ctx, `SELECT id FROM wrp_entities
		 WHERE id <> $1
		   AND (wrp_fold_identifier(id) IN (wrp_fold_identifier($1), wrp_fold_identifier($2))
		        OR wrp_fold_identifier(sub) IN (wrp_fold_identifier($1), wrp_fold_identifier($2)))
		 LIMIT 1`, wrp.Identifier, wrpSub(wrp)).Scan(&other)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking the identifiers of %s: %w", wrp.Identifier, err)
	}
	return fmt.Errorf("%w: %s collides with the identifier or the organisation identifier of another organisation", ErrDuplicateOrganisation, wrp.Identifier)
}

// unreadableWRPRows counts the organisation rows that could not be read by a listing.
var unreadableWRPRows atomic.Int64

// lastUnreadableWRPRows is the number of rows that the last complete listing of a pass that skips
// unreadable rows (WRPFilter.SkipUnreadable) had to leave out: 0 when the last such pass read
// every row.
var lastUnreadableWRPRows atomic.Int64

// UnreadableWRPRows returns the number of organisation rows that a listing could not read since
// the start of the process (a row that cannot be scanned, is of a format this binary does not
// support, or does not decode).
func UnreadableWRPRows() int64 { return unreadableWRPRows.Load() }

// UnreadableWRPRowsNow returns the number of organisation rows that the last complete pass that
// skips unreadable rows left out (see WRPFilter.SkipUnreadable); operations watch it, as it falls
// back to 0 once the rows are repaired.
func UnreadableWRPRowsNow() int64 { return lastUnreadableWRPRows.Load() }

// unreadableWRPRow logs and counts an organisation row that cannot be read and returns the error
// that stops the listing. A listing that skipped the row would silently leave the organisation
// out of the public register: a loud failure is safer than a silent omission. The passes that
// must go on without the row (start-up, renewals, purges) ask to skip it with
// WRPFilter.SkipUnreadable; they log and count it all the same.
func unreadableWRPRow(id string, cause error) error {
	unreadableWRPRows.Add(1)
	log.Printf("repository: organisation row %q cannot be read: %v", id, cause)
	return fmt.Errorf("the register holds an organisation row that cannot be read (%q): %w", id, cause)
}

// ListWRPs returns the organisations that match the filter, in byte order of their identifier
// (the order of the Go code and of file storage, whatever the collation of the database). A
// filter with no Limit returns every matching organisation; with a Limit the next cursor is set
// when more follow, and a call with that cursor resumes after the last identifier returned.
// The paging is done by the database (a keyset on the identifier in the "C" collation); only the
// criteria that need the decoded record are applied here, and the listing stops as soon as the
// page is full.
func (r *PostgresRepository) ListWRPs(f WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	after, err := decodeWRPCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var sb strings.Builder
	var args []any
	sb.WriteString("SELECT id, data, format_version FROM wrp_entities WHERE 1=1")

	if f.Country != "" {
		args = append(args, strings.ToUpper(f.Country))
		sb.WriteString(fmt.Sprintf(" AND country = $%d", len(args)))
	}
	if f.Status != "" {
		if strings.EqualFold(f.Status, "ACTIVE") {
			args = append(args, model.WRPStatusRegistered)
			sb.WriteString(fmt.Sprintf(" AND (status = $%d OR status = 'ACTIVE')", len(args)))
		} else {
			args = append(args, f.Status)
			sb.WriteString(fmt.Sprintf(" AND status = $%d", len(args)))
		}
	}
	if f.IsIntermediary != nil {
		args = append(args, *f.IsIntermediary)
		sb.WriteString(fmt.Sprintf(" AND is_intermediary = $%d", len(args)))
	}
	if after != "" {
		args = append(args, after)
		sb.WriteString(fmt.Sprintf(` AND id COLLATE "C" > $%d`, len(args)))
	}
	sb.WriteString(` ORDER BY id COLLATE "C" ASC`)
	// With no criterion on the decoded record the database can stop at the end of the page
	// (one more row tells whether another page follows).
	if f.Limit > 0 && !f.needsContentFilter() {
		args = append(args, f.Limit+1)
		sb.WriteString(fmt.Sprintf(" LIMIT $%d", len(args)))
	}

	rows, err := r.qe().Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, "", fmt.Errorf("querying wrp_entities: %w", err)
	}
	defer rows.Close()

	var matches []*model.WalletRelyingParty
	more := false
	skipped := int64(0)
	for rows.Next() {
		var id string
		var raw []byte
		var formatVer int
		var wrp model.WalletRelyingParty
		cause := rows.Scan(&id, &raw, &formatVer)
		if cause != nil {
			cause = fmt.Errorf("reading the row: %w", cause)
		} else if !IsFormatVersionSupported(formatVer) {
			cause = fmt.Errorf("unsupported format_version %d", formatVer)
		} else if err := json.Unmarshal(raw, &wrp); err != nil {
			cause = fmt.Errorf("decoding the record: %w", err)
		}
		if cause != nil {
			err := unreadableWRPRow(id, cause)
			if !f.SkipUnreadable {
				return nil, "", err
			}
			skipped++
			continue
		}
		if !f.matchesContent(&wrp) {
			continue
		}
		if f.Limit > 0 && len(matches) == f.Limit {
			more = true
			break
		}
		matches = append(matches, &wrp)
	}
	if !more {
		if err := rows.Err(); err != nil {
			return nil, "", err
		}
		if f.SkipUnreadable && f.Limit == 0 {
			lastUnreadableWRPRows.Store(skipped)
		}
	}

	nextCursor := ""
	if more {
		nextCursor = encodeWRPCursor(matches[len(matches)-1].Identifier)
	}
	return matches, nextCursor, nil
}

// ============================================================================
// Request Operations
// ============================================================================

func (r *PostgresRepository) GetRequest(requestID string) (*model.Request, error) {
	if hasNUL(requestID) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var data []byte
	var formatVer int
	err := r.qe().QueryRow(ctx, "SELECT data, format_version FROM registration_requests WHERE id = $1", requestID).Scan(&data, &formatVer)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying request %s: %w", requestID, err)
	}

	if !IsFormatVersionSupported(formatVer) {
		return nil, fmt.Errorf("unsupported format_version %d for request %s", formatVer, requestID)
	}

	var req model.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("unmarshalling request %s: %w", requestID, err)
	}

	return &req, nil
}

// LockRequestForReview locks the request row FOR UPDATE in the current transaction and verifies
// that it is in UNDER_REVIEW status. If it is already processed or not in UNDER_REVIEW,
// ErrRequestAlreadyProcessed is returned.
func (r *PostgresRepository) LockRequestForReview(ctx context.Context, requestID string) (*model.Request, error) {
	if hasNUL(requestID) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var status string
	var data []byte
	var formatVer int
	query := `SELECT status, data, format_version FROM registration_requests WHERE id = $1 FOR UPDATE`
	err := r.qe().QueryRow(ctx, query, requestID).Scan(&status, &data, &formatVer)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("locking request %s: %w", requestID, err)
	}

	if status != string(model.ReqStatusUnderReview) {
		return nil, ErrRequestAlreadyProcessed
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

func (r *PostgresRepository) SaveRequest(req *model.Request) error {
	if err := checkNoNUL(req); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	data, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshalling request %s: %w", req.RequestID, err)
	}
	if err := checkReadsBack(data, &model.Request{}); err != nil {
		return fmt.Errorf("request %s: %w", req.RequestID, err)
	}

	now := time.Now().UTC()
	if req.CreatedAt.IsZero() {
		req.CreatedAt = now
	}
	req.UpdatedAt = now

	applicantEmail, applicantName := reqApplicant(req)

	query := `
		INSERT INTO registration_requests (
			id, type, status, wrp_identifier, applicant_email, applicant_name,
			assigned_to, created_at, updated_at, data, format_version, submitted_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (id) DO UPDATE SET
			type = EXCLUDED.type,
			status = EXCLUDED.status,
			wrp_identifier = EXCLUDED.wrp_identifier,
			applicant_email = EXCLUDED.applicant_email,
			applicant_name = EXCLUDED.applicant_name,
			assigned_to = EXCLUDED.assigned_to,
			updated_at = EXCLUDED.updated_at,
			data = EXCLUDED.data,
			format_version = EXCLUDED.format_version,
			submitted_by = EXCLUDED.submitted_by
	`
	_, err = r.qe().Exec(ctx, query,
		req.RequestID,
		req.Type,
		req.Status,
		req.WRPIdentifier,
		applicantEmail,
		applicantName,
		req.AssignedTo,
		req.CreatedAt,
		req.UpdatedAt,
		data,
		CurrentFormatVersion,
		req.SubmittedBy,
	)
	if err != nil {
		return fmt.Errorf("saving request %s: %w", req.RequestID, err)
	}

	return nil
}

func (r *PostgresRepository) DeleteRequest(requestID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "DELETE FROM registration_requests WHERE id = $1", requestID)
	if err != nil {
		return fmt.Errorf("deleting request %s: %w", requestID, err)
	}
	_, _ = r.qe().Exec(ctx, "DELETE FROM attachments WHERE request_id = $1", requestID)
	return nil
}

func (r *PostgresRepository) ListRequests(f RequestFilter) ([]*model.Request, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sb strings.Builder
	var countSb strings.Builder
	var args []any

	sb.WriteString("SELECT id, data, format_version FROM registration_requests WHERE 1=1")
	countSb.WriteString("SELECT COUNT(*) FROM registration_requests WHERE 1=1")

	if f.Type != "" {
		args = append(args, f.Type)
		p := fmt.Sprintf(" AND type = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.Status != "" {
		args = append(args, f.Status)
		p := fmt.Sprintf(" AND status = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.WRPIdentifier != "" {
		args = append(args, f.WRPIdentifier)
		p := fmt.Sprintf(" AND wrp_identifier = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.SubmittedBy != "" {
		args = append(args, f.SubmittedBy)
		p := fmt.Sprintf(" AND submitted_by = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.OpenIdentity {
		p := " AND type IN ('CREATE', 'UPDATE_IDENTITY') AND status IN ('SUBMITTED', 'UNDER_REVIEW', 'INFO_REQUIRED')"
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.AssignedTo != "" {
		args = append(args, f.AssignedTo)
		p := fmt.Sprintf(" AND assigned_to = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if !f.CreatedSince.IsZero() {
		args = append(args, f.CreatedSince)
		p := fmt.Sprintf(" AND created_at >= $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}

	var total int
	if err := r.qe().QueryRow(ctx, countSb.String(), args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting registration_requests: %w", err)
	}

	sb.WriteString(" ORDER BY created_at DESC")
	if f.Limit > 0 {
		args = append(args, f.Limit)
		sb.WriteString(fmt.Sprintf(" LIMIT $%d", len(args)))
	}
	if f.Offset > 0 {
		args = append(args, f.Offset)
		sb.WriteString(fmt.Sprintf(" OFFSET $%d", len(args)))
	}

	rows, err := r.qe().Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("querying registration_requests: %w", err)
	}
	defer rows.Close()

	// A row that cannot be read is never left out silently: the list feeds the bound on open
	// requests and the rule of one open request per organisation. The readable requests are
	// returned with the error of the first unreadable row, so that a page that ignores the error
	// keeps listing them and a limit that checks it stops; SkipUnreadable logs the row instead.
	var requests []*model.Request
	var unreadable error
	for rows.Next() {
		var id string
		var raw []byte
		var formatVer int
		var req model.Request
		cause := rows.Scan(&id, &raw, &formatVer)
		if cause != nil {
			cause = fmt.Errorf("reading the row: %w", cause)
		} else if !IsFormatVersionSupported(formatVer) {
			cause = fmt.Errorf("unsupported format_version %d", formatVer)
		} else if err := json.Unmarshal(raw, &req); err != nil {
			cause = fmt.Errorf("decoding the record: %w", err)
		}
		if cause != nil {
			log.Printf("repository: request row %q cannot be read: %v", id, cause)
			if unreadable == nil {
				unreadable = fmt.Errorf("the register holds a request row that cannot be read (%q): %w", id, cause)
			}
			continue
		}
		requests = append(requests, &req)
	}
	if err := rows.Err(); err != nil {
		return requests, total, err
	}
	if unreadable != nil && !f.SkipUnreadable {
		return requests, total, unreadable
	}
	return requests, total, nil
}

// ============================================================================
// User Operations
// ============================================================================

func (r *PostgresRepository) GetUser(idOrUsername string) (*model.User, error) {
	return r.queryUser("id = $1 OR email = $1", idOrUsername)
}

// queryUser loads one account (with its linked identities) selected by a condition with one
// parameter.
func (r *PostgresRepository) queryUser(condition, arg string) (*model.User, error) {
	if hasNUL(arg) {
		return nil, ErrNotFound
	}
	idOrUsername := arg
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Read inside a transaction, the row is locked until the transaction ends: a check made on it
	// (account administration) holds when the change is written.
	lock := ""
	if r.tx != nil {
		lock = " FOR UPDATE"
	}
	query := `
		SELECT id, email, name, role, status, allowed_providers, created_at, updated_at, last_login_at, data, format_version
		FROM users
		WHERE ` + condition + `
		ORDER BY created_at ASC, id ASC
		LIMIT 1` + lock + `
	`
	var (
		id, email, name, role, status string
		allowedProviders              []string
		createdAt, updatedAt          time.Time
		lastLoginAt                   *time.Time
		rawJSON                       []byte
		userFormatVer                 int
	)

	err := r.qe().QueryRow(ctx, query, arg).Scan(
		&id, &email, &name, &role, &status, &allowedProviders,
		&createdAt, &updatedAt, &lastLoginAt, &rawJSON, &userFormatVer,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("querying user %s: %w", idOrUsername, err)
	}

	if !IsFormatVersionSupported(userFormatVer) {
		return nil, fmt.Errorf("unsupported format_version %d for user %s", userFormatVer, idOrUsername)
	}

	var u model.User
	if len(rawJSON) > 0 {
		_ = json.Unmarshal(rawJSON, &u)
	}
	u.ID = id
	u.Username = email
	u.Email = email
	u.DisplayName = name
	u.Role = role
	u.Status = status
	u.AllowedProviders = allowedProviders
	u.CreatedAt = createdAt
	u.UpdatedAt = updatedAt
	u.LastLoginAt = lastLoginAt

	// The linked identities are read from their table only: the copy kept with the row may carry
	// the ones the account had when it was last saved (linked twice, or unlinked since).
	u.Identities = nil
	idRows, err := r.qe().Query(ctx, "SELECT id, user_id, provider, iss, sub, email_at_link, linked_at, last_authenticated_at, claims_snapshot, format_version FROM user_identities WHERE user_id = $1", id)
	if err != nil {
		return nil, fmt.Errorf("reading the identities of user %s: %w", idOrUsername, err)
	}
	defer idRows.Close()
	for idRows.Next() {
		var ident model.UserIdentity
		var claimsRaw []byte
		var identFormatVer int
		if err := idRows.Scan(&ident.ID, &ident.UserID, &ident.Provider, &ident.Iss, &ident.Sub, &ident.EmailAtLink, &ident.LinkedAt, &ident.LastAuthenticatedAt, &claimsRaw, &identFormatVer); err != nil {
			return nil, fmt.Errorf("reading an identity of user %s: %w", idOrUsername, err)
		}
		if !IsFormatVersionSupported(identFormatVer) {
			continue
		}
		if len(claimsRaw) > 0 {
			_ = json.Unmarshal(claimsRaw, &ident.ClaimsSnapshot)
		}
		u.Identities = append(u.Identities, &ident)
	}
	if err := idRows.Err(); err != nil {
		return nil, fmt.Errorf("reading the identities of user %s: %w", idOrUsername, err)
	}

	return &u, nil
}

// GetUserByEmail looks an account up by e-mail address only, case-insensitively.
func (r *PostgresRepository) GetUserByEmail(email string) (*model.User, error) {
	normalized := NormalizeEmail(email)
	if normalized == "" {
		return nil, ErrNotFound
	}
	// The stored address is already normalised (NormalizeEmail folds ASCII letters only). The
	// comparison folds ASCII letters only too: with the collation of the database, lower() also
	// folds other letters (the Kelvin sign into "k", for example), so that an account stored with
	// such a character could be reached by an address that has none.
	return r.queryUser(`lower(email COLLATE "C") = $1`, normalized)
}

func (r *PostgresRepository) SaveUser(user *model.User) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.saveUser(ctx, user)
}

// userAdminAdvisoryLockKey is the key of the transaction-level advisory lock that serialises the
// changes that can remove an active administrator. Derived from the ASCII string "WRPADMIN".
const userAdminAdvisoryLockKey int64 = 0x57525041444D494E

// SaveUserProtectingLastAdmin saves the account and refuses, atomically, a change that would
// leave the registrar without an active administrator.
func (r *PostgresRepository) SaveUserProtectingLastAdmin(user *model.User) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return r.WithTx(ctx, func(txRepo Repository) error {
		tr := txRepo.(*PostgresRepository)
		if _, err := tr.tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", userAdminAdvisoryLockKey); err != nil {
			return fmt.Errorf("locking the administrator accounts: %w", err)
		}
		var storedRole, storedStatus string
		err := tr.tx.QueryRow(ctx, "SELECT role, status FROM users WHERE id = $1", user.ID).Scan(&storedRole, &storedStatus)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// A new account cannot remove an administrator.
		case err != nil:
			return fmt.Errorf("reading the stored account %s: %w", user.ID, err)
		default:
			wasActiveAdmin := storedRole == model.RoleAdmin && storedStatus == model.UserStatusActive
			// An empty status is stored as "invited" (see saveUser): it does not keep an administrator active.
			staysActiveAdmin := strings.EqualFold(user.Role, model.RoleAdmin) && strings.EqualFold(user.Status, model.UserStatusActive)
			if wasActiveAdmin && !staysActiveAdmin {
				var others int
				if err := tr.tx.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id <> $1", user.ID).Scan(&others); err != nil {
					return fmt.Errorf("counting the other administrators: %w", err)
				}
				if others == 0 {
					return ErrLastActiveAdmin
				}
			}
		}
		return tr.saveUser(ctx, user)
	})
}

func (r *PostgresRepository) saveUser(ctx context.Context, user *model.User) error {
	if err := checkNoNUL(user); err != nil {
		return err
	}
	user.Email = NormalizeEmail(user.Email)
	if user.ID == "" {
		if user.Email != "" {
			user.ID = user.Email
		} else {
			user.ID = user.Username
		}
	}
	if user.Email == "" {
		user.Email = NormalizeEmail(user.Username)
	}
	if user.DisplayName == "" {
		user.DisplayName = user.Username
	}
	if user.Status == "" {
		user.Status = model.UserStatusInvited
	}
	// An empty list of allowed providers means "no restriction" (see the account page) and is
	// stored as such; the column must not be NULL.
	if user.AllowedProviders == nil {
		user.AllowedProviders = []string{}
	}

	// One account per normalised address: another account holding the same address, whatever
	// its case, refuses the save.
	var otherID string
	err := r.qe().QueryRow(ctx, `SELECT id FROM users WHERE lower(email COLLATE "C") = $1 AND id <> $2 LIMIT 1`, user.Email, user.ID).Scan(&otherID)
	if err == nil {
		return fmt.Errorf("saving user %s: %w: the e-mail address is held by another account", user.ID, ErrConflict)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("checking the e-mail address of user %s: %w", user.ID, err)
	}

	now := time.Now().UTC()
	if user.CreatedAt.IsZero() {
		user.CreatedAt = now
	}
	user.UpdatedAt = now

	rawJSON, err := json.Marshal(user)
	if err != nil {
		return fmt.Errorf("marshalling user %s: %w", user.ID, err)
	}

	query := `
		INSERT INTO users (
			id, email, name, role, status, allowed_providers, created_at, updated_at, last_login_at, data, format_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (id) DO UPDATE SET
			email = EXCLUDED.email,
			name = EXCLUDED.name,
			role = EXCLUDED.role,
			status = EXCLUDED.status,
			allowed_providers = EXCLUDED.allowed_providers,
			updated_at = EXCLUDED.updated_at,
			last_login_at = EXCLUDED.last_login_at,
			data = EXCLUDED.data,
			format_version = EXCLUDED.format_version
	`
	_, err = r.qe().Exec(ctx, query,
		user.ID,
		user.Email,
		user.DisplayName,
		user.Role,
		user.Status,
		user.AllowedProviders,
		user.CreatedAt,
		user.UpdatedAt,
		user.LastLoginAt,
		rawJSON,
		CurrentFormatVersion,
	)
	if err != nil {
		return fmt.Errorf("saving user %s: %w", user.ID, err)
	}

	return nil
}

func (r *PostgresRepository) ListUsers() ([]*model.User, error) {
	users, _, err := r.ListUsersFiltered(UserFilter{})
	return users, err
}

func (r *PostgresRepository) ListUsersFiltered(f UserFilter) ([]*model.User, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sb strings.Builder
	var countSb strings.Builder
	var args []any

	sb.WriteString("SELECT id, email, name, role, status, allowed_providers, created_at, updated_at, last_login_at, data, format_version FROM users WHERE 1=1")
	countSb.WriteString("SELECT COUNT(*) FROM users WHERE 1=1")

	if f.Role != "" {
		args = append(args, f.Role)
		p := fmt.Sprintf(" AND role = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}
	if f.Status != "" {
		args = append(args, f.Status)
		p := fmt.Sprintf(" AND status = $%d", len(args))
		sb.WriteString(p)
		countSb.WriteString(p)
	}

	var total int
	if err := r.qe().QueryRow(ctx, countSb.String(), args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("counting users: %w", err)
	}

	sb.WriteString(" ORDER BY email ASC")
	if f.Limit > 0 {
		args = append(args, f.Limit)
		sb.WriteString(fmt.Sprintf(" LIMIT $%d", len(args)))
	}
	if f.Offset > 0 {
		args = append(args, f.Offset)
		sb.WriteString(fmt.Sprintf(" OFFSET $%d", len(args)))
	}

	rows, err := r.qe().Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("querying users: %w", err)
	}
	defer rows.Close()

	var users []*model.User
	for rows.Next() {
		var (
			id, email, name, role, status string
			allowedProviders              []string
			createdAt, updatedAt          time.Time
			lastLoginAt                   *time.Time
			rawJSON                       []byte
			formatVer                     int
		)
		if err := rows.Scan(&id, &email, &name, &role, &status, &allowedProviders, &createdAt, &updatedAt, &lastLoginAt, &rawJSON, &formatVer); err != nil {
			return nil, 0, fmt.Errorf("reading an account: %w", err)
		}
		if !IsFormatVersionSupported(formatVer) {
			continue
		}
		var u model.User
		if len(rawJSON) > 0 {
			_ = json.Unmarshal(rawJSON, &u)
		}
		u.ID = id
		u.Username = email
		u.Email = email
		u.DisplayName = name
		u.Role = role
		u.Status = status
		u.AllowedProviders = allowedProviders
		u.CreatedAt = createdAt
		u.UpdatedAt = updatedAt
		u.LastLoginAt = lastLoginAt
		// The list does not read the linked identities; the copy kept with the row may be stale.
		u.Identities = nil
		users = append(users, &u)
	}

	return users, total, rows.Err()
}

func (r *PostgresRepository) CountActiveAdmins() (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var count int
	query := "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'"
	err := r.qe().QueryRow(ctx, query).Scan(&count)
	return count, err
}

func (r *PostgresRepository) LinkIdentity(identity *model.UserIdentity) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	claimsJSON, _ := json.Marshal(identity.ClaimsSnapshot)
	query := `
		INSERT INTO user_identities (
			id, user_id, provider, iss, sub, email_at_link, linked_at, last_authenticated_at, claims_snapshot, format_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (provider, iss, sub) DO UPDATE SET
			last_authenticated_at = EXCLUDED.last_authenticated_at,
			claims_snapshot = EXCLUDED.claims_snapshot,
			format_version = EXCLUDED.format_version
	`
	_, err := r.qe().Exec(ctx, query,
		identity.ID,
		identity.UserID,
		identity.Provider,
		identity.Iss,
		identity.Sub,
		identity.EmailAtLink,
		identity.LinkedAt,
		identity.LastAuthenticatedAt,
		claimsJSON,
		CurrentFormatVersion,
	)
	if err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	return nil
}

func (r *PostgresRepository) UnlinkIdentity(userID, provider string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "DELETE FROM user_identities WHERE user_id = $1 AND provider = $2", userID, provider)
	return err
}

func (r *PostgresRepository) GetUserByIdentity(provider, iss, sub string) (*model.User, error) {
	if hasNUL(provider, iss, sub) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var userID string
	err := r.qe().QueryRow(ctx, "SELECT user_id FROM user_identities WHERE provider = $1 AND iss = $2 AND sub = $3", provider, iss, sub).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	return r.GetUser(userID)
}

// ============================================================================
// Certificate & Key Operations
// ============================================================================

func (r *PostgresRepository) SaveWRPACCert(wrpID, serialHex string, certPEM, chainPEM []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	// The validity period is the certificate's own: it is not always a year (a signer may issue a
	// shorter one, and a certificate never outlives its issuer).
	notBefore, notAfter := now, now.Add(365*24*time.Hour)
	if block, _ := pem.Decode(certPEM); block != nil {
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			notBefore, notAfter = c.NotBefore.UTC(), c.NotAfter.UTC()
		}
	}
	query := `
		INSERT INTO certificates (
			serial_number, entity_id, role, cert_pem, chain_pem, not_before, not_after, status, created_at
		) VALUES ($1, $2, 'WRPAC', $3, $4, $5, $6, 'VALID', $7)
		ON CONFLICT (serial_number) DO UPDATE SET
			cert_pem = EXCLUDED.cert_pem,
			chain_pem = EXCLUDED.chain_pem
		WHERE certificates.entity_id = EXCLUDED.entity_id
	`
	// A serial number belongs to one organisation: saving it again for the same organisation
	// replaces the PEM, saving it for another one changes nothing and is an error.
	tag, err := r.qe().Exec(ctx, query, serialHex, wrpID, string(certPEM), string(chainPEM), notBefore, notAfter, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: certificate serial number %s belongs to another organisation", ErrConflict, serialHex)
	}
	return nil
}

func (r *PostgresRepository) GetWRPACCert(wrpID, serialHex string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var certPEM string
	err := r.qe().QueryRow(ctx, "SELECT cert_pem FROM certificates WHERE serial_number = $1", serialHex).Scan(&certPEM)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return []byte(certPEM), nil
}

func (r *PostgresRepository) GetWRPACChain(wrpID, serialHex string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var chainPEM string
	err := r.qe().QueryRow(ctx, "SELECT chain_pem FROM certificates WHERE serial_number = $1", serialHex).Scan(&chainPEM)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return []byte(chainPEM), nil
}

func (r *PostgresRepository) SaveWRPACKeyEnc(wrpID, serialHex string, encKey []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `
		INSERT INTO encrypted_keys (key_id, entity_id, encrypted_key, algorithm, created_at)
		VALUES ($1, $2, $3, 'EC-P256', NOW())
		ON CONFLICT (key_id) DO UPDATE SET encrypted_key = EXCLUDED.encrypted_key
		WHERE encrypted_keys.entity_id = EXCLUDED.entity_id
	`
	tag, err := r.qe().Exec(ctx, query, serialHex, wrpID, encKey)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: key of certificate %s belongs to another organisation", ErrConflict, serialHex)
	}
	return nil
}

func (r *PostgresRepository) GetWRPACKeyEnc(wrpID, serialHex string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var keyBytes []byte
	err := r.qe().QueryRow(ctx, "SELECT encrypted_key FROM encrypted_keys WHERE key_id = $1", serialHex).Scan(&keyBytes)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return keyBytes, nil
}

func (r *PostgresRepository) DeleteWRPACKeyEnc(wrpID, serialHex string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "DELETE FROM encrypted_keys WHERE key_id = $1", serialHex)
	return err
}

func (r *PostgresRepository) TakeWRPACKeyEnc(wrpID, serialHex string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var keyBytes []byte
	err := r.qe().QueryRow(ctx,
		"DELETE FROM encrypted_keys WHERE key_id = $1 AND entity_id = $2 RETURNING encrypted_key",
		serialHex, wrpID).Scan(&keyBytes)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return keyBytes, nil
}

func (r *PostgresRepository) SaveWRPRCJWS(wrpID, wrprcID string, jwsToken []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sha := sha256.Sum256(jwsToken)
	shaHex := hex.EncodeToString(sha[:])
	now := time.Now().UTC()

	var idx int
	var uri string
	iatTime := now
	expTime := now.Add(365 * 24 * time.Hour)

	parts := strings.Split(string(jwsToken), ".")
	if len(parts) >= 2 {
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err == nil {
			var pl struct {
				Iat    int64 `json:"iat"`
				Exp    int64 `json:"exp"`
				Status any   `json:"status"`
			}
			if err := json.Unmarshal(payloadBytes, &pl); err == nil {
				if stIdx, stURI, err := crypto.ParseWRPRCStatus(pl.Status); err == nil {
					idx = stIdx
					uri = stURI
				}
				if pl.Iat > 0 {
					iatTime = time.Unix(pl.Iat, 0).UTC()
				}
				if pl.Exp > 0 {
					expTime = time.Unix(pl.Exp, 0).UTC()
				}
			}
		}
	}

	query := `
		INSERT INTO wrprc_tokens (
			id, entity_id, status_list_idx, status_list_uri, jwt, sha256, iat, exp, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET
			entity_id = EXCLUDED.entity_id,
			status_list_idx = EXCLUDED.status_list_idx,
			status_list_uri = EXCLUDED.status_list_uri,
			jwt = EXCLUDED.jwt,
			sha256 = EXCLUDED.sha256,
			iat = EXCLUDED.iat,
			exp = EXCLUDED.exp
	`
	_, err := r.qe().Exec(ctx, query, wrprcID, wrpID, idx, uri, string(jwsToken), shaHex, iatTime, expTime, now)
	return err
}

func (r *PostgresRepository) GetWRPRCJWS(wrpID, wrprcID string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var jwt string
	err := r.qe().QueryRow(ctx, "SELECT jwt FROM wrprc_tokens WHERE id = $1", wrprcID).Scan(&jwt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return []byte(jwt), nil
}

// ============================================================================
// Attachments (mandates & supporting documents)
// ============================================================================

func (r *PostgresRepository) SaveAttachment(att *model.Attachment) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if att.CreatedAt.IsZero() {
		att.CreatedAt = time.Now().UTC()
	}

	query := `
		INSERT INTO attachments (
			id, request_id, entity_id, filename, mime_type, size_bytes, sha256, data, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET
			filename = EXCLUDED.filename,
			mime_type = EXCLUDED.mime_type,
			size_bytes = EXCLUDED.size_bytes,
			sha256 = EXCLUDED.sha256,
			data = EXCLUDED.data
	`
	var reqID sql.NullString
	if att.RequestID != "" {
		reqID = sql.NullString{String: att.RequestID, Valid: true}
	}
	_, err := r.qe().Exec(ctx, query,
		att.ID,
		reqID,
		att.EntityID,
		att.Filename,
		att.MIMEType,
		att.SizeBytes,
		att.SHA256,
		att.Data,
		att.CreatedAt,
	)
	return err
}

func (r *PostgresRepository) GetAttachment(id string) (*model.Attachment, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `
		SELECT id, request_id, entity_id, filename, mime_type, size_bytes, sha256, data, created_at
		FROM attachments WHERE id = $1
	`
	var att model.Attachment
	var reqID sql.NullString
	err := r.qe().QueryRow(ctx, query, id).Scan(
		&att.ID, &reqID, &att.EntityID, &att.Filename,
		&att.MIMEType, &att.SizeBytes, &att.SHA256, &att.Data, &att.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if reqID.Valid {
		att.RequestID = reqID.String
	}
	return &att, nil
}

func (r *PostgresRepository) DiscardAttachmentData(requestID string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// An update, not a deletion: the rows of this table are never deleted by the application.
	tag, err := r.qe().Exec(ctx, "UPDATE attachments SET data = ''::bytea, size_bytes = 0 WHERE request_id = $1 AND octet_length(data) > 0", requestID)
	if err != nil {
		return 0, fmt.Errorf("discarding the files of request %s: %w", requestID, err)
	}
	return int(tag.RowsAffected()), nil
}

func (r *PostgresRepository) GetAttachmentByRequest(requestID string) (*model.Attachment, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `
		SELECT id, request_id, entity_id, filename, mime_type, size_bytes, sha256, data, created_at
		FROM attachments WHERE request_id = $1 ORDER BY created_at DESC LIMIT 1
	`
	var att model.Attachment
	var reqID sql.NullString
	err := r.qe().QueryRow(ctx, query, requestID).Scan(
		&att.ID, &reqID, &att.EntityID, &att.Filename,
		&att.MIMEType, &att.SizeBytes, &att.SHA256, &att.Data, &att.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if reqID.Valid {
		att.RequestID = reqID.String
	}
	return &att, nil
}

// ============================================================================
// Status List & CRL
// ============================================================================

func (r *PostgresRepository) SaveStatusList(sl *model.StatusListRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	sl.UpdatedAt = now
	if sl.URI == "" {
		sl.URI = fmt.Sprintf("/status/%s.jwt", sl.ID)
	}
	if len(sl.Bitset) == 0 {
		sl.Bitset = make([]byte, 16384)
	}

	query := `
		INSERT INTO status_lists (id, uri, allocated_count, bitset, current_jwt, etag, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			uri = EXCLUDED.uri,
			allocated_count = EXCLUDED.allocated_count,
			bitset = EXCLUDED.bitset,
			current_jwt = EXCLUDED.current_jwt,
			etag = EXCLUDED.etag,
			updated_at = EXCLUDED.updated_at
	`
	_, err := r.qe().Exec(ctx, query, sl.ID, sl.URI, sl.AllocatedCount, sl.Bitset, sl.CurrentJWT, sl.ETag, sl.UpdatedAt)
	return err
}

func (r *PostgresRepository) GetStatusList(id string) (*model.StatusListRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `SELECT id, uri, allocated_count, bitset, current_jwt, etag, updated_at FROM status_lists WHERE id = $1`
	var sl model.StatusListRecord
	err := r.qe().QueryRow(ctx, query, id).Scan(
		&sl.ID, &sl.URI, &sl.AllocatedCount, &sl.Bitset, &sl.CurrentJWT, &sl.ETag, &sl.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sl, nil
}

func (r *PostgresRepository) AllocateStatusListIndex(ctx context.Context, listID string) (int, error) {
	// Allocate strictly unique index via sequence (0-indexed for bitset)
	var nextVal int64
	err := r.qe().QueryRow(ctx, "SELECT nextval('status_list_idx_seq')").Scan(&nextVal)
	if err != nil {
		return 0, fmt.Errorf("allocating status list index from sequence: %w", err)
	}
	return int(nextVal - 1), nil
}

func (r *PostgresRepository) SaveCRL(crl *model.CRLRecord) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	crl.UpdatedAt = now
	if crl.ThisUpdate.IsZero() {
		crl.ThisUpdate = now
	}
	if crl.NextUpdate.IsZero() {
		crl.NextUpdate = now.Add(24 * time.Hour)
	}
	if crl.CRLPEM == "" && len(crl.CRLBytes) > 0 {
		crl.CRLPEM = string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl.CRLBytes}))
	}

	query := `
		INSERT INTO crls (id, ca_id, crl_number, crl_pem, crl_der, this_update, next_update, etag, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET
			ca_id = EXCLUDED.ca_id,
			crl_number = EXCLUDED.crl_number,
			crl_pem = EXCLUDED.crl_pem,
			crl_der = EXCLUDED.crl_der,
			this_update = EXCLUDED.this_update,
			next_update = EXCLUDED.next_update,
			etag = EXCLUDED.etag,
			updated_at = EXCLUDED.updated_at
		WHERE EXCLUDED.crl_number > crls.crl_number
	`
	tag, err := r.qe().Exec(ctx, query, crl.ID, crl.CAID, crl.CRLNumber, crl.CRLPEM, crl.CRLBytes, crl.ThisUpdate, crl.NextUpdate, crl.ETag, crl.UpdatedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: crl_number %d is not greater than the stored crl_number", ErrConflict, crl.CRLNumber)
	}
	return nil
}

// AcquireCRLLock acquires a transaction-level advisory lock (pg_advisory_xact_lock)
// using the constant CRLRenewalAdvisoryLockKey to serialize CRL renewals across pods.
// The lock is automatically released upon transaction commit or rollback.
func (r *PostgresRepository) AcquireCRLLock(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "SELECT pg_advisory_xact_lock($1)", CRLRenewalAdvisoryLockKey)
	if err != nil {
		return fmt.Errorf("acquiring pg_advisory_xact_lock (key %d): %w", CRLRenewalAdvisoryLockKey, err)
	}
	return nil
}

func (r *PostgresRepository) GetCRL(caID string) (*model.CRLRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `SELECT id, ca_id, crl_number, crl_pem, crl_der, this_update, next_update, etag, updated_at FROM crls WHERE ca_id = $1`
	var crl model.CRLRecord
	err := r.qe().QueryRow(ctx, query, caID).Scan(
		&crl.ID, &crl.CAID, &crl.CRLNumber, &crl.CRLPEM, &crl.CRLBytes, &crl.ThisUpdate, &crl.NextUpdate, &crl.ETag, &crl.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &crl, nil
}

func (r *PostgresRepository) GetRevokedStatusListIndices(ctx context.Context, uri string) ([]int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	query := `SELECT status_list_idx FROM wrprc_tokens WHERE revoked = TRUE`
	var rows pgx.Rows
	var err error
	if uri != "" {
		query += ` AND status_list_uri = $1 ORDER BY status_list_idx ASC`
		rows, err = r.qe().Query(ctx, query, uri)
	} else {
		query += ` ORDER BY status_list_idx ASC`
		rows, err = r.qe().Query(ctx, query)
	}
	if err != nil {
		return nil, fmt.Errorf("querying revoked status list indices: %w", err)
	}
	defer rows.Close()

	var indices []int
	for rows.Next() {
		var idx int
		if err := rows.Scan(&idx); err != nil {
			return nil, err
		}
		indices = append(indices, idx)
	}
	return indices, rows.Err()
}

func (r *PostgresRepository) RevokeWRPRCToken(ctx context.Context, tokenID, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	_, err := r.qe().Exec(ctx, `
		UPDATE wrprc_tokens
		SET revoked = TRUE, revoked_at = $1, revocation_reason = $2
		WHERE id = $3
	`, now, reason, tokenID)
	return err
}

func (r *PostgresRepository) RevokeAllWRPRCTokensForEntity(ctx context.Context, entityID, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	_, err := r.qe().Exec(ctx, `
		UPDATE wrprc_tokens
		SET revoked = TRUE, revoked_at = $1, revocation_reason = $2
		WHERE entity_id = $3 AND revoked = FALSE
	`, now, reason, entityID)
	return err
}

func (r *PostgresRepository) GetRevokedCertificates(ctx context.Context, role string) ([]model.RevokedCertificateEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	query := `SELECT serial_number, entity_id, revoked_at, not_after, revocation_reason FROM certificates WHERE status = 'REVOKED'`
	var rows pgx.Rows
	var err error
	if role != "" {
		query += ` AND role = $1`
		rows, err = r.qe().Query(ctx, query, role)
	} else {
		rows, err = r.qe().Query(ctx, query)
	}
	if err != nil {
		return nil, fmt.Errorf("querying revoked certificates: %w", err)
	}
	defer rows.Close()

	var entries []model.RevokedCertificateEntry
	for rows.Next() {
		var serial, entityID string
		var revokedAt sql.NullTime
		var notAfter time.Time
		var reason sql.NullString
		if err := rows.Scan(&serial, &entityID, &revokedAt, &notAfter, &reason); err != nil {
			return nil, err
		}
		rTime := time.Now().UTC()
		if revokedAt.Valid {
			rTime = revokedAt.Time
		}
		entries = append(entries, model.RevokedCertificateEntry{
			SerialHex:  serial,
			EntityID:   entityID,
			RevokedAt:  rTime,
			ExpiresAt:  notAfter,
			ReasonCode: model.CRLReasonCode(reason.String),
		})
	}
	return entries, rows.Err()
}

func (r *PostgresRepository) RevokeCertificatesForEntity(ctx context.Context, entityID, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	_, err := r.qe().Exec(ctx, `
		UPDATE certificates
		SET status = 'REVOKED', revoked_at = $1, revocation_reason = $2
		WHERE entity_id = $3 AND status = 'VALID'
	`, now, reason, entityID)
	return err
}

func (r *PostgresRepository) RevokeSingleCertificate(ctx context.Context, serialHex, reason string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	_, err := r.qe().Exec(ctx, `
		UPDATE certificates
		SET status = 'REVOKED', revoked_at = $1, revocation_reason = $2
		WHERE serial_number = $3 AND status = 'VALID'
	`, now, reason, serialHex)
	return err
}

// ============================================================================
// Outbox (Transactional E-mail Queue)
// ============================================================================

const outboxColumns = `id, to_email, subject, body_text, body_html, status, attempts, error_message, created_at, sent_at,
	recipients, category, is_mandatory, wrp_identifier, history_index, max_attempts, next_attempt_at, last_attempt_at`

func (r *PostgresRepository) SaveOutbox(item *model.OutboxMessage) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	if item.Status == "" {
		item.Status = "PENDING"
	}
	if item.MaxAttempts == 0 {
		item.MaxAttempts = 12
	}
	// A new message with no next attempt is due at once, by the clock of the database,
	// the one the due rows are selected with: a skew between the clocks of the servers
	// must not delay it. A retry (RetryIn) is also computed by the database clock.
	var nextAttempt any
	if !item.NextAttemptAt.IsZero() {
		nextAttempt = item.NextAttemptAt
	}
	recipients := item.Recipients
	if recipients == nil {
		recipients = []string{}
	}

	query := `
		INSERT INTO outbox (` + outboxColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
			CASE WHEN $19::float8 > 0 THEN now() + make_interval(secs => $19::float8) ELSE COALESCE($17, now()) END, $18)
		ON CONFLICT (id) DO UPDATE SET
			status = EXCLUDED.status,
			attempts = EXCLUDED.attempts,
			error_message = EXCLUDED.error_message,
			sent_at = EXCLUDED.sent_at,
			next_attempt_at = EXCLUDED.next_attempt_at,
			last_attempt_at = EXCLUDED.last_attempt_at
	`
	_, err := r.qe().Exec(ctx, query,
		item.ID,
		item.ToEmail,
		item.Subject,
		item.BodyText,
		item.BodyHTML,
		item.Status,
		item.Attempts,
		item.ErrorMessage,
		item.CreatedAt,
		item.SentAt,
		recipients,
		item.Category,
		item.IsMandatory,
		item.WRPIdentifier,
		item.HistoryIndex,
		item.MaxAttempts,
		nextAttempt,
		item.LastAttemptAt,
		item.RetryIn.Seconds(),
	)
	return err
}

func scanOutbox(rows pgx.Rows) ([]*model.OutboxMessage, error) {
	var messages []*model.OutboxMessage
	for rows.Next() {
		var m model.OutboxMessage
		var bodyHTML, errMsg *string
		if err := rows.Scan(
			&m.ID, &m.ToEmail, &m.Subject, &m.BodyText, &bodyHTML,
			&m.Status, &m.Attempts, &errMsg, &m.CreatedAt, &m.SentAt,
			&m.Recipients, &m.Category, &m.IsMandatory, &m.WRPIdentifier, &m.HistoryIndex,
			&m.MaxAttempts, &m.NextAttemptAt, &m.LastAttemptAt,
		); err != nil {
			return nil, fmt.Errorf("reading an outbox row: %w", err)
		}
		if bodyHTML != nil {
			m.BodyHTML = *bodyHTML
		}
		if errMsg != nil {
			m.ErrorMessage = *errMsg
		}
		normalizeOutboxRecipients(&m)
		messages = append(messages, &m)
	}
	return messages, rows.Err()
}

func (r *PostgresRepository) FetchDueOutbox(limit int) ([]*model.OutboxMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if limit <= 0 {
		limit = 50
	}
	// Only the due rows are read, in SQL: a row that waits for its next attempt (or
	// that another worker holds under a lease) is never read, so it cannot keep newer
	// rows from being read whatever their number. The mandatory notices come first, so
	// that a backlog of other messages never delays a legal notice.
	rows, err := r.qe().Query(ctx, `SELECT `+outboxColumns+` FROM outbox
		WHERE status = 'PENDING' AND next_attempt_at <= now()
		ORDER BY is_mandatory DESC, next_attempt_at ASC, created_at ASC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOutbox(rows)
}

// PurgeSentOutbox deletes the messages sent before the given time.
func (r *PostgresRepository) PurgeSentOutbox(before time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tag, err := r.qe().Exec(ctx, "DELETE FROM outbox WHERE status = 'SENT' AND sent_at < $1", before)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// PurgeUndeliveredOutbox deletes the refused, failed and unsendable messages whose last
// attempt is before the given time, except those in keep.
func (r *PostgresRepository) PurgeUndeliveredOutbox(before time.Time, keep []string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if keep == nil {
		keep = []string{}
	}
	tag, err := r.qe().Exec(ctx, `DELETE FROM outbox
		WHERE status IN ('REFUSED', 'FAILED', 'NOT_SENT')
		  AND COALESCE(last_attempt_at, created_at) < $1
		  AND NOT (id = ANY($2::text[]))`, before, keep)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (r *PostgresRepository) ListUndeliveredMandatoryOutbox() ([]*model.OutboxMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := r.qe().Query(ctx, `SELECT `+outboxColumns+` FROM outbox WHERE is_mandatory AND status <> 'SENT' ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOutbox(rows)
}

// ListSentMandatoryOutbox returns the mandatory notices that were sent and are still stored.
func (r *PostgresRepository) ListSentMandatoryOutbox() ([]*model.OutboxMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rows, err := r.qe().Query(ctx, `SELECT `+outboxColumns+` FROM outbox WHERE is_mandatory AND status = 'SENT' ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOutbox(rows)
}

// ListMandatoryOutboxOf returns every mandatory notice of an organisation, whatever
// its status (the sent ones included, until they are purged).
func (r *PostgresRepository) ListMandatoryOutboxOf(wrpIdentifier string) ([]*model.OutboxMessage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := r.qe().Query(ctx, `SELECT `+outboxColumns+` FROM outbox WHERE is_mandatory AND wrp_identifier = $1 ORDER BY created_at ASC`, wrpIdentifier)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOutbox(rows)
}

// ClaimOutbox reserves a pending message for one worker: it moves the next attempt
// to the clock of the database plus lease, if the message is still pending with the
// next attempt the caller read. The replicas agree on the lease whatever their own
// clocks.
func (r *PostgresRepository) ClaimOutbox(id string, expectedNext time.Time, lease time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tag, err := r.qe().Exec(ctx,
		"UPDATE outbox SET next_attempt_at = now() + make_interval(secs => $3::float8) WHERE id = $1 AND status = 'PENDING' AND next_attempt_at = $2",
		id, expectedNext, lease.Seconds())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ============================================================================
// Sessions
// ============================================================================

func (r *PostgresRepository) SaveSession(sess *model.Session) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.LastActivityAt.IsZero() {
		sess.LastActivityAt = now
	}

	query := `
		INSERT INTO sessions (id, user_id, created_at, expires_at, last_activity_at, ip, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			expires_at = EXCLUDED.expires_at,
			last_activity_at = EXCLUDED.last_activity_at
	`
	// Only the hash of the identifier is stored (see HashSessionID).
	_, err := r.qe().Exec(ctx, query, HashSessionID(sess.ID), sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.LastActivityAt, cleanAuditText(sess.IP, 45), cleanAuditText(sess.UserAgent, maxAuditUserAgentLen))
	return err
}

func (r *PostgresRepository) GetSession(sessionID string) (*model.Session, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query := `SELECT id, user_id, created_at, expires_at, last_activity_at, ip, user_agent FROM sessions WHERE id = $1`
	var s model.Session
	err := r.qe().QueryRow(ctx, query, HashSessionID(sessionID)).Scan(&s.ID, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.LastActivityAt, &s.IP, &s.UserAgent)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	// The caller knows the identifier, not the stored hash.
	s.ID = sessionID
	if time.Now().UTC().After(s.ExpiresAt) {
		_ = r.DeleteSession(sessionID)
		return nil, ErrNotFound
	}
	return &s, nil
}

func (r *PostgresRepository) DeleteSession(sessionID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "DELETE FROM sessions WHERE id = $1", HashSessionID(sessionID))
	return err
}

func (r *PostgresRepository) TouchSession(sessionID string, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "UPDATE sessions SET last_activity_at = $2 WHERE id = $1", HashSessionID(sessionID), at)
	return err
}

func (r *PostgresRepository) DeleteUserSessions(userID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := r.qe().Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", userID)
	return err
}

// ============================================================================
// API keys
// ============================================================================

const apiKeyColumns = `id, user_id, name, token_hash, prefix, created_at, created_by, expires_at, last_used_at, revoked_at`

func scanAPIKey(row pgx.Row) (*model.APIKey, error) {
	var k model.APIKey
	if err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.TokenHash, &k.Prefix, &k.CreatedAt, &k.CreatedBy, &k.ExpiresAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &k, nil
}

func (r *PostgresRepository) SaveAPIKey(key *model.APIKey) error {
	if key == nil || key.ID == "" || key.TokenHash == "" {
		return errors.New("api key requires id and token hash")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now().UTC()
	}
	query := `
		INSERT INTO api_keys (` + apiKeyColumns + `)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			expires_at = EXCLUDED.expires_at,
			last_used_at = EXCLUDED.last_used_at,
			revoked_at = EXCLUDED.revoked_at
	`
	_, err := r.qe().Exec(ctx, query, key.ID, key.UserID, key.Name, key.TokenHash, key.Prefix, key.CreatedAt, key.CreatedBy, key.ExpiresAt, key.LastUsedAt, key.RevokedAt)
	return err
}

func (r *PostgresRepository) GetAPIKeyByHash(tokenHash string) (*model.APIKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return scanAPIKey(r.qe().QueryRow(ctx, `SELECT `+apiKeyColumns+` FROM api_keys WHERE token_hash = $1`, tokenHash))
}

func (r *PostgresRepository) ListAPIKeys(userID string) ([]*model.APIKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `SELECT ` + apiKeyColumns + ` FROM api_keys`
	var args []any
	if userID != "" {
		query += ` WHERE user_id = $1`
		args = append(args, userID)
	}
	query += ` ORDER BY created_at`
	rows, err := r.qe().Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (r *PostgresRepository) RevokeAPIKey(id string, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tag, err := r.qe().Exec(ctx, `UPDATE api_keys SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`, id, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *PostgresRepository) TouchAPIKey(id string, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := r.qe().Exec(ctx, `UPDATE api_keys SET last_used_at = $2 WHERE id = $1`, id, at)
	return err
}

// ============================================================================
// Audit Operations & Hash Chaining
// ============================================================================

func (r *PostgresRepository) LogAudit(entry *model.AuditEntry) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if r.tx != nil {
		return r.logAuditWithTx(ctx, r.tx, entry)
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("starting tx for audit log: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := r.logAuditWithTx(ctx, tx, entry); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// auditChainAdvisoryLockKey is the 64-bit key of the transaction-level advisory
// lock that serialises the writers of the audit chain. Derived from the ASCII
// string "WRPAUDIT" (0x5752504155444954); it differs from CRLRenewalAdvisoryLockKey.
// An advisory lock needs no privilege beyond SELECT and INSERT on audit_log,
// unlike SELECT ... FOR UPDATE, which requires UPDATE.
const auditChainAdvisoryLockKey int64 = 0x5752504155444954

func (r *PostgresRepository) logAuditWithTx(ctx context.Context, tx pgx.Tx, entry *model.AuditEntry) error {
	sanitizeAuditEntry(entry)
	// Serialise the writers of the chain until the end of the transaction, then
	// read the head with a plain SELECT (a new snapshot is taken after the lock
	// is obtained, so the head committed by the previous writer is visible).
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditChainAdvisoryLockKey); err != nil {
		return fmt.Errorf("locking the audit chain: %w", err)
	}
	var prevHash string
	err := tx.QueryRow(ctx, "SELECT curr_hash FROM audit_log ORDER BY sequence_id DESC LIMIT 1").Scan(&prevHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Genesis block
			prevHash = "0000000000000000000000000000000000000000000000000000000000000000"
		} else {
			return fmt.Errorf("querying prev_hash: %w", err)
		}
	}
	entry.PrevHash = prevHash

	now := time.Now().UTC()
	if entry.Timestamp.IsZero() {
		entry.Timestamp = now
	}

	actor := entry.Actor
	if entry.ActorAccountID != "" {
		actor = entry.ActorAccountID
	}
	role := entry.Role
	if entry.ActorRole != "" {
		role = entry.ActorRole
	}
	ip := entry.IP
	if ip == "" {
		ip = entry.ClientIP
	}
	if ip == "" {
		ip = "127.0.0.1"
	}
	reqID := entry.RequestID
	if reqID == "" {
		reqID = "none"
	}
	res := entry.Result
	if res == "" {
		res = "SUCCESS"
	}

	entry.Timestamp = entry.Timestamp.UTC().Truncate(time.Microsecond)
	detailsJSON, _ := json.Marshal(entry.Details)

	// Calculate SHA-256 Merkle hash
	currHash := computeAuditHash(
		entry.Timestamp,
		entry.ActorProvider,
		actor,
		role,
		ip,
		reqID,
		entry.Action,
		entry.TargetType,
		entry.TargetID,
		res,
		string(detailsJSON),
		entry.PrevHash,
	)
	entry.CurrHash = currHash

	insertSQL := `
		INSERT INTO audit_log (
			timestamp, actor_provider, actor_iss, actor_sub, actor_account_id,
			actor_role, ip, user_agent, request_id, action, target_type,
			target_id, result, details, prev_hash, curr_hash, format_version
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		RETURNING sequence_id
	`
	err = tx.QueryRow(ctx, insertSQL,
		entry.Timestamp,
		entry.ActorProvider,
		entry.ActorIss,
		entry.ActorSub,
		actor,
		role,
		ip,
		entry.UserAgent,
		reqID,
		entry.Action,
		entry.TargetType,
		entry.TargetID,
		res,
		detailsJSON,
		entry.PrevHash,
		entry.CurrHash,
		CurrentFormatVersion,
	).Scan(&entry.SequenceID)
	if err != nil {
		return fmt.Errorf("inserting audit log entry: %w", err)
	}

	return nil
}

func (r *PostgresRepository) ListAudit(f AuditFilter) ([]*model.AuditEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sb strings.Builder
	var args []any
	sb.WriteString(`
		SELECT sequence_id, timestamp, actor_provider, actor_iss, actor_sub, actor_account_id,
		       actor_role, ip, user_agent, request_id, action, target_type, target_id,
		       result, details, prev_hash, curr_hash, format_version
		FROM audit_log WHERE 1=1
	`)

	if f.Actor != "" {
		args = append(args, f.Actor)
		sb.WriteString(fmt.Sprintf(" AND actor_account_id = $%d", len(args)))
	}
	if f.Action != "" {
		args = append(args, f.Action)
		sb.WriteString(fmt.Sprintf(" AND action = $%d", len(args)))
	}
	if f.TargetType != "" {
		args = append(args, f.TargetType)
		sb.WriteString(fmt.Sprintf(" AND target_type = $%d", len(args)))
	}
	if f.TargetID != "" {
		args = append(args, f.TargetID)
		sb.WriteString(fmt.Sprintf(" AND target_id = $%d", len(args)))
	}
	if f.Result != "" {
		args = append(args, f.Result)
		sb.WriteString(fmt.Sprintf(" AND result = $%d", len(args)))
	}

	sb.WriteString(" ORDER BY sequence_id DESC")
	if f.Limit > 0 {
		args = append(args, f.Limit)
		sb.WriteString(fmt.Sprintf(" LIMIT $%d", len(args)))
	}

	rows, err := r.qe().Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("querying audit_log: %w", err)
	}
	defer rows.Close()

	var entries []*model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		var (
			actProv, actIss, actSub sql.NullString
			detailsRaw              []byte
			formatVer               int
		)
		err := rows.Scan(
			&e.SequenceID,
			&e.Timestamp,
			&actProv,
			&actIss,
			&actSub,
			&e.ActorAccountID,
			&e.ActorRole,
			&e.IP,
			&e.UserAgent,
			&e.RequestID,
			&e.Action,
			&e.TargetType,
			&e.TargetID,
			&e.Result,
			&detailsRaw,
			&e.PrevHash,
			&e.CurrHash,
			&formatVer,
		)
		if err != nil {
			return nil, fmt.Errorf("reading an audit row: %w", err)
		}
		if !IsFormatVersionSupported(formatVer) {
			continue
		}
		if actProv.Valid {
			e.ActorProvider = actProv.String
		}
		if actIss.Valid {
			e.ActorIss = actIss.String
		}
		if actSub.Valid {
			e.ActorSub = actSub.String
		}
		e.Actor = e.ActorAccountID
		e.Role = e.ActorRole
		e.ClientIP = e.IP
		if len(detailsRaw) > 0 {
			_ = json.Unmarshal(detailsRaw, &e.Details)
		}
		entries = append(entries, &e)
	}

	return entries, rows.Err()
}

func (r *PostgresRepository) VerifyAuditChain(ctx context.Context) (int64, error) {
	query := `
		SELECT sequence_id, timestamp, actor_provider, actor_account_id, actor_role,
		       ip, request_id, action, target_type, target_id, result, details,
		       prev_hash, curr_hash
		FROM audit_log ORDER BY sequence_id ASC
	`
	// The pass reads the whole log and its length grows with the register: it runs in a read-only
	// transaction that lifts the statement time limit of the session for itself (the caller's
	// context still bounds it).
	var q queryExecer = r.qe()
	if r.tx == nil {
		tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return 0, fmt.Errorf("starting the audit verification: %w", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
			return 0, fmt.Errorf("lifting the statement limit for the audit verification: %w", err)
		}
		q = tx
	}
	rows, err := q.Query(ctx, query)
	if err != nil {
		return 0, fmt.Errorf("querying audit_log for verification: %w", err)
	}
	defer rows.Close()

	var verifiedCount int64
	expectedPrevHash := "0000000000000000000000000000000000000000000000000000000000000000"

	for rows.Next() {
		var (
			seqID                int64
			ts                   time.Time
			actProv              sql.NullString
			actAcc, role, ip     string
			reqID, action, tType string
			tID, res             string
			detailsRaw           []byte
			prevHash, currHash   string
		)
		err := rows.Scan(
			&seqID, &ts, &actProv, &actAcc, &role,
			&ip, &reqID, &action, &tType, &tID, &res,
			&detailsRaw, &prevHash, &currHash,
		)
		if err != nil {
			return verifiedCount, fmt.Errorf("reading audit row: %w", err)
		}

		// 1. Verify prev_hash chaining
		if prevHash != expectedPrevHash {
			return verifiedCount, fmt.Errorf("audit chain broken at sequence_id=%d: expected prev_hash=%s, got=%s", seqID, expectedPrevHash, prevHash)
		}

		// 2. Recalculate curr_hash
		calculatedHash := computeAuditHash(
			ts,
			actProv.String,
			actAcc,
			role,
			ip,
			reqID,
			action,
			tType,
			tID,
			res,
			string(detailsRaw),
			prevHash,
		)

		if calculatedHash != currHash {
			return verifiedCount, fmt.Errorf("audit entry tampered at sequence_id=%d: calculated hash=%s, recorded hash=%s", seqID, calculatedHash, currHash)
		}

		expectedPrevHash = currHash
		verifiedCount++
	}

	return verifiedCount, rows.Err()
}

func canonicalJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return "{}"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || len(m) == 0 {
		return "{}"
	}
	compact, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(compact)
}

func computeAuditHash(ts time.Time, provider, actor, role, ip, reqID, action, targetType, targetID, result, detailsRaw, prevHash string) string {
	tsStr := ts.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
	detailsCanon := canonicalJSON(detailsRaw)

	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		tsStr,
		provider,
		actor,
		role,
		ip,
		reqID,
		action,
		targetType,
		targetID,
		result,
		detailsCanon,
		prevHash,
	)
	h := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(h[:])
}

func (r *PostgresRepository) BaseDir() string {
	return ""
}

// ============================================================================
// Debug Operations (demo only, flag-gated)
// ============================================================================

func (r *PostgresRepository) DeleteWRP(identifier string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := r.qe().Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", identifier); err != nil {
		return fmt.Errorf("deleting wrp_versions: %w", err)
	}
	if _, err := r.qe().Exec(ctx, "DELETE FROM wrp_entities WHERE id = $1", identifier); err != nil {
		return fmt.Errorf("deleting wrp_entities: %w", err)
	}
	return nil
}

func (r *PostgresRepository) DeleteCertificate(certType, serialOrID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if strings.EqualFold(certType, "WRPAC") || certType == "" {
		if _, err := r.qe().Exec(ctx, "DELETE FROM encrypted_keys WHERE key_id = $1", serialOrID); err != nil {
			return fmt.Errorf("deleting encrypted key %s: %w", serialOrID, err)
		}
		if _, err := r.qe().Exec(ctx, "DELETE FROM certificates WHERE serial_number = $1", serialOrID); err != nil {
			return fmt.Errorf("deleting certificate %s: %w", serialOrID, err)
		}
	}
	if strings.EqualFold(certType, "WRPRC") || certType == "" {
		if _, err := r.qe().Exec(ctx, "DELETE FROM wrprc_tokens WHERE id = $1", serialOrID); err != nil {
			return fmt.Errorf("deleting wrprc token %s: %w", serialOrID, err)
		}
		if _, err := r.qe().Exec(ctx, "DELETE FROM certificates WHERE serial_number = $1", serialOrID); err != nil {
			return fmt.Errorf("deleting certificate %s: %w", serialOrID, err)
		}
	}
	return nil
}

func (r *PostgresRepository) ListAllCertificates() ([]model.CertificateHistoryEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var result []model.CertificateHistoryEntry
	seen := make(map[string]bool)

	// 1. Query certificates table (WRPAC & X.509)
	certRows, err := r.qe().Query(ctx, `
		SELECT serial_number, entity_id, role, not_before, not_after, status, revoked_at
		FROM certificates
		ORDER BY created_at DESC
	`)
	if err == nil {
		defer certRows.Close()
		for certRows.Next() {
			var serial, entityID, role, status string
			var notBefore, notAfter time.Time
			var revokedAt sql.NullTime
			if err := certRows.Scan(&serial, &entityID, &role, &notBefore, &notAfter, &status, &revokedAt); err == nil {
				key := role + ":" + serial
				if !seen[key] {
					seen[key] = true
					entry := model.CertificateHistoryEntry{
						ID:        serial,
						SerialHex: serial,
						EntityID:  entityID,
						Type:      role,
						IssuedAt:  notBefore,
						ExpiresAt: notAfter,
						Status:    status,
					}
					if revokedAt.Valid {
						t := revokedAt.Time
						entry.RevokedAt = &t
					}
					result = append(result, entry)
				}
			}
		}
	}

	// 2. Query wrprc_tokens table
	tokenRows, err := r.qe().Query(ctx, `
		SELECT id, entity_id, iat, exp, revoked, revoked_at
		FROM wrprc_tokens
		ORDER BY created_at DESC
	`)
	if err == nil {
		defer tokenRows.Close()
		now := time.Now().UTC()
		for tokenRows.Next() {
			var id, entityID string
			var iat, exp time.Time
			var revoked bool
			var revokedAt sql.NullTime
			if err := tokenRows.Scan(&id, &entityID, &iat, &exp, &revoked, &revokedAt); err == nil {
				key := "WRPRC:" + id
				if !seen[key] {
					seen[key] = true
					status := "VALID"
					if revoked {
						status = "REVOKED"
					} else if exp.Before(now) {
						status = "EXPIRED"
					}
					entry := model.CertificateHistoryEntry{
						ID:        id,
						EntityID:  entityID,
						Type:      "WRPRC",
						IssuedAt:  iat,
						ExpiresAt: exp,
						Status:    status,
					}
					if revokedAt.Valid {
						t := revokedAt.Time
						entry.RevokedAt = &t
					}
					result = append(result, entry)
				}
			}
		}
	}

	// Also check WRPs in case certificates are stored in wrp_entities JSON
	wrpRows, err := r.qe().Query(ctx, `SELECT id, data FROM wrp_entities`)
	if err == nil {
		defer wrpRows.Close()
		for wrpRows.Next() {
			var id string
			var data []byte
			if err := wrpRows.Scan(&id, &data); err == nil {
				var wrp model.WalletRelyingParty
				if err := json.Unmarshal(data, &wrp); err == nil {
					for _, c := range wrp.Certificates {
						key := c.Type + ":" + c.ID + ":" + c.SerialHex
						if !seen[key] {
							seen[key] = true
							if c.EntityID == "" {
								c.EntityID = id
							}
							result = append(result, c)
						}
					}
				}
			}
		}
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].IssuedAt.After(result[j].IssuedAt)
	})

	return result, nil
}

func (r *PostgresRepository) PurgeEntityCascade(ctx context.Context, identifier string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// 1. Delete attachments for requests or entity
	if _, err := r.qe().Exec(ctx, "DELETE FROM attachments WHERE entity_id = $1 OR request_id IN (SELECT id FROM registration_requests WHERE wrp_identifier = $1)", identifier); err != nil {
		return fmt.Errorf("deleting attachments: %w", err)
	}

	// 2. Delete registration requests
	if _, err := r.qe().Exec(ctx, "DELETE FROM registration_requests WHERE wrp_identifier = $1", identifier); err != nil {
		return fmt.Errorf("deleting registration_requests: %w", err)
	}

	// 3. Delete encrypted keys
	if _, err := r.qe().Exec(ctx, "DELETE FROM encrypted_keys WHERE entity_id = $1", identifier); err != nil {
		return fmt.Errorf("deleting encrypted_keys: %w", err)
	}

	// 4. Delete certificates
	if _, err := r.qe().Exec(ctx, "DELETE FROM certificates WHERE entity_id = $1", identifier); err != nil {
		return fmt.Errorf("deleting certificates: %w", err)
	}

	// 5. Delete WRPRC tokens
	if _, err := r.qe().Exec(ctx, "DELETE FROM wrprc_tokens WHERE entity_id = $1", identifier); err != nil {
		return fmt.Errorf("deleting wrprc_tokens: %w", err)
	}

	// 6. Delete WRP versions
	if _, err := r.qe().Exec(ctx, "DELETE FROM wrp_versions WHERE entity_id = $1", identifier); err != nil {
		return fmt.Errorf("deleting wrp_versions: %w", err)
	}

	// 7. Delete WRP entity
	if _, err := r.qe().Exec(ctx, "DELETE FROM wrp_entities WHERE id = $1", identifier); err != nil {
		return fmt.Errorf("deleting wrp_entities: %w", err)
	}

	// CRITICAL: NEVER touch audit_log, status_lists, crls, or outbox!
	return nil
}

func (r *PostgresRepository) GetEntityDeletePreview(ctx context.Context, identifier string) (*model.EntityDeletePreview, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	preview := &model.EntityDeletePreview{
		EntityID:       identifier,
		TableCounts:    make(map[string]int),
		RevokedIndices: make([]int, 0),
		RevokedSerials: make([]string, 0),
	}

	// 1. wrp_entities
	var legalName string
	var entCount int
	err := r.qe().QueryRow(ctx, "SELECT count(*), coalesce(max(legal_name), '') FROM wrp_entities WHERE id = $1", identifier).Scan(&entCount, &legalName)
	if err != nil {
		return nil, fmt.Errorf("preview wrp_entities: %w", err)
	}
	if entCount == 0 {
		return nil, ErrNotFound
	}
	preview.LegalName = legalName
	preview.TableCounts["wrp_entities"] = entCount

	// 2. wrp_versions
	var verCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM wrp_versions WHERE entity_id = $1", identifier).Scan(&verCount); err != nil {
		return nil, fmt.Errorf("preview wrp_versions: %w", err)
	}
	preview.TableCounts["wrp_versions"] = verCount

	// 3. certificates
	var certCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM certificates WHERE entity_id = $1", identifier).Scan(&certCount); err != nil {
		return nil, fmt.Errorf("preview certificates: %w", err)
	}
	preview.TableCounts["certificates"] = certCount

	// 4. encrypted_keys
	var keyCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM encrypted_keys WHERE entity_id = $1", identifier).Scan(&keyCount); err != nil {
		return nil, fmt.Errorf("preview encrypted_keys: %w", err)
	}
	preview.TableCounts["encrypted_keys"] = keyCount

	// 5. wrprc_tokens
	var tokCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM wrprc_tokens WHERE entity_id = $1", identifier).Scan(&tokCount); err != nil {
		return nil, fmt.Errorf("preview wrprc_tokens: %w", err)
	}
	preview.TableCounts["wrprc_tokens"] = tokCount

	// 6. registration_requests
	var reqCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM registration_requests WHERE wrp_identifier = $1", identifier).Scan(&reqCount); err != nil {
		return nil, fmt.Errorf("preview registration_requests: %w", err)
	}
	preview.TableCounts["registration_requests"] = reqCount

	// 7. attachments
	var attCount int
	if err := r.qe().QueryRow(ctx, "SELECT count(*) FROM attachments WHERE entity_id = $1 OR request_id IN (SELECT id FROM registration_requests WHERE wrp_identifier = $1)", identifier).Scan(&attCount); err != nil {
		return nil, fmt.Errorf("preview attachments: %w", err)
	}
	preview.TableCounts["attachments"] = attCount

	// 8. Revoked status list indices
	tokRows, err := r.qe().Query(ctx, "SELECT status_list_idx FROM wrprc_tokens WHERE entity_id = $1 ORDER BY status_list_idx ASC", identifier)
	if err == nil {
		defer tokRows.Close()
		for tokRows.Next() {
			var idx int
			if err := tokRows.Scan(&idx); err == nil {
				preview.RevokedIndices = append(preview.RevokedIndices, idx)
			}
		}
	}

	// 9. Revoked serials (WRPAC)
	certRows, err := r.qe().Query(ctx, "SELECT serial_number FROM certificates WHERE entity_id = $1 AND role = 'WRPAC' ORDER BY serial_number ASC", identifier)
	if err == nil {
		defer certRows.Close()
		for certRows.Next() {
			var s string
			if err := certRows.Scan(&s); err == nil {
				preview.RevokedSerials = append(preview.RevokedSerials, s)
			}
		}
	}

	return preview, nil
}

func (r *PostgresRepository) GetCertificateExpiration(ctx context.Context, serialHex string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	norm := strings.TrimPrefix(strings.ToLower(serialHex), "0x")

	// The usual forms of a serial number are looked up by the primary key first; the comparison that
	// ignores the form reads the whole table.
	trimmed := strings.TrimLeft(norm, "0")
	if trimmed == "" {
		trimmed = "0"
	}
	var notAfter time.Time
	err := r.qe().QueryRow(ctx, "SELECT not_after FROM certificates WHERE serial_number = ANY($1) LIMIT 1",
		[]string{serialHex, norm, "0x" + norm, trimmed, strings.Repeat("0", max(0, 32-len(trimmed))) + trimmed}).Scan(&notAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		err = r.qe().QueryRow(ctx, "SELECT not_after FROM certificates WHERE LOWER(REPLACE(serial_number, '0x', '')) = $1", norm).Scan(&notAfter)
	}
	if err == nil {
		return notAfter, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, err
	}

	// Also check WRPs in case certificates are stored in wrp_entities JSON
	wrpRows, err := r.qe().Query(ctx, `SELECT data FROM wrp_entities`)
	if err == nil {
		defer wrpRows.Close()
		for wrpRows.Next() {
			var data []byte
			if err := wrpRows.Scan(&data); err == nil {
				var wrp model.WalletRelyingParty
				if err := json.Unmarshal(data, &wrp); err == nil {
					for _, c := range wrp.Certificates {
						cNorm := strings.TrimPrefix(strings.ToLower(c.SerialHex), "0x")
						if cNorm == norm || strings.EqualFold(c.ID, serialHex) {
							return c.ExpiresAt, nil
						}
					}
				}
			}
		}
	}

	return time.Time{}, ErrNotFound
}

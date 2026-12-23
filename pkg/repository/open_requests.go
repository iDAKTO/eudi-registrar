// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"eudi-registrar/pkg/model"
)

// MaxOpenRequestsPerAccount bounds the open identity requests (creations and identity changes)
// one account may have at the same time, through the API and through the portal.
const MaxOpenRequestsPerAccount = 20

// MaxRefusedSubmissionsPerAccount bounds the submissions of one account that fail the automatic
// checks (stored as AUTO_REJECTED, with their audit row) over RefusedSubmissionWindow, counting
// the ones the account abandoned since. Beyond it a refused submission is not stored.
const MaxRefusedSubmissionsPerAccount = 20

// RefusedSubmissionWindow is the rolling period over which MaxRefusedSubmissionsPerAccount applies.
const RefusedSubmissionWindow = time.Hour

// DefaultAppliedChangesPerAccountPerDay and DefaultAppliedChangesPerOrganisationPerDay bound the
// changes that are applied at once (no review) over AppliedChangeWindow: by one account, and on
// one organisation whoever files them. They are settings (REGISTRAR_MAX_APPLIED_CHANGES_PER_ACCOUNT
// and REGISTRAR_MAX_APPLIED_CHANGES_PER_ORGANISATION); the organisation default equals the daily
// re-issue budget of an organisation.
const (
	DefaultAppliedChangesPerAccountPerDay      = 100
	DefaultAppliedChangesPerOrganisationPerDay = 50
)

// AppliedChangeWindow is the rolling period over which the bounds on applied changes apply.
const AppliedChangeWindow = 24 * time.Hour

// AppliedChangeLimits are the bounds on the changes applied at once; a zero field takes its default.
type AppliedChangeLimits struct {
	PerAccount      int
	PerOrganisation int
}

func (l AppliedChangeLimits) perAccount() int {
	if l.PerAccount > 0 {
		return l.PerAccount
	}
	return DefaultAppliedChangesPerAccountPerDay
}

func (l AppliedChangeLimits) perOrganisation() int {
	if l.PerOrganisation > 0 {
		return l.PerOrganisation
	}
	return DefaultAppliedChangesPerOrganisationPerDay
}

// NewRequestID returns a random request identifier: it is not guessable and two filings never
// share one (saving a request with an existing identifier overwrites it).
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("random source unavailable: %v", err))
	}
	return "req-" + hex.EncodeToString(b[:])
}

var (
	// ErrTooManyRefusedSubmissions : the account has had MaxRefusedSubmissionsPerAccount
	// submissions refused by the automatic checks within RefusedSubmissionWindow.
	ErrTooManyRefusedSubmissions = errors.New("too many refused submissions for this account")
	// ErrTooManyAppliedChangesAccount : the account has had its share of changes applied at once
	// over AppliedChangeWindow.
	ErrTooManyAppliedChangesAccount = errors.New("too many changes applied without review by this account")
	// ErrTooManyAppliedChangesOrganisation : the organisation has had its share of changes applied
	// at once over AppliedChangeWindow.
	ErrTooManyAppliedChangesOrganisation = errors.New("too many changes applied without review on this organisation")
	// ErrTooManyOpenRequests : the account already has MaxOpenRequestsPerAccount open requests.
	ErrTooManyOpenRequests = errors.New("too many open registration requests for this account")
	// ErrRequestInProgress : the account already has an open identity request for the organisation.
	ErrRequestInProgress = errors.New("a registration request of this account is already in progress for this organisation")
)

// CountOpenIdentityRequests returns the number of identity requests of the account that await a
// decision. Only the requests the account filed are counted, never those that merely name its
// address as a contact.
func CountOpenIdentityRequests(repo Repository, account string) (int, error) {
	// The count comes from the database, rows that cannot be decoded included: only the one row
	// read here may be skipped.
	_, total, err := repo.ListRequests(RequestFilter{SubmittedBy: account, OpenIdentity: true, Limit: 1, SkipUnreadable: true})
	if err != nil {
		return 0, fmt.Errorf("counting the open requests of %q: %w", account, err)
	}
	return total, nil
}

// CheckOpenRequestLimit returns ErrTooManyOpenRequests when the account has reached
// MaxOpenRequestsPerAccount open identity requests.
func CheckOpenRequestLimit(repo Repository, account string) error {
	n, err := CountOpenIdentityRequests(repo, account)
	if err != nil {
		return err
	}
	if n >= MaxOpenRequestsPerAccount {
		return fmt.Errorf("%w (%d)", ErrTooManyOpenRequests, n)
	}
	return nil
}

// countRefusedSubmissions returns the requests of the account created within
// RefusedSubmissionWindow that were refused by the automatic checks (AUTO_REJECTED), or
// abandoned afterwards, so that abandoning a refusal does not free a place.
func countRefusedSubmissions(repo Repository, account string, now time.Time) (int, error) {
	recent, _, err := repo.ListRequests(RequestFilter{SubmittedBy: account, CreatedSince: now.Add(-RefusedSubmissionWindow)})
	if err != nil {
		return 0, fmt.Errorf("counting the refused submissions of %q: %w", account, err)
	}
	n := 0
	for _, o := range recent {
		if o.Status == model.ReqStatusAutoRejected || o.Status == model.ReqStatusAbandoned {
			n++
		}
	}
	return n, nil
}

// CheckRefusedSubmissionLimit returns ErrTooManyRefusedSubmissions when the account has reached
// MaxRefusedSubmissionsPerAccount refused submissions in the last RefusedSubmissionWindow. It
// takes no lock: SaveRequestWithinLimits and SaveAppliedChangeWithinLimits are the checks that hold.
func CheckRefusedSubmissionLimit(repo Repository, account string) error {
	n, err := countRefusedSubmissions(repo, account, time.Now())
	if err != nil {
		return err
	}
	if n >= MaxRefusedSubmissionsPerAccount {
		return fmt.Errorf("%w (%d)", ErrTooManyRefusedSubmissions, n)
	}
	return nil
}

// accountLocker is implemented by the storage that serialises the filings of one account across
// processes (PostgreSQL). File storage is serialised by WithTx itself.
type accountLocker interface {
	lockAccountRequests(ctx context.Context, account string) error
	lockOrganisationRequests(ctx context.Context, wrpIdentifier string) error
}

// lockAccountRequests takes, for the rest of the transaction, an advisory lock on the account's
// filings: two replicas that file for the same account wait for each other, so that the
// checks "one open request per organisation" and "at most MaxOpenRequestsPerAccount" and the
// insert that follows are one step.
func (r *PostgresRepository) lockAccountRequests(ctx context.Context, account string) error {
	return r.lockRequestsKey(ctx, advisoryKey(lockNamespaceAccountRequests, account))
}

// lockOrganisationRequests is the same for the changes applied to one organisation, whoever files
// them. A filing that takes both locks takes the account's first.
func (r *PostgresRepository) lockOrganisationRequests(ctx context.Context, wrpIdentifier string) error {
	return r.lockRequestsKey(ctx, advisoryKey(lockNamespaceOrganisationRequests, wrpIdentifier))
}

func (r *PostgresRepository) lockRequestsKey(ctx context.Context, key int64) error {
	if r.tx == nil {
		return errors.New("the request lock needs a transaction")
	}
	if _, err := r.tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", key); err != nil {
		return fmt.Errorf("locking the requests (key %d): %w", key, err)
	}
	return nil
}

// isSystemAppliedChange reports whether the request is a change that the registrar accepts by
// itself (no review): a transparency change accepted by the system. A request that is being applied
// (UNDER_REVIEW without a hold) counts, so that changes in flight count too; a held request does not
// (an operator reviews it, and an organisation holds one at most), nor does a refused one (the
// bound on refused submissions counts it).
func isSystemAppliedChange(req *model.Request) bool {
	if req.Type != model.ReqTypeUpdateTransparency || req.Decision == nil ||
		req.Decision.DecidedBy != "system" || req.Decision.Outcome != "ACCEPTED" {
		return false
	}
	switch req.Status {
	case model.ReqStatusApplied, model.ReqStatusAccepted:
		return true
	case model.ReqStatusUnderReview:
		return req.HeldReason == ""
	}
	return false
}

// SaveAppliedChangeWithinLimits stores, under the locks of its account and of its organisation, a
// change that is about to be applied at once, after checking in the same transaction: the bound on
// refused submissions (a change that fails is stored as refused, so the changes in flight count
// against it), and the bounds on changes applied at once, per account and per organisation, over
// AppliedChangeWindow. Beyond a bound nothing is stored and ErrTooManyRefusedSubmissions,
// ErrTooManyAppliedChangesAccount or ErrTooManyAppliedChangesOrganisation is returned.
func SaveAppliedChangeWithinLimits(ctx context.Context, repo Repository, req *model.Request, limits AppliedChangeLimits) error {
	return repo.WithTx(ctx, func(tx Repository) error {
		if l, ok := tx.(accountLocker); ok {
			if err := l.lockAccountRequests(ctx, req.SubmittedBy); err != nil {
				return err
			}
			if err := l.lockOrganisationRequests(ctx, req.WRPIdentifier); err != nil {
				return err
			}
		}
		now := time.Now()
		since := now.Add(-AppliedChangeWindow)
		mine, _, err := tx.ListRequests(RequestFilter{SubmittedBy: req.SubmittedBy, CreatedSince: since})
		if err != nil {
			return fmt.Errorf("counting the changes of %q: %w", req.SubmittedBy, err)
		}
		applied, inFlight, refused := 0, 0, 0
		for _, o := range mine {
			if o.RequestID == req.RequestID {
				continue
			}
			if isSystemAppliedChange(o) {
				applied++
				if o.Status == model.ReqStatusUnderReview && !o.CreatedAt.Before(now.Add(-RefusedSubmissionWindow)) {
					inFlight++
				}
			}
			if !o.CreatedAt.Before(now.Add(-RefusedSubmissionWindow)) && (o.Status == model.ReqStatusAutoRejected || o.Status == model.ReqStatusAbandoned) {
				refused++
			}
		}
		if refused+inFlight >= MaxRefusedSubmissionsPerAccount {
			return fmt.Errorf("%w (%d)", ErrTooManyRefusedSubmissions, refused+inFlight)
		}
		if applied >= limits.perAccount() {
			return fmt.Errorf("%w (%d)", ErrTooManyAppliedChangesAccount, applied)
		}
		onOrg, _, err := tx.ListRequests(RequestFilter{WRPIdentifier: req.WRPIdentifier, CreatedSince: since})
		if err != nil {
			return fmt.Errorf("counting the changes of %q: %w", req.WRPIdentifier, err)
		}
		n := 0
		for _, o := range onOrg {
			if o.RequestID != req.RequestID && isSystemAppliedChange(o) {
				n++
			}
		}
		if n >= limits.perOrganisation() {
			return fmt.Errorf("%w (%d)", ErrTooManyAppliedChangesOrganisation, n)
		}
		return tx.SaveRequest(req)
	})
}

// SaveRequestWithinLimits files an open identity request atomically: under the lock of its
// account it checks that the account has no other open identity request for the same
// organisation (ErrRequestInProgress) and fewer than MaxOpenRequestsPerAccount open ones
// (ErrTooManyOpenRequests), saves the request, then runs extra (the audit row, for example) in
// the same transaction. A request that is not an open identity request (an automatic
// rejection, say) is saved without them, except that an automatic rejection is counted: when the
// account already has MaxRefusedSubmissionsPerAccount refused submissions in the last
// RefusedSubmissionWindow, nothing is stored and ErrTooManyRefusedSubmissions is returned. The lock is held for these statements only:
// callers do their slow work (the catalogue call) before.
func SaveRequestWithinLimits(ctx context.Context, repo Repository, req *model.Request, extra func(tx Repository) error) error {
	return repo.WithTx(ctx, func(tx Repository) error {
		if req.Status == model.ReqStatusAutoRejected && req.SubmittedBy != "" {
			if l, ok := tx.(accountLocker); ok {
				if err := l.lockAccountRequests(ctx, req.SubmittedBy); err != nil {
					return err
				}
			}
			if err := CheckRefusedSubmissionLimit(tx, req.SubmittedBy); err != nil {
				return err
			}
		}
		if req.IsOpenIdentityRequest() {
			if l, ok := tx.(accountLocker); ok {
				if err := l.lockAccountRequests(ctx, req.SubmittedBy); err != nil {
					return err
				}
			}
			open, _, err := tx.ListRequests(RequestFilter{SubmittedBy: req.SubmittedBy, OpenIdentity: true})
			if err != nil {
				return fmt.Errorf("reading the open requests of %q: %w", req.SubmittedBy, err)
			}
			count := 0
			for _, o := range open {
				if o.RequestID == req.RequestID {
					continue
				}
				if o.WRPIdentifier == req.WRPIdentifier {
					return ErrRequestInProgress
				}
				count++
			}
			if count >= MaxOpenRequestsPerAccount {
				return fmt.Errorf("%w (%d)", ErrTooManyOpenRequests, count)
			}
		}
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		if extra != nil {
			return extra(tx)
		}
		return nil
	})
}

// ErrHeldRequestExists is returned by SaveHeldRequestWithinLimits when the organisation already has
// a request held for an operator: an organisation holds at most one.
var ErrHeldRequestExists = errors.New("the organisation already has a request held for review")

// ErrTooManyHeldRequests is returned by SaveHeldRequestWithinLimits when the account already has
// MaxOpenRequestsPerAccount changes held for review.
var ErrTooManyHeldRequests = errors.New("the account already has the largest number of changes held for review")

// SaveHeldRequestWithinLimits stores a change that is kept for an operator, under the locks of its
// account and of its organisation: it checks that the organisation holds no other such request
// (ErrHeldRequestExists) and the account fewer than MaxOpenRequestsPerAccount (ErrTooManyHeldRequests),
// calls prepare (which turns the request into a held one), saves it, then runs extra (the file that
// comes with it, for example) in the same transaction. isHeld tells a held request from another one
// under review. Nothing is stored when one of them fails (with PostgreSQL; the file storage has no
// rollback but is serialised, so the bounds hold there too).
func SaveHeldRequestWithinLimits(ctx context.Context, repo Repository, req *model.Request, isHeld func(*model.Request) bool, prepare func(*model.Request), extra func(tx Repository) error) error {
	return repo.WithTx(ctx, func(tx Repository) error {
		if l, ok := tx.(accountLocker); ok {
			if err := l.lockAccountRequests(ctx, req.SubmittedBy); err != nil {
				return err
			}
			if err := l.lockOrganisationRequests(ctx, req.WRPIdentifier); err != nil {
				return err
			}
		}
		onOrg, _, err := tx.ListRequests(RequestFilter{WRPIdentifier: req.WRPIdentifier, Status: model.ReqStatusUnderReview})
		if err != nil {
			return fmt.Errorf("reading the open requests of %q: %w", req.WRPIdentifier, err)
		}
		for _, o := range onOrg {
			if o.RequestID != req.RequestID && isHeld(o) {
				return ErrHeldRequestExists
			}
		}
		mine, _, err := tx.ListRequests(RequestFilter{SubmittedBy: req.SubmittedBy, Status: model.ReqStatusUnderReview})
		if err != nil {
			return fmt.Errorf("counting the held requests of %q: %w", req.SubmittedBy, err)
		}
		held := 0
		for _, o := range mine {
			if o.RequestID != req.RequestID && isHeld(o) {
				held++
			}
		}
		if held >= MaxOpenRequestsPerAccount {
			return fmt.Errorf("%w (%d)", ErrTooManyHeldRequests, held)
		}
		if prepare != nil {
			prepare(req)
		}
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		if extra != nil {
			return extra(tx)
		}
		return nil
	})
}

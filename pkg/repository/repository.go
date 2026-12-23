// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"errors"
	"time"

	"eudi-registrar/pkg/model"
)

var (
	ErrNotFound                = errors.New("entity not found")
	ErrConflict                = errors.New("optimistic lock conflict or concurrent modification")
	ErrRequestAlreadyProcessed = errors.New("request already processed")
	// ErrLastActiveAdmin : the change would leave the registrar without an active administrator.
	ErrLastActiveAdmin = errors.New("the change would leave no active administrator")
	// ErrAuditChainUnavailable : the storage does not chain the audit log
	// (file storage), so its integrity cannot be verified.
	ErrAuditChainUnavailable = errors.New("audit chain not available with file storage")
)

// ErrKeyTakenNotRestored: TakeWRPACKeyEnc moved the key file aside, failed to read or remove
// it, and could not put it back: the key is no longer stored under its name.
var ErrKeyTakenNotRestored = errors.New("the stored key was taken and could not be put back")

// CRLRenewalAdvisoryLockKey is the constant 64-bit advisory lock key passed to
// pg_advisory_xact_lock to serialize CRL generation across multiple registrar pods.
// Derived from ASCII string "WRPACCRL" (0x575250414343524C = 6292179870621585996).
const CRLRenewalAdvisoryLockKey int64 = 0x575250414343524C

// WRPFilter defines query criteria for filtering WRPs.
type WRPFilter struct {
	Identifier      string
	LegalName       string
	TradeName       string
	Country         string
	Entitlement     string
	AttestationType string // e.g. "pid", "mdl"
	ClaimPath       string // e.g. "birth_date"
	IsIntermediary  *bool
	Status          string // "REGISTERED", "SUSPENDED", "CANCELLED"
	Limit           int
	Cursor          string // Pagination cursor
	// SkipUnreadable leaves out an organisation row that cannot be read (logged and counted,
	// see UnreadableWRPRows) instead of failing the listing. Only the passes that must go on
	// without it set it (start-up, renewals, expiry warnings, key purge); the public list and
	// the portal pages fail, so that an organisation is never left out silently. A caller that
	// sets it knows the result may omit organisations.
	SkipUnreadable bool
}

// RequestFilter defines query criteria for filtering Requests.
type RequestFilter struct {
	Type          string
	Status        string
	WRPIdentifier string
	// SubmittedBy is the account that filed the request (not the contact address of the declaration).
	SubmittedBy string
	AssignedTo  string
	// OpenIdentity keeps the identity requests (creation or identity change) still awaiting a
	// decision (model.Request.IsOpenIdentityRequest).
	OpenIdentity bool
	// CreatedSince keeps the requests created at or after this time; the zero time keeps all.
	CreatedSince time.Time
	Limit        int
	Offset       int
	// SkipUnreadable leaves out a request row that cannot be read (logged), instead of returning
	// an error with the readable requests. A page that must stay usable asks for it; a decision
	// or a limit never does.
	SkipUnreadable bool
}

// AuditFilter defines criteria for querying audit log records.
type AuditFilter struct {
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	Result     string
	Limit      int
}

// UserFilter defines criteria for querying users.
type UserFilter struct {
	Role   string
	Status string
	Limit  int
	Offset int
}

// Repository is the abstract storage interface.
// Enforces 10-year retention (CIR 2025/848 art. 10): NO physical deletion is exposed
// for WRP, requests, certificates, or audit logs. Only WRP private keys (.key.enc) are purged.
type Repository interface {
	// WRP operations (Modifications archive previous versions; cancellation is a status change)
	GetWRP(identifier string) (*model.WalletRelyingParty, error)
	GetWRPVersion(identifier string, version int) (*model.WalletRelyingParty, error)
	ListWRPVersions(identifier string) ([]int, error)
	ArchiveWRPVersion(identifier string, version int, wrp *model.WalletRelyingParty) error
	SaveWRP(wrp *model.WalletRelyingParty) error
	ListWRPs(filter WRPFilter) ([]*model.WalletRelyingParty, string, error) // Returns (items, nextCursor, err)

	// Request operations (Draft abandonment or refusal is a status change, never physically deleted)
	GetRequest(requestID string) (*model.Request, error)
	LockRequestForReview(ctx context.Context, requestID string) (*model.Request, error)
	LockRequest(ctx context.Context, requestID string) (*model.Request, error) // lock and re-read a request in any status
	SaveRequest(req *model.Request) error
	DeleteRequest(requestID string) error
	ListRequests(filter RequestFilter) ([]*model.Request, int, error)

	// User operations
	GetUser(idOrUsername string) (*model.User, error)
	// GetUserByEmail finds an account by its e-mail address only (never by identifier or
	// username), compared case-insensitively on the normalised address (NormalizeEmail).
	GetUserByEmail(email string) (*model.User, error)
	SaveUser(user *model.User) error
	// SaveUserProtectingLastAdmin saves the account like SaveUser, atomically refusing with
	// ErrLastActiveAdmin a change that would leave no active administrator (check and write
	// are one step, so two concurrent changes cannot both pass).
	SaveUserProtectingLastAdmin(user *model.User) error
	ListUsers() ([]*model.User, error)
	ListUsersFiltered(filter UserFilter) ([]*model.User, int, error)
	CountActiveAdmins() (int, error)
	// ActivateInvitedUser moves an invited account to active, changing nothing else, and reports
	// whether it was still invited (signin.go).
	ActivateInvitedUser(userID string, at time.Time) (bool, error)

	// User identities (OIDC multi-providers)
	LinkIdentity(identity *model.UserIdentity) error
	UnlinkIdentity(userID, provider string) error
	GetUserByIdentity(provider, iss, sub string) (*model.User, error)

	// Certificate operations
	SaveWRPACCert(wrpID, serialHex string, certPEM, chainPEM []byte) error
	GetWRPACCert(wrpID, serialHex string) ([]byte, error)
	GetWRPACChain(wrpID, serialHex string) ([]byte, error)
	SaveWRPACKeyEnc(wrpID, serialHex string, encKey []byte) error
	GetWRPACKeyEnc(wrpID, serialHex string) ([]byte, error)
	DeleteWRPACKeyEnc(wrpID, serialHex string) error // Sole physical deletion allowed: unretrieved/downloaded private key
	// TakeWRPACKeyEnc returns the stored key and deletes it in one atomic step: of several
	// concurrent callers exactly one gets the key, the others get ErrNotFound.
	TakeWRPACKeyEnc(wrpID, serialHex string) ([]byte, error)
	GetRevokedCertificates(ctx context.Context, role string) ([]model.RevokedCertificateEntry, error)
	RevokeCertificatesForEntity(ctx context.Context, entityID, reason string) error
	RevokeSingleCertificate(ctx context.Context, serialHex, reason string) error

	SaveWRPRCJWS(wrpID, wrprcID string, jwsToken []byte) error
	GetWRPRCJWS(wrpID, wrprcID string) ([]byte, error)
	RevokeWRPRCToken(ctx context.Context, tokenID, reason string) error
	RevokeAllWRPRCTokensForEntity(ctx context.Context, entityID, reason string) error

	// Attachments (mandates & supporting documents, bytea max 10 MB)
	SaveAttachment(att *model.Attachment) error
	GetAttachment(id string) (*model.Attachment, error)
	GetAttachmentByRequest(requestID string) (*model.Attachment, error)
	// DiscardAttachmentData empties the files stored under a request (their content and size) and
	// keeps the rows (name, type, hash, date), for a request that nobody will review: the register
	// keeps the trace, not the personal document. It reports how many files it emptied.
	DiscardAttachmentData(requestID string) (int, error)

	// Status List & CRL
	SaveStatusList(sl *model.StatusListRecord) error
	GetStatusList(id string) (*model.StatusListRecord, error)
	AllocateStatusListIndex(ctx context.Context, listID string) (int, error)
	GetRevokedStatusListIndices(ctx context.Context, listURI string) ([]int, error)
	SaveCRL(crl *model.CRLRecord) error
	GetCRL(caID string) (*model.CRLRecord, error)
	AcquireCRLLock(ctx context.Context) error
	// RunExclusive runs fn only when no other replica runs the job of the same name, and reports
	// whether it ran (see exclusive.go).
	RunExclusive(ctx context.Context, job string, fn func(ctx context.Context) error) (ran bool, err error)

	// Outbox (transactional e-mail queue)
	SaveOutbox(item *model.OutboxMessage) error
	// FetchDueOutbox returns the pending messages that are due (next attempt not
	// later than now), the mandatory notices first and then the earliest due, at most
	// limit of them. A message that
	// is not due, claimed or no longer pending is never returned, so it cannot keep a
	// newer one from being read. A message with no recipient list but with an
	// address in ToEmail is returned with that address as its only recipient.
	FetchDueOutbox(limit int) ([]*model.OutboxMessage, error)
	// PurgeSentOutbox deletes the messages sent before the given time and returns
	// how many it deleted (retention of the delivered messages).
	PurgeSentOutbox(before time.Time) (int, error)
	// PurgeUndeliveredOutbox deletes the messages that were refused, failed or could
	// not be sent (status REFUSED, FAILED or NOT_SENT) whose last attempt (their
	// creation when there was none) is before the given time, except those whose
	// identifier is in keep, and returns how many it deleted. The audit rows are not
	// touched.
	PurgeUndeliveredOutbox(before time.Time, keep []string) (int, error)
	// ListUndeliveredMandatoryOutbox returns the mandatory notices that are not
	// delivered (status other than SENT), oldest first.
	ListUndeliveredMandatoryOutbox() ([]*model.OutboxMessage, error)
	// ListSentMandatoryOutbox returns the mandatory notices that were sent and are
	// still stored (the purge deletes them after the retention period), oldest first.
	ListSentMandatoryOutbox() ([]*model.OutboxMessage, error)
	// ListMandatoryOutboxOf returns every mandatory notice of an organisation,
	// whatever its status, oldest first.
	ListMandatoryOutboxOf(wrpIdentifier string) ([]*model.OutboxMessage, error)
	// ClaimOutbox reserves a pending message for one worker: it moves its next
	// attempt from expectedNext to the clock of the storage plus lease, and
	// reports whether this caller won (false when another worker claimed it or its
	// status changed).
	ClaimOutbox(id string, expectedNext time.Time, lease time.Duration) (bool, error)

	// Sessions
	SaveSession(sess *model.Session) error
	GetSession(sessionID string) (*model.Session, error)
	DeleteSession(sessionID string) error
	// TouchSession records the last activity time of a session (idle timeout).
	TouchSession(sessionID string, at time.Time) error
	DeleteUserSessions(userID string) error
	// DeleteExpiredSessions removes the sessions that expired before the given time (signin.go).
	DeleteExpiredSessions(before time.Time) (int, error)

	// API keys (bearer credentials for scripts and tests; only hashes are stored)
	SaveAPIKey(key *model.APIKey) error
	GetAPIKeyByHash(tokenHash string) (*model.APIKey, error)
	ListAPIKeys(userID string) ([]*model.APIKey, error) // userID "" lists all keys
	RevokeAPIKey(id string, at time.Time) error
	TouchAPIKey(id string, at time.Time) error

	// Audit operations (Immutable append-only log with SHA-256 Merkle chaining)
	LogAudit(entry *model.AuditEntry) error
	ListAudit(filter AuditFilter) ([]*model.AuditEntry, error)
	VerifyAuditChain(ctx context.Context) (int64, error) // Returns verified count, ErrAuditChainUnavailable (file storage) or error if tampered

	// WithTx executes the provided function within a transactional context.
	// For PostgresRepository, this starts a database transaction (tx.Begin/Commit/Rollback).
	// For FileRepository, this executes under a repository-wide mutex (best-effort rollback).
	WithTx(ctx context.Context, fn func(txRepo Repository) error) error

	// Ping checks connectivity and health of the underlying storage backend
	Ping(ctx context.Context) error

	// Rebuild / Reload memory cache
	Reload() error

	// BaseDir returns base data directory if file-based, or empty string if database-backed
	BaseDir() string

	// Debug operations (demo only, flag-gated)
	DeleteWRP(identifier string) error
	DeleteCertificate(certType, serialOrID string) error
	ListAllCertificates() ([]model.CertificateHistoryEntry, error)
	PurgeEntityCascade(ctx context.Context, identifier string) error
	GetEntityDeletePreview(ctx context.Context, identifier string) (*model.EntityDeletePreview, error)
	GetCertificateExpiration(ctx context.Context, serialHex string) (time.Time, error)
}

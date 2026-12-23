// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

// Request types as specified in docs/WORKFLOW.md §1
const (
	ReqTypeCreate             = "CREATE"
	ReqTypeUpdateIdentity     = "UPDATE_IDENTITY"
	ReqTypeUpdateTransparency = "UPDATE_TRANSPARENCY"
	ReqTypeRenewWRPAC         = "RENEW_WRPAC"
	ReqTypeSuspendSelf        = "SUSPEND_SELF"
	ReqTypeDeregister         = "DEREGISTER"
)

// Request statuses as specified in docs/WORKFLOW.md §2
const (
	ReqStatusDraft           = "DRAFT"
	ReqStatusSubmitted       = "SUBMITTED"
	ReqStatusAutoChecks      = "AUTO_CHECKS"
	ReqStatusAutoRejected    = "AUTO_REJECTED"
	ReqStatusUnderReview     = "UNDER_REVIEW"
	ReqStatusNeedsSupplement = "INFO_REQUIRED"
	ReqStatusAccepted        = "ACCEPTED"
	ReqStatusApplied         = "APPLIED"
	ReqStatusRefused         = "REFUSED"
	ReqStatusAbandoned       = "ABANDONED"
)

// WRP statuses as specified in docs/WORKFLOW.md §6
const (
	WRPStatusRegistered = "REGISTERED"
	WRPStatusSuspended  = "SUSPENDED"
	WRPStatusCancelled  = "CANCELLED"
)

// CanonicalWRPStatus maps the aliases found in stored data (ACTIVE, REVOKED,
// empty) to the WRP statuses of docs/WORKFLOW.md §6,
// as the public pages already do (ui.normalizeStatus). Unknown values are returned
// upper-cased and match none of the three statuses.
func CanonicalWRPStatus(status string) string {
	s := strings.ToUpper(strings.TrimSpace(status))
	switch s {
	case "", WRPStatusRegistered, "ACTIVE":
		return WRPStatusRegistered
	case WRPStatusSuspended:
		return WRPStatusSuspended
	case WRPStatusCancelled, "REVOKED":
		return WRPStatusCancelled
	default:
		return s
	}
}

// IsKnownWRPStatus reports whether the stored status, once normalised, is one of the three
// statuses of an organisation. A value that is none of them is never read as registered.
func IsKnownWRPStatus(status string) bool {
	switch CanonicalWRPStatus(status) {
	case WRPStatusRegistered, WRPStatusSuspended, WRPStatusCancelled:
		return true
	}
	return false
}

// WRPStatusAllowsSelfSuspension reports whether the WRP itself may request the
// suspension of its registration from this status (docs/WORKFLOW.md §6:
// REGISTERED → SUSPENDED).
func WRPStatusAllowsSelfSuspension(status string) bool {
	return CanonicalWRPStatus(status) == WRPStatusRegistered
}

// WRPStatusAllowsSelfCancellation reports whether the WRP itself may request the
// cancellation of its registration from this status (docs/WORKFLOW.md §6:
// REGISTERED → CANCELLED and SUSPENDED → CANCELLED; CANCELLED is terminal).
func WRPStatusAllowsSelfCancellation(status string) bool {
	switch CanonicalWRPStatus(status) {
	case WRPStatusRegistered, WRPStatusSuspended:
		return true
	default:
		return false
	}
}

// Commitments the submitter must tick on the request form; the server refuses the
// submission without them and records them on the request (Request.Engagements).
const (
	CommitmentAccuracy            = "ACCURACY"              // accuracy of the information and request for registration
	CommitmentNoOtherRegistration = "NO_OTHER_REGISTRATION" // no active registration in another Member State (new WRP only)
)

// CommitmentEntry records a commitment ticked by the submitter.
type CommitmentEntry struct {
	Code string    `json:"code"`
	At   time.Time `json:"at"`
	By   string    `json:"by"`
}

// CheckResult represents the outcome of an automated verification check.
type CheckResult struct {
	ID       string `json:"id"`    // e.g. "ts5_schema_valid", "siren_luhn_valid", "privacy_policy_reachable"
	Block    string `json:"block"` // "identity" | "transparency" (docs/WORKFLOW.md §10)
	Title    string `json:"title"`
	Result   string `json:"result"` // "PASS" (or "OK"), "WARN", "FAIL"
	Detail   string `json:"detail,omitempty"`
	Blocking bool   `json:"blocking"`
}

// EvidenceEntry represents supporting documentation or legal references (docs/WORKFLOW.md §10, art. 6(3)(b)).
type EvidenceEntry struct {
	Kind string `json:"kind"`           // "power_of_attorney", "entitlement_source", "domain_control", "other"
	File string `json:"file,omitempty"` // Path to uploaded evidence file
	Ref  string `json:"ref,omitempty"`  // Reference text (e.g. "FR TL – service QEAA #42")
}

// RequestHistoryEntry tracks state transitions for auditing and progress.
type RequestHistoryEntry struct {
	At      time.Time `json:"at"`
	By      string    `json:"by"` // Username or "system"
	From    string    `json:"from"`
	To      string    `json:"to"`
	Comment string    `json:"comment,omitempty"`
}

// CommentEntry represents a message between declarant and operator or internal note.
type CommentEntry struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`
	Author     string    `json:"author"`
	Role       string    `json:"role"` // "declarant" or "operator"
	Message    string    `json:"message"`
	IsInternal bool      `json:"isInternal"` // Visible only to operators if true
}

// Decision represents the final outcome made by an operator or system.
type Decision struct {
	DecidedAt  time.Time       `json:"decidedAt"`
	DecidedBy  string          `json:"decidedBy"`
	Outcome    string          `json:"outcome"` // "ACCEPTED", "REFUSED"
	Reason     string          `json:"reason,omitempty"`
	Appeals    string          `json:"appeals,omitempty"`    // Remedies/voies de recours (art. 4(3)(f))
	ReviewGrid map[string]bool `json:"reviewGrid,omitempty"` // Checklist answers
}

// Request represents a registration, modification, or maintenance request.
type Request struct {
	RequestID     string     `json:"requestId"`     // e.g. "req-2026-000001"
	Type          string     `json:"type"`          // CREATE, UPDATE_IDENTITY, UPDATE_TRANSPARENCY, etc.
	WRPIdentifier string     `json:"wrpIdentifier"` // Target WRP ID
	Status        string     `json:"status"`        // DRAFT, SUBMITTED, etc.
	SubmittedBy   string     `json:"submittedBy"`   // Username
	SubmittedAt   *time.Time `json:"submittedAt,omitempty"`
	ResponseDueAt *time.Time `json:"responseDueAt,omitempty"` // art. 6(2)
	AssignedTo    string     `json:"assignedTo,omitempty"`    // Operator username
	BaseVersion   int        `json:"baseVersion"`             // WRP version at time of submission (displayed; see BaseContent)
	BaseContent   string     `json:"baseContent,omitempty"`   // digest of the registered content the request was prepared on (conflict detection)
	// AlternateBaseContents lists other registered contents the request may be applied on. The
	// identity part of a mixed request is prepared on the registered content and may be decided
	// before or after the transparency part that was filed with it: it is current on either.
	AlternateBaseContents []string                          `json:"alternateBaseContents,omitempty"`
	Proposed              WalletRelyingParty                `json:"proposed"` // Complete proposed state
	Evidence              []EvidenceEntry                   `json:"evidence,omitempty"`
	Checks                []CheckResult                     `json:"checks,omitempty"`
	History               []RequestHistoryEntry             `json:"history"`
	Comments              []CommentEntry                    `json:"comments,omitempty"`
	Decision              *Decision                         `json:"decision,omitempty"`
	DomainValidations     map[string]*DomainValidationEntry `json:"domainValidations,omitempty"`
	// HeldReason is set when a change that was to be applied without review is held for an operator
	// instead (docs/WORKFLOW.md §0). It says why.
	HeldReason string `json:"heldReason,omitempty"`
	// FileRequestID names the request that stores the uploaded file when a submission is split in
	// two requests: the upload is stored once, with the request named here (empty: with this one).
	FileRequestID    string            `json:"fileRequestId,omitempty"`
	OperatorModified bool              `json:"operatorModified,omitempty"`
	InitiatorRole    string            `json:"initiatorRole,omitempty"` // "DECLARANT" or "OPERATOR_INITIATIVE"
	Commitments      []CommitmentEntry `json:"commitments,omitempty"`   // commitments ticked at submission
	CreatedAt        time.Time         `json:"createdAt"`
	UpdatedAt        time.Time         `json:"updatedAt"`
}

// AttachmentRequestID returns the identifier of the request under which the uploaded file of this
// request is stored: its own, or the one that holds the shared upload of a split submission.
func (r *Request) AttachmentRequestID() string {
	if r.FileRequestID != "" {
		return r.FileRequestID
	}
	return r.RequestID
}

// DomainValidationEntry tracks DNS TXT verification for a declared domain name.
type DomainValidationEntry struct {
	Domain      string     `json:"domain"`
	TXTRecord   string     `json:"txtRecord"`   // "_eudi-registrar." + domain
	ExpectedTXT string     `json:"expectedTxt"` // random token
	Status      string     `json:"status"`      // "pending", "verified", "manual_override"
	VerifiedAt  *time.Time `json:"verifiedAt,omitempty"`
	VerifiedBy  string     `json:"verifiedBy,omitempty"`
	Comment     string     `json:"comment,omitempty"`
}

// GenerateDomainChallengeToken generates a cryptographically secure random token for DNS TXT verification.
func GenerateDomainChallengeToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// InitDomainValidations initializes pending DNS TXT validations for all domains declared in the proposed WRP services.
func (r *Request) InitDomainValidations() {
	if r.DomainValidations == nil {
		r.DomainValidations = make(map[string]*DomainValidationEntry)
	}
	activeDomains := make(map[string]bool)
	for _, srv := range r.Proposed.Services {
		for _, d := range srv.DNSNames {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				activeDomains[d] = true
				if _, exists := r.DomainValidations[d]; !exists {
					r.DomainValidations[d] = &DomainValidationEntry{
						Domain:      d,
						TXTRecord:   "_eudi-registrar." + d,
						ExpectedTXT: GenerateDomainChallengeToken(),
						Status:      "pending",
					}
				}
			}
		}
	}
	for d := range r.DomainValidations {
		if !activeDomains[d] {
			delete(r.DomainValidations, d)
		}
	}
}

// InitDomainValidationsWithExisting initializes validations and marks domains that were already validated on registered as verified.
func (r *Request) InitDomainValidationsWithExisting(registered *WalletRelyingParty) {
	r.InitDomainValidations()
	if registered != nil {
		alreadyRegistered := make(map[string]bool)
		for _, s := range registered.Services {
			for _, d := range s.DNSNames {
				alreadyRegistered[strings.ToLower(strings.TrimSpace(d))] = true
			}
		}
		for d, entry := range r.DomainValidations {
			if alreadyRegistered[d] && entry.Status == "pending" {
				entry.Status = "verified"
				now := time.Now().UTC()
				entry.VerifiedAt = &now
				entry.VerifiedBy = "previously_registered"
			}
		}
	}
}

// AllDomainsValidated returns true if all domains in DomainValidations have status "verified" or "manual_override".
func (r *Request) AllDomainsValidated() (bool, []string) {
	var unvalidated []string
	for d, entry := range r.DomainValidations {
		if entry.Status != "verified" && entry.Status != "manual_override" {
			unvalidated = append(unvalidated, d)
		}
	}
	return len(unvalidated) == 0, unvalidated
}

// IsAutomatic returns true if the request type is applied without operator review.
// (docs/WORKFLOW.md §1 : UPDATE_TRANSPARENCY, SUSPEND_SELF, DEREGISTER, RENEW_WRPAC)
func (r *Request) IsAutomatic() bool {
	switch r.Type {
	case ReqTypeUpdateTransparency, ReqTypeSuspendSelf, ReqTypeDeregister, ReqTypeRenewWRPAC:
		return true
	default:
		return false
	}
}

// ID returns RequestID for template compatibility.
func (r *Request) ID() string {
	if r == nil {
		return ""
	}
	return r.RequestID
}

// LegalName returns the proposed legal name, falling back to WRP identifier.
func (r *Request) LegalName() string {
	if r == nil {
		return ""
	}
	if r.Proposed.LegalName != "" {
		return r.Proposed.LegalName
	}
	return r.WRPIdentifier
}

// CanBeAbandonedByDeclarant reports whether the declarant who submitted the
// request may abandon it. docs/WORKFLOW.md §2 gives the declarant one transition
// to ABANDONED, from DRAFT, and sends an automatically rejected request back
// to DRAFT for correction (AUTO_REJECTED → DRAFT → ABANDONED). A request
// under review, applied, refused or already abandoned cannot be abandoned by the
// declarant. Abandonment is a status change: the request is never deleted
// (docs/WORKFLOW.md §9).
func (r *Request) CanBeAbandonedByDeclarant() bool {
	switch r.Status {
	case ReqStatusDraft, ReqStatusAutoRejected:
		return true
	default:
		return false
	}
}

// CanBeAbandonedByOperator reports whether an operator may close the request as
// ABANDONED (former physical deletion of a conflicting request in the operator
// space): any status that is not final.
func (r *Request) CanBeAbandonedByOperator() bool {
	switch r.Status {
	case ReqStatusDraft, ReqStatusSubmitted, ReqStatusAutoChecks, ReqStatusAutoRejected,
		ReqStatusUnderReview, ReqStatusNeedsSupplement:
		return true
	default:
		return false
	}
}

// IsOpenIdentityRequest reports whether the request is an identity request
// (CREATE or UPDATE_IDENTITY) still awaiting a decision. docs/WORKFLOW.md §2
// allows a single open identity request per WRP.
func (r *Request) IsOpenIdentityRequest() bool {
	if r.Type != ReqTypeCreate && r.Type != ReqTypeUpdateIdentity {
		return false
	}
	switch r.Status {
	case ReqStatusSubmitted, ReqStatusUnderReview, ReqStatusNeedsSupplement:
		return true
	default:
		return false
	}
}

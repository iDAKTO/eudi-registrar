// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "time"

// Attachment represents a stored mandate or uploaded document (CIR 2025/848 art. 10).
// Max 10MB configurable, strict MIME type validation, stored directly in PostgreSQL (bytea).
type Attachment struct {
	ID        string    `json:"id"`
	RequestID string    `json:"requestId,omitempty"`
	EntityID  string    `json:"entityId,omitempty"`
	Filename  string    `json:"filename"`
	MIMEType  string    `json:"mimeType"`
	SizeBytes int64     `json:"sizeBytes"`
	SHA256    string    `json:"sha256"`
	Data      []byte    `json:"-"` // Binary payload not serialized to JSON
	CreatedAt time.Time `json:"createdAt"`
}

// StatusListRecord represents a Token Status List stored in database.
type StatusListRecord struct {
	ID             string    `json:"id"`
	URI            string    `json:"uri"`
	AllocatedCount int       `json:"allocatedCount"`
	Bitset         []byte    `json:"bitset"`
	CurrentJWT     string    `json:"currentJwt"`
	ETag           string    `json:"etag"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// WRPRCTokenRecord represents an issued and stored WRPRC JWT token.
type WRPRCTokenRecord struct {
	ID            string     `json:"id"`
	EntityID      string     `json:"entityId"`
	StatusListIdx int        `json:"statusListIdx"`
	StatusListURI string     `json:"statusListUri"`
	JWT           string     `json:"jwt"`
	SHA256        string     `json:"sha256"`
	Iat           time.Time  `json:"iat"`
	Exp           time.Time  `json:"exp"`
	Revoked       bool       `json:"revoked"`
	RevokedAt     *time.Time `json:"revokedAt,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
}

// CRLRecord represents a Certificate Revocation List stored in database.
type CRLRecord struct {
	ID         string    `json:"id"`
	CAID       string    `json:"caId"`
	CRLNumber  int64     `json:"crlNumber"`
	CRLPEM     string    `json:"crlPem"`
	CRLBytes   []byte    `json:"crlBytes"` // DER format
	ThisUpdate time.Time `json:"thisUpdate"`
	NextUpdate time.Time `json:"nextUpdate"`
	ETag       string    `json:"etag"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// OutboxMessage represents an email message queued in the transactional outbox table.
type OutboxMessage struct {
	ID           string     `json:"id"`
	ToEmail      string     `json:"toEmail"` // recipients joined for display; Recipients is authoritative
	Subject      string     `json:"subject"`
	BodyText     string     `json:"bodyText"`
	BodyHTML     string     `json:"bodyHtml,omitempty"`
	Status       string     `json:"status"` // PENDING, SENT, FAILED, NOT_SENT (no valid recipient)
	Attempts     int        `json:"attempts"`
	ErrorMessage string     `json:"errorMessage,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	SentAt       *time.Time `json:"sentAt,omitempty"`

	Recipients    []string   `json:"recipients,omitempty"`
	Category      string     `json:"category,omitempty"`
	IsMandatory   bool       `json:"isMandatory,omitempty"` // Article 9(5) notice: retried until delivered
	WRPIdentifier string     `json:"wrpIdentifier,omitempty"`
	HistoryIndex  int        `json:"historyIndex,omitempty"`
	MaxAttempts   int        `json:"maxAttempts,omitempty"`
	NextAttemptAt time.Time  `json:"nextAttemptAt,omitempty"`
	LastAttemptAt *time.Time `json:"lastAttemptAt,omitempty"`

	// RetryIn, when positive on a save, sets the next attempt to the clock of the
	// storage (the database) plus this delay, whatever NextAttemptAt says: the
	// replicas then agree on the time of a retry whatever their own clocks. It is
	// never stored or read back.
	RetryIn time.Duration `json:"-"`
}

// Session represents an active authenticated user session.
type Session struct {
	ID             string    `json:"id"`
	UserID         string    `json:"userId"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
	LastActivityAt time.Time `json:"lastActivityAt"`
	IP             string    `json:"ip"`
	UserAgent      string    `json:"userAgent"`
}

// UserIdentity represents a federated OpenID Connect identity linked to an internal user.
type UserIdentity struct {
	ID                  string         `json:"id"`
	UserID              string         `json:"userId"`
	Provider            string         `json:"provider"` // entraid, keycloak, google
	Iss                 string         `json:"iss"`
	Sub                 string         `json:"sub"`
	EmailAtLink         string         `json:"emailAtLink"`
	LinkedAt            time.Time      `json:"linkedAt"`
	LastAuthenticatedAt time.Time      `json:"lastAuthenticatedAt"`
	ClaimsSnapshot      map[string]any `json:"claimsSnapshot,omitempty"`
}

// EntityDeletePreview represents the summary of records impacted by an entity deletion.
type EntityDeletePreview struct {
	EntityID       string         `json:"entityId"`
	LegalName      string         `json:"legalName"`
	TableCounts    map[string]int `json:"tableCounts"`
	RevokedIndices []int          `json:"revokedIndices"`
	RevokedSerials []string       `json:"revokedSerials"`
}

// APIKey is a long-lived bearer credential bound to a user account, used by
// scripts and tests to call the registrar API. Only the SHA-256 hash of the
// secret is stored; the clear value is printed once at creation.
type APIKey struct {
	ID         string     `json:"id"`
	UserID     string     `json:"userId"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"-"`
	Prefix     string     `json:"prefix"` // first characters of the secret, for display
	CreatedAt  time.Time  `json:"createdAt"`
	CreatedBy  string     `json:"createdBy"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

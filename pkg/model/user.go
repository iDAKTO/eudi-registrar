// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"strings"
	"time"
)

// User roles in the registrar application
const (
	RoleDeclarant = "declarant" // WRP representative, restricted to assigned WRP identifiers
	RoleOperator  = "operator"  // Registrar operator reviewing requests and managing WRPs
	RoleAdmin     = "admin"     // Technical administrator (keys, audit, users)
)

// PortalPath is the page where a user of the role lands after signing in without having asked for
// another page: the portal of the role (staff are not sent to the declarant portal).
func PortalPath(role string) string {
	switch role {
	case RoleOperator:
		return "/operator"
	case RoleAdmin:
		return "/admin/accounts"
	}
	return "/declarant"
}

// User account statuses
const (
	UserStatusInvited  = "invited"
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
)

// EffectiveStatus returns the actual account state: invited, active or disabled.
// An empty status (accounts from the file repository and demonstration data
// that predate the status field) counts as "active", as it does for
// authentication (only "disabled" blocks the session) and for the migration
// to PostgreSQL (pkg/migrate).
func (u *User) EffectiveStatus() string {
	if u == nil {
		return ""
	}
	s := strings.ToLower(strings.TrimSpace(u.Status))
	if s == "" {
		return UserStatusActive
	}
	return s
}

// User represents a user account (internal source of truth for identity and roles).
type User struct {
	ID               string          `json:"id,omitempty"`
	Username         string          `json:"username"`
	DisplayName      string          `json:"displayName"`
	Email            string          `json:"email"`
	Role             string          `json:"role"`             // declarant, operator, admin
	Status           string          `json:"status,omitempty"` // invited, active, disabled
	AllowedProviders []string        `json:"allowedProviders,omitempty"`
	WRPIdentifiers   []string        `json:"wrpIdentifiers,omitempty"` // For declarants: list of managed WRP IDs
	Identities       []*UserIdentity `json:"identities,omitempty"`
	CreatedAt        time.Time       `json:"createdAt,omitempty"`
	UpdatedAt        time.Time       `json:"updatedAt,omitempty"`
	LastLoginAt      *time.Time      `json:"lastLoginAt,omitempty"`
}

// AuditEntry represents an immutable audit log record with cryptographic chaining.
type AuditEntry struct {
	SequenceID     int64             `json:"sequenceId,omitempty"`
	Timestamp      time.Time         `json:"timestamp"`
	Actor          string            `json:"actor"`                   // Username, account ID or "system"
	ActorProvider  string            `json:"actorProvider,omitempty"` // "entraid", "keycloak", "google", "mock", "system"
	ActorIss       string            `json:"actorIss,omitempty"`
	ActorSub       string            `json:"actorSub,omitempty"`
	ActorAccountID string            `json:"actorAccountId,omitempty"`
	ActorRole      string            `json:"actorRole,omitempty"`
	Role           string            `json:"role"` // alias for ActorRole
	IP             string            `json:"ip,omitempty"`
	ClientIP       string            `json:"clientIp,omitempty"` // alias for IP
	UserAgent      string            `json:"userAgent,omitempty"`
	RequestID      string            `json:"requestId,omitempty"`
	Action         string            `json:"action"`     // "SUBMIT_REQUEST", "DECIDE_REQUEST", "DOWNLOAD_KEY", etc.
	TargetType     string            `json:"targetType"` // "WRP", "REQUEST", "WRPAC", "WRPRC", "KEY", "USER", etc.
	TargetID       string            `json:"targetId"`
	Result         string            `json:"result,omitempty"` // SUCCESS, FAILURE, REJECTED, DENIED
	Details        map[string]string `json:"details,omitempty"`
	PrevHash       string            `json:"prevHash,omitempty"`
	CurrHash       string            `json:"currHash,omitempty"`
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
)

// localizedError is an error with a fixed identity (errors.Is works on the pointer) that
// translates itself through the text catalogue, so that an administrator reads it in their own language.
type localizedError struct{ msg i18n.Msg }

func newLocalizedError(key string) *localizedError { return &localizedError{msg: i18n.M(key)} }

func (e *localizedError) Error() string               { return e.msg.Error() }
func (e *localizedError) Localize(lang string) string { return e.msg.Text(lang) }

// MessageKey returns the catalogue key of the message, for a caller that carries the cause of a
// refusal as a code and translates it later.
func (e *localizedError) MessageKey() string { return e.msg.Key }

var (
	ErrLastAdminProtection     = errors.New("operation refused: cannot disable or downgrade the last active administrator")
	ErrSelfRoleChangeForbidden = errors.New("operation refused: an administrator cannot change their own role")
	ErrUserNotFound            = errors.New("account not found")
	ErrInvalidEmail            = errors.New("invalid e-mail address")
	ErrUserAlreadyExists       = errors.New("an account already holds this e-mail address")
	ErrDeactivatedAccount      = errors.New("account disabled: sign-in refused")

	ErrInvalidRole      error = newLocalizedError("account.error.invalid_role")
	ErrSelfReinvite     error = newLocalizedError("account.error.self_reinvite")
	ErrAuditUnavailable error = newLocalizedError("account.error.audit_unavailable")

	// ErrAccountNotDisabled refuses the reactivation of an account that is not disabled;
	// ErrAccountAlreadyDisabled refuses the deactivation of one that already is.
	ErrAccountNotDisabled     error = newLocalizedError("account.error.not_disabled")
	ErrAccountAlreadyDisabled error = newLocalizedError("account.error.already_disabled")
	// ErrReservedAccountName refuses a user name that an actor of the system uses in the audit log.
	ErrReservedAccountName error = newLocalizedError("account.error.reserved_name")
	// ErrReinviteDisabled refuses a new invitation of a disabled account: it is reactivated first.
	ErrReinviteDisabled error = newLocalizedError("account.error.reinvite_disabled")
)

// reservedAccountNames are the names the system writes as the actor of its own actions in the audit
// log and in the history of requests: the registrar itself ("system"), the command line ("cli",
// and "cli-claim:<name>"), the bootstrap command and the sign-in subsystem. No account may bear
// one, so that a row of the log is never taken for another actor's.
var reservedAccountNames = map[string]bool{
	"system":         true,
	"cli":            true,
	"bootstrap-cli":  true,
	"oidc_subsystem": true,
}

// checkAccountName refuses a reserved user name, whatever its case.
func checkAccountName(username string) error {
	n := strings.ToLower(strings.TrimSpace(username))
	if reservedAccountNames[n] || strings.HasPrefix(n, "cli-claim:") {
		return ErrReservedAccountName
	}
	return nil
}

// maxEmailLen is the longest address accepted for an account (RFC 5321 §4.5.3.1.3).
const maxEmailLen = 254

// ParseAccountEmail returns the normalised form (see repository.NormalizeEmail) of a bare e-mail
// address: one address, with no display name, no comment, no white space or control character.
func ParseAccountEmail(raw string) (string, error) {
	email := repository.NormalizeEmail(raw)
	if email == "" || len(email) > maxEmailLen || !repository.IsASCII(email) {
		// Non-ASCII addresses are refused: two different addresses must never be taken for one
		// (see repository.NormalizeEmail).
		return "", ErrInvalidEmail
	}
	// An address typed for an account follows the rule of every declared address. An account
	// that is already stored keeps its address whatever it is: this function is not called to
	// read one, and the mail sent to it uses the looser rule of model.NormalizeMailbox.
	if _, err := model.NormalizeDeclaredMailbox(email); err != nil {
		return "", ErrInvalidEmail
	}
	return email, nil
}

// parseRole returns the canonical role for a role name compared without case; an unknown role is refused.
func parseRole(role string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case model.RoleAdmin:
		return model.RoleAdmin, nil
	case model.RoleOperator:
		return model.RoleOperator, nil
	case model.RoleDeclarant:
		return model.RoleDeclarant, nil
	default:
		return "", ErrInvalidRole
	}
}

// normalizeProviders trims, lower-cases and de-duplicates provider identifiers. An empty result
// means "no restriction" (every enabled provider is allowed).
func normalizeProviders(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func isAdminRole(role string) bool {
	return strings.EqualFold(strings.TrimSpace(role), model.RoleAdmin)
}

// AccountService handles user account management, lifecycle, and access rules.
type AccountService struct {
	repo repository.Repository
	// wording is what the invitation e-mail says (language, organisation name,
	// demonstrator wording, public URL of the sign-in link).
	wording notify.Wording
	// directSignIn is set in development mode (mock sign-in): an account signs in by its user
	// name, without a linked identity, so a reactivated account is active again.
	directSignIn bool
}

// NewAccountService creates a new AccountService.
func NewAccountService(repo repository.Repository) *AccountService {
	return &AccountService{repo: repo, wording: notify.DefaultWording()}
}

// WithWording sets the wording of the invitation e-mails: the one of the notifier of
// the deployment (notify.SMTPNotifier.Wording), so that an invitation is in the same
// language, under the same name and with the same wording as the other messages.
func (s *AccountService) WithWording(w notify.Wording) *AccountService {
	s.wording = w
	return s
}

// WithDirectSignIn tells the service that accounts sign in without an identity provider (mock
// sign-in): a reactivated account that was active when it was disabled goes back to "active" even
// if it never signed in before, since the invited state would lock it out. An account that was
// invited stays invited.
func (s *AccountService) WithDirectSignIn(direct bool) *AccountService {
	s.directSignIn = direct
	return s
}

// commit writes an account change and its audit row as one step: when the audit row cannot be
// written the change fails (with PostgreSQL it is rolled back), so that no account change goes
// without a trace. The detail of the failure is logged by repository.RecordAudit.
func (s *AccountService) commit(ctx context.Context, write func(tx repository.Repository) error, entry *model.AuditEntry) error {
	if entry.IP == "" {
		entry.IP = ClientAddressFromContext(ctx)
	}
	return s.repo.WithTx(ctx, func(tx repository.Repository) error {
		if err := write(tx); err != nil {
			return err
		}
		if err := repository.RecordAudit(tx, entry); err != nil {
			return ErrAuditUnavailable
		}
		return nil
	})
}

// protectLastAdmin maps the refusal of the storage to the error of this package.
func protectLastAdmin(err error) error {
	if errors.Is(err, repository.ErrLastActiveAdmin) {
		return ErrLastAdminProtection
	}
	return err
}

// stored reads the account again inside the transaction (with PostgreSQL the row is locked until
// the transaction ends), so that every check and every change of an administration action is made
// on the stored row and never on a copy read before another action committed.
func stored(tx repository.Repository, id string) (*model.User, error) {
	u, err := tx.GetUser(id)
	if err != nil || u == nil {
		return nil, ErrUserNotFound
	}
	return u, nil
}

// BootstrapAdmin creates or resets the initial administrator account. The account is always in
// the invited state (with or without a provider), whatever its state was: it signs in with an
// identity of an allowed provider, which is linked at that first sign-in. An account that
// already exists loses its linked identities, its sessions and its API keys.
//
// An existing account that is not an administrator is refused: the command would turn it into
// one. BootstrapAdminPromoting does it when the operator confirms the promotion.
func (s *AccountService) BootstrapAdmin(ctx context.Context, email, username, displayName string, providers ...string) (*model.User, error) {
	return s.BootstrapAdminPromoting(ctx, false, email, username, displayName, providers...)
}

// ErrPromotionNotConfirmed is returned when the bootstrap would turn an existing account that is
// not an administrator into one without the explicit confirmation.
var ErrPromotionNotConfirmed = errors.New("the account already exists with another role: confirm that it becomes an administrator (--promote-existing)")

// BootstrapAdminPromoting is BootstrapAdmin; promote confirms that an existing account that is
// not an administrator becomes one. The previous role is recorded in the audit row.
func (s *AccountService) BootstrapAdminPromoting(ctx context.Context, promote bool, email, username, displayName string, providers ...string) (*model.User, error) {
	email = repository.NormalizeEmail(email)
	username = strings.TrimSpace(username)
	if username == "" && email != "" {
		parts := strings.Split(email, "@")
		username = parts[0]
	}
	if email == "" || username == "" {
		return nil, errors.New("email and username are required to bootstrap the administrator")
	}
	if err := checkAccountName(username); err != nil {
		return nil, err
	}
	if _, err := ParseAccountEmail(email); err != nil {
		return nil, err
	}

	if displayName == "" {
		displayName = "Initial administrator"
	}

	// The account is always created or reset as invited: an identity is linked at the first
	// sign-in, and only to an invited account.
	allowedProviders := []string{"keycloak", "entraid", "google"}
	status := model.UserStatusInvited
	if len(providers) > 0 && strings.TrimSpace(providers[0]) != "" {
		allowedProviders = []string{strings.ToLower(strings.TrimSpace(providers[0]))}
	}

	// Check if user already exists
	existing, err := s.repo.GetUser(username)
	if err != nil || existing == nil {
		existing, _ = s.repo.GetUserByEmail(email)
	}
	now := time.Now().UTC()
	if existing != nil {
		previousRole := existing.Role
		if previousRole != model.RoleAdmin && !promote {
			return nil, fmt.Errorf("%w (current role: %s)", ErrPromotionNotConfirmed, previousRole)
		}
		existing.Role = model.RoleAdmin
		existing.Status = status
		existing.Email = email
		existing.DisplayName = displayName
		existing.AllowedProviders = allowedProviders
		existing.UpdatedAt = now
		// The reset account loses what it signed in with: linked identities, sessions and keys.
		linked := map[string]bool{}
		for _, ident := range existing.Identities {
			linked[strings.ToLower(ident.Provider)] = true
		}
		for _, p := range knownProviders {
			linked[p] = true
		}
		err := s.commit(ctx, func(tx repository.Repository) error {
			if err := tx.SaveUser(existing); err != nil {
				return fmt.Errorf("updating bootstrap admin: %w", err)
			}
			for p := range linked {
				if err := tx.UnlinkIdentity(existing.ID, p); err != nil {
					return fmt.Errorf("unlinking the %s identity: %w", p, err)
				}
			}
			return revokeAccountCredentials(tx, existing, now)
		}, &model.AuditEntry{
			Timestamp:  now,
			Actor:      "bootstrap-cli",
			Role:       model.RoleAdmin,
			Action:     "ADMIN_BOOTSTRAP_UPDATE",
			TargetType: "account",
			TargetID:   existing.ID,
			Result:     "SUCCESS",
			Details: map[string]string{
				"username":      username,
				"email":         email,
				"previous_role": string(previousRole),
			},
		})
		if err != nil {
			return nil, err
		}
		return existing, nil
	}

	adminUser := &model.User{
		ID:               fmt.Sprintf("usr-admin-%d", now.UnixNano()),
		Username:         username,
		Email:            email,
		DisplayName:      displayName,
		Role:             model.RoleAdmin,
		Status:           status,
		AllowedProviders: allowedProviders,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	err = s.commit(ctx, func(tx repository.Repository) error {
		if err := tx.SaveUser(adminUser); err != nil {
			return fmt.Errorf("creating bootstrap admin: %w", err)
		}
		return nil
	}, &model.AuditEntry{
		Timestamp:  now,
		Actor:      "bootstrap-cli",
		Role:       model.RoleAdmin,
		Action:     "ADMIN_BOOTSTRAP_CREATE",
		TargetType: "account",
		TargetID:   adminUser.ID,
		Result:     "SUCCESS",
		Details: map[string]string{
			"username": username,
			"email":    email,
		},
	})
	if err != nil {
		return nil, err
	}
	return adminUser, nil
}

// InviteAccount creates a new account in INVITED state and queues an invitation notification.
// An address that an account already holds is refused with ErrUserAlreadyExists: inviting an
// account again is a separate, explicit operation (ReinviteAccount), because it removes what the
// account signs in with.
func (s *AccountService) InviteAccount(ctx context.Context, actor *model.User, email, role string, wrpIDs []string, allowedProviders []string) (*model.User, error) {
	email, err := ParseAccountEmail(email)
	if err != nil {
		return nil, err
	}
	userRole, err := parseRole(role)
	if err != nil {
		return nil, err
	}
	allowedProviders = normalizeProviders(allowedProviders)

	if existing, _ := s.repo.GetUserByEmail(email); existing != nil {
		return nil, ErrUserAlreadyExists
	}

	username := strings.Split(email, "@")[0]
	if err := checkAccountName(username); err != nil {
		return nil, err
	}
	if existing, _ := s.repo.GetUser(username); existing != nil {
		username = fmt.Sprintf("%s-%d", username, time.Now().Unix()%10000)
	}

	now := time.Now().UTC()
	newUser := &model.User{
		ID:               fmt.Sprintf("usr-%d", now.UnixNano()),
		Username:         username,
		Email:            email,
		DisplayName:      username,
		Role:             userRole,
		Status:           model.UserStatusInvited,
		WRPIdentifiers:   wrpIDs,
		AllowedProviders: allowedProviders,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	err = s.commit(ctx, func(tx repository.Repository) error {
		if existing, _ := tx.GetUserByEmail(email); existing != nil {
			return ErrUserAlreadyExists
		}
		if err := tx.SaveUser(newUser); err != nil {
			if errors.Is(err, repository.ErrConflict) {
				return ErrUserAlreadyExists
			}
			return fmt.Errorf("saving invited user: %w", err)
		}
		// Invitation message in the outbox (no token in the link, neutral branding)
		return tx.SaveOutbox(notify.InvitationMessage(s.wording, "inv-"+newUser.ID, email, userRole, now))
	}, &model.AuditEntry{
		Timestamp:      now,
		Actor:          actor.Username,
		ActorAccountID: actor.ID,
		Role:           actor.Role,
		Action:         "ACCOUNT_INVITE",
		TargetType:     "account",
		TargetID:       newUser.ID,
		Result:         "SUCCESS",
		Details: map[string]string{
			"email": email,
			"role":  userRole,
		},
	})
	if err != nil {
		return nil, err
	}
	return newUser, nil
}

// ReinviteAccount puts an existing account back in the INVITED state: its linked identities,
// sessions and API keys are removed and a new invitation is queued, while its role, linked WRPs
// and allowed providers are kept. This is how an account that must sign in with another identity
// gets one (a new identity is linked only to an invited account). An administrator cannot
// re-invite their own account, and a disabled account is not invited again: it is reactivated
// first (ReactivateAccount), because an invitation must not enable it.
func (s *AccountService) ReinviteAccount(ctx context.Context, actor *model.User, targetUserID string) (*model.User, error) {
	target, err := s.repo.GetUser(targetUserID)
	if err != nil || target == nil {
		return nil, ErrUserNotFound
	}
	if actor != nil && (actor.ID == target.ID || (actor.ID == "" && actor.Username == target.Username)) {
		return nil, ErrSelfReinvite
	}

	now := time.Now().UTC()
	var prevRole, prevStatus string
	entry := &model.AuditEntry{
		Timestamp:      now,
		Actor:          actor.Username,
		ActorAccountID: actor.ID,
		Role:           actor.Role,
		Action:         "ACCOUNT_REINVITE",
		TargetType:     "account",
		TargetID:       target.ID,
		Result:         "SUCCESS",
	}
	err = s.commit(ctx, func(tx repository.Repository) error {
		// The checks and the change are made on the stored row, inside the transaction.
		target, err = stored(tx, target.ID)
		if err != nil {
			return err
		}
		if target.EffectiveStatus() == model.UserStatusDisabled {
			return ErrReinviteDisabled
		}
		providers := normalizeProviders(target.AllowedProviders)

		// Every identity the account may hold is unlinked, whichever provider it came from.
		linked := map[string]bool{}
		for _, ident := range target.Identities {
			linked[strings.ToLower(ident.Provider)] = true
		}
		for _, p := range providers {
			linked[p] = true
		}
		for _, p := range knownProviders {
			linked[p] = true
		}

		prevRole, prevStatus = target.Role, target.Status
		target.Status = model.UserStatusInvited
		// The identities are gone: the account has not signed in with the new one. Keeping the
		// time of the old sign-in would make a later reactivation (see neverActivated) take it
		// for an account that has signed in.
		target.LastLoginAt = nil
		// The row also keeps a copy of the account as it was read: the identities that are about
		// to be unlinked must not stay in it.
		target.Identities = nil
		target.AllowedProviders = providers
		target.UpdatedAt = now
		entry.Details = map[string]string{
			"email":       target.Email,
			"prev_role":   prevRole,
			"new_role":    target.Role,
			"prev_status": prevStatus,
		}
		if err := tx.SaveUserProtectingLastAdmin(target); err != nil {
			return protectLastAdmin(err)
		}
		for p := range linked {
			if err := tx.UnlinkIdentity(target.ID, p); err != nil {
				return fmt.Errorf("unlinking the %s identity: %w", p, err)
			}
		}
		if err := revokeAccountCredentials(tx, target, now); err != nil {
			return err
		}
		return tx.SaveOutbox(notify.InvitationMessage(s.wording, fmt.Sprintf("inv-%s-%d", target.ID, now.UnixNano()), target.Email, target.Role, now))
	}, entry)
	if err != nil {
		return nil, err
	}
	return target, nil
}

// knownProviders are the identity providers the registrar supports.
var knownProviders = []string{"entraid", "keycloak", "google"}

// IsKnownProvider reports whether id is one of the identity providers that the registrar supports.
func IsKnownProvider(id string) bool {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range knownProviders {
		if p == id {
			return true
		}
	}
	return false
}

// revokeAccountCredentials ends every session of the account and revokes its API keys.
func revokeAccountCredentials(repo repository.Repository, target *model.User, at time.Time) error {
	for _, id := range []string{target.ID, target.Username} {
		if id == "" {
			continue
		}
		if err := repo.DeleteUserSessions(id); err != nil {
			return fmt.Errorf("ending the sessions of the account: %w", err)
		}
	}
	seen := map[string]bool{}
	for _, owner := range []string{target.ID, target.Username} {
		if owner == "" {
			continue
		}
		keys, err := repo.ListAPIKeys(owner)
		if err != nil {
			return fmt.Errorf("listing the API keys of the account: %w", err)
		}
		for _, k := range keys {
			if k.RevokedAt != nil || seen[k.ID] {
				continue
			}
			seen[k.ID] = true
			if err := repo.RevokeAPIKey(k.ID, at); err != nil {
				return fmt.Errorf("revoking API key %s: %w", k.ID, err)
			}
		}
	}
	return nil
}

// UpdateAccount updates account role, linked WRPs, and allowed OIDC providers with safety guards.
func (s *AccountService) UpdateAccount(ctx context.Context, actor *model.User, targetUserID, newRole string, wrpIDs []string, allowedProviders []string) (*model.User, error) {
	if _, err := s.repo.GetUser(targetUserID); err != nil {
		return nil, ErrUserNotFound
	}
	targetRole, err := parseRole(newRole)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var target *model.User
	entry := &model.AuditEntry{
		Timestamp:      now,
		Actor:          actor.Username,
		ActorAccountID: actor.ID,
		Role:           actor.Role,
		Action:         "ACCOUNT_UPDATE",
		TargetType:     "account",
		TargetID:       targetUserID,
		Result:         "SUCCESS",
	}
	// Safety Guard 2 (atomic in the storage): the last active administrator keeps the role.
	err = s.commit(ctx, func(tx repository.Repository) error {
		target, err = stored(tx, targetUserID)
		if err != nil {
			return err
		}
		// Safety Guard 1: An admin cannot modify their own role
		if actor.ID == target.ID && !strings.EqualFold(target.Role, targetRole) {
			return ErrSelfRoleChangeForbidden
		}
		entry.TargetID = target.ID
		entry.Details = map[string]string{"prev_role": target.Role, "new_role": targetRole}
		target.Role = targetRole
		target.WRPIdentifiers = wrpIDs
		target.AllowedProviders = normalizeProviders(allowedProviders)
		target.UpdatedAt = now
		if err := tx.SaveUserProtectingLastAdmin(target); err != nil {
			return protectLastAdmin(fmt.Errorf("updating user: %w", err))
		}
		return nil
	}, entry)
	if err != nil {
		return nil, err
	}
	return target, nil
}

// DeactivateAccount deactivates an account and immediately invalidates its sessions and API keys.
func (s *AccountService) DeactivateAccount(ctx context.Context, actor *model.User, targetUserID string) (*model.User, error) {
	if _, err := s.repo.GetUser(targetUserID); err != nil {
		return nil, ErrUserNotFound
	}

	now := time.Now().UTC()
	var target *model.User
	entry := &model.AuditEntry{
		Timestamp:      now,
		Actor:          actor.Username,
		ActorAccountID: actor.ID,
		Role:           actor.Role,
		Action:         "ACCOUNT_DEACTIVATE",
		TargetType:     "account",
		TargetID:       targetUserID,
		Result:         "SUCCESS",
	}
	// The last active administrator cannot be disabled (checked atomically in the storage). The
	// sessions and the API keys go with the account: a key must not work again if the account is
	// reactivated later.
	err := s.commit(ctx, func(tx repository.Repository) error {
		var err error
		target, err = stored(tx, targetUserID)
		if err != nil {
			return err
		}
		if target.EffectiveStatus() == model.UserStatusDisabled {
			return ErrAccountAlreadyDisabled
		}
		entry.TargetID = target.ID
		entry.Details = map[string]string{
			"username":    target.Username,
			"role":        target.Role,
			"prev_status": target.EffectiveStatus(),
		}
		target.Status = model.UserStatusDisabled
		target.UpdatedAt = now
		if err := tx.SaveUserProtectingLastAdmin(target); err != nil {
			return protectLastAdmin(fmt.Errorf("deactivating user: %w", err))
		}
		return revokeAccountCredentials(tx, target, now)
	}, entry)
	if err != nil {
		return nil, err
	}
	return target, nil
}

// neverActivated reports whether an account has never been used to sign in: it has no linked
// identity and no sign-in. It is decided from the account itself, which a deactivation or a
// reactivation cannot change, and not from the audit log.
func neverActivated(target *model.User) bool {
	return len(target.Identities) == 0 && target.LastLoginAt == nil
}

// wasActiveBeforeDeactivation reads the audit row of the last deactivation of the account: it
// reports whether the account was active then. An account with no such row is not taken for active.
func wasActiveBeforeDeactivation(tx repository.Repository, id string) bool {
	rows, err := tx.ListAudit(repository.AuditFilter{Action: "ACCOUNT_DEACTIVATE", TargetType: "account", TargetID: id, Limit: 50})
	if err != nil {
		return false
	}
	var last *model.AuditEntry
	for _, e := range rows {
		if last == nil || e.Timestamp.After(last.Timestamp) {
			last = e
		}
	}
	return last != nil && last.Details["prev_status"] == model.UserStatusActive
}

// ReactivateAccount reactivates a disabled account; any other account is refused with
// ErrAccountNotDisabled. An account that was never
// activated (no linked identity, no sign-in) goes back to the invited state instead: as
// "active" it could not sign in, because a new identity is linked only to an invited account,
// and it would count as an active administrator for the last-administrator rule.
func (s *AccountService) ReactivateAccount(ctx context.Context, actor *model.User, targetUserID string) (*model.User, error) {
	if _, err := s.repo.GetUser(targetUserID); err != nil {
		return nil, ErrUserNotFound
	}

	now := time.Now().UTC()
	var target *model.User
	entry := &model.AuditEntry{
		Timestamp:      now,
		Actor:          actor.Username,
		ActorAccountID: actor.ID,
		Role:           actor.Role,
		Action:         "ACCOUNT_REACTIVATE",
		TargetType:     "account",
		TargetID:       targetUserID,
		Result:         "SUCCESS",
	}
	err := s.commit(ctx, func(tx repository.Repository) error {
		var err error
		target, err = stored(tx, targetUserID)
		if err != nil {
			return err
		}
		if target.EffectiveStatus() != model.UserStatusDisabled {
			return ErrAccountNotDisabled
		}
		prevStatus := target.Status
		target.Status = model.UserStatusActive
		if neverActivated(target) && !(s.directSignIn && wasActiveBeforeDeactivation(tx, target.ID)) {
			// An account that never signed in goes back to the invited state, also when it was
			// invited when it was disabled: reactivating does not turn an invitation into an
			// active account. Only in development mode (sign-in by user name), an account that
			// was active before it was disabled is active again.
			target.Status = model.UserStatusInvited
		}
		target.UpdatedAt = now
		entry.TargetID = target.ID
		entry.Details = map[string]string{
			"username":    target.Username,
			"role":        target.Role,
			"prev_status": prevStatus,
			"new_status":  target.Status,
		}
		if err := tx.SaveUserProtectingLastAdmin(target); err != nil {
			return protectLastAdmin(fmt.Errorf("reactivating user: %w", err))
		}
		return nil
	}, entry)
	if err != nil {
		return nil, err
	}
	return target, nil
}

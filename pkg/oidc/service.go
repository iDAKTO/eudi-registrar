// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Service orchestrates multi-provider OIDC authentication, account reconciliation, and session lifecycle.
type Service struct {
	repo       repository.Repository
	cfg        *config.Config
	providers  map[string]*Provider
	httpClient *http.Client
	flowKey    []byte // HMAC key of the flow cookie, derived from the key-encryption key

	// usedStates remembers the sign-in states already seen at the callback, so that a flow
	// cookie replayed within its lifetime does not count as a known sign-in.
	usedStates *stateCache
	// anonymousLog bounds the application log lines of the callbacks that carry no valid sign-in
	// state; stateLog bounds, for each class of event, those of the callbacks that failed after a
	// valid state was presented (token exchange, ID token, mix-up, unknown identity). The two
	// budgets are separate: requests anyone can send never use up the lines of the events that
	// matter. refusals and refusalSummary bound the audit rows of refused sign-ins (see
	// refusals.go).
	anonymousLog *rateGate
	stateLog     *actionGates
	// lastSessionPurge is the time of the last purge of expired sessions (see purgeSessions).
	purgeMu          sync.Mutex
	lastSessionPurge time.Time
	refusals         *refusalLimiter
	refusalSummary   *refusalSummary
}

const (
	defaultTargetURL = "/declarant"
	flowCookieMaxAge = 10 * time.Minute
	flowKeyLabel     = "eudi-registrar/oidc-flow-cookie/v1"
	// sessionTouchInterval bounds the writes that refresh a session's last activity time.
	sessionTouchInterval = time.Minute
	maxLoggedValueLen    = 200
	// maxUsedStates caps the memory of the replay cache of sign-in states.
	maxUsedStates = 10000
	// Bound, per minute, of the log lines that a callback without a valid sign-in state can cause,
	// and, per minute and class of event, of those after a valid state was presented.
	maxAnonymousLogPerMinute = 30
	maxStateLogPerMinute     = 30
)

// NewService instantiates an OIDC Service.
func NewService(repo repository.Repository, cfg *config.Config, httpClient *http.Client) *Service {
	httpClient = noRedirectClient(httpClient)
	s := &Service{
		repo:         repo,
		cfg:          cfg,
		providers:    make(map[string]*Provider),
		httpClient:   httpClient,
		usedStates:   newStateCache(maxUsedStates, flowCookieMaxAge+time.Minute),
		anonymousLog: newRateGate(time.Minute, maxAnonymousLogPerMinute),
		stateLog:     newActionGates(time.Minute, maxStateLogPerMinute),
		refusals:     newRefusalLimiter(refusalKeyWindow, maxRefusalKeys),
	}
	s.refusalSummary = newRefusalSummary(refusalSummaryWindow, func(start, end time.Time, report refusalReport) {
		if err := s.auditEvent(&http.Request{}, "OIDC_SIGNIN_REFUSED_SUMMARY", "all", "DENIED", summaryDetails(start, end, report)); err != nil {
			log.Printf("oidc: the summary of refused sign-ins (%s to %s) could not be written to the audit log: %v; counts: %v",
				start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339), err, report.counts)
		}
	})

	if secret := cfg.Security.KEKSecret; secret != "" {
		s.flowKey = auth.DeriveKey(secret, flowKeyLabel)
	} else {
		// No secret configured: random per-process key (flows in progress do not survive a restart).
		s.flowKey, _ = generateRandomBytes(32)
	}

	for id, pcfg := range cfg.OIDC.Providers {
		s.providers[id] = NewProvider(id, pcfg, httpClient)
	}

	return s
}

// GetProvider retrieves a configured provider by ID.
func (s *Service) GetProvider(id string) *Provider {
	return s.providers[id]
}

// HandleLogin initiates the OIDC Authorization Code Flow with PKCE.
func (s *Service) HandleLogin(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	if providerID == "" {
		providerID = extractProviderFromPath(r.URL.Path, "login")
	}

	p := s.GetProvider(providerID)
	if p == nil || !p.Config().Enabled {
		http.Error(w, fmt.Sprintf("Unsupported or inactive OIDC identity provider: %s", providerID), http.StatusBadRequest)
		return
	}

	stateBytes, err := generateRandomBytes(24)
	if err != nil {
		http.Error(w, "Error generating cryptographic state", http.StatusInternalServerError)
		return
	}
	state := hex.EncodeToString(stateBytes)

	nonceBytes, err := generateRandomBytes(24)
	if err != nil {
		http.Error(w, "Error generating cryptographic nonce", http.StatusInternalServerError)
		return
	}
	nonce := hex.EncodeToString(nonceBytes)

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		http.Error(w, "Error generating PKCE", http.StatusInternalServerError)
		return
	}

	targetURL := r.URL.Query().Get("target")
	if targetURL != "" {
		targetURL = sanitizeTarget(targetURL)
	}

	flow := FlowState{
		ProviderID:   providerID,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		TargetURL:    targetURL,
		CreatedAt:    time.Now().UTC(),
	}

	flowValue, err := s.encodeFlowCookie(flow)
	if err != nil {
		http.Error(w, "Flow serialisation error", http.StatusInternalServerError)
		return
	}

	isSecure := strings.HasPrefix(s.cfg.Server.PublicURL, "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     flowCookieName(providerID, isSecure),
		Value:    flowValue,
		Path:     flowCookiePath(isSecure),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600, // 10 minutes
	})

	authURL, err := p.BuildAuthURL(r.Context(), state, nonce, challenge)
	if err != nil {
		log.Printf("oidc: building the redirect to provider %s failed: %v", sanitizeForLog(providerID), err)
		http.Error(w, "Error building the OIDC redirect.", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, authURL, http.StatusFound)
}

// flowCookieName is the name of the sign-in flow cookie of a provider. Over HTTPS it carries the
// "__Host-" prefix, which makes the browser refuse a cookie of that name that is not Secure, that
// has a Domain or a Path other than "/" (a sibling sub-domain cannot plant it).
func flowCookieName(providerID string, secure bool) string {
	if secure {
		return "__Host-" + FlowCookiePrefix + providerID
	}
	return FlowCookiePrefix + providerID
}

// flowCookiePath is the path of the flow cookie: "/" is required by the "__Host-" prefix.
func flowCookiePath(secure bool) string {
	if secure {
		return "/"
	}
	return "/oidc/"
}

// HandleCallback processes the authorization response from the IdP.
//
// Anyone can call this route, and anyone can obtain a genuine flow cookie by starting a sign-in,
// so a valid state is no sign of a real user. A failure before an identity is established is
// therefore never written to the audit log (which is append-only): it goes to the application log,
// at a bounded rate. The audit log keeps the events tied to an account (see reconcileUser).
func (s *Service) HandleCallback(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	if providerID == "" {
		providerID = extractProviderFromPath(r.URL.Path, "callback")
	}

	p := s.GetProvider(providerID)
	if p == nil || !p.Config().Enabled {
		// The provider name is chosen by the caller: the refusal is counted, not logged.
		s.refusalSummary.add("OIDC_UNKNOWN_PROVIDER", "", time.Now())
		http.Error(w, fmt.Sprintf("Unknown OIDC provider: %s", sanitizeForLog(providerID)), http.StatusBadRequest)
		return
	}

	query := r.URL.Query()
	isSecure := strings.HasPrefix(s.cfg.Server.PublicURL, "https://")
	flowName := flowCookieName(providerID, isSecure)

	// The flow cookie is read once; whatever happens next, it is not usable again.
	flowCookie, cookieErr := r.Cookie(flowName)
	hasFlowCookie := cookieErr == nil && flowCookie.Value != ""
	if hasFlowCookie {
		http.SetCookie(w, &http.Cookie{
			Name:     flowName,
			Value:    "",
			Path:     flowCookiePath(isSecure),
			HttpOnly: true,
			Secure:   isSecure,
			MaxAge:   -1,
		})
	}

	// A sign-in state is "known" when the flow cookie is genuine, fresh, of this provider, equal
	// to the state parameter and not seen before. This decides whether the callback goes on, not
	// whether its failure is audited.
	var flow *FlowState
	flowReason := "missing flow cookie"
	if hasFlowCookie {
		flow, flowReason = s.checkFlow(flowCookie.Value, providerID, query.Get("state"))
	}
	known := flow != nil && s.usedStates.firstUse(flow.State, time.Now())

	// 1. Anti-Mix-Up Check (RFC 9207 §2.3)
	// If the provider returned the 'iss' parameter in the query, it MUST strictly match the configured issuer.
	queryIss := query.Get("iss")
	if queryIss != "" {
		normQueryIss := strings.TrimRight(queryIss, "/")
		normExpectedIss := strings.TrimRight(p.Config().Issuer, "/")
		if normQueryIss != normExpectedIss {
			s.failureEvent(r, known, "OIDC_MIXUP_ATTACK_DETECTED", providerID, map[string]string{
				"expected_iss": normExpectedIss,
				"received_iss": sanitizeForLog(normQueryIss),
			})
			http.Error(w, "Anti mix-up security check failed (RFC 9207)", http.StatusBadRequest)
			return
		}
	}

	// Check for authorization error
	if errParam := query.Get("error"); errParam != "" {
		s.failureEvent(r, known, "OIDC_AUTH_ERROR_RETURNED", providerID, map[string]string{
			"error":             sanitizeForLog(errParam),
			"error_description": sanitizeForLog(query.Get("error_description")),
		})
		http.Error(w, "Authentication refused by the provider.", http.StatusUnauthorized)
		return
	}

	// 2. Validate the transient flow cookie and the state (CSRF protection of the callback)
	if !hasFlowCookie {
		s.failureEvent(r, false, "OIDC_CALLBACK_WITHOUT_FLOW", providerID, nil)
		http.Error(w, "Authentication session expired or invalid. Please start again.", http.StatusBadRequest)
		return
	}
	if flow == nil {
		s.failureEvent(r, false, "OIDC_FLOW_REJECTED", providerID, map[string]string{"reason": flowReason})
		if flowReason == "flow expired" {
			http.Error(w, "Authentication session expired or invalid. Please start again.", http.StatusBadRequest)
		} else if flowReason == "state mismatch" {
			http.Error(w, "state parameter check failed (CSRF)", http.StatusBadRequest)
		} else {
			http.Error(w, "Invalid flow token", http.StatusBadRequest)
		}
		return
	}
	if !known {
		// The same state again: the flow was already used.
		s.failureEvent(r, false, "OIDC_FLOW_REPLAYED", providerID, nil)
		http.Error(w, "Authentication session expired or invalid. Please start again.", http.StatusBadRequest)
		return
	}

	// 3. Token exchange with PKCE code_verifier
	code := query.Get("code")
	if code == "" {
		s.failureEvent(r, true, "OIDC_CODE_MISSING", providerID, nil)
		http.Error(w, "Missing authorisation code", http.StatusBadRequest)
		return
	}

	tokResp, err := p.ExchangeCode(r.Context(), code, flow.CodeVerifier)
	if err != nil {
		s.failureEvent(r, true, "OIDC_TOKEN_EXCHANGE_FAILED", providerID, map[string]string{
			"error": sanitizeForLog(err.Error()),
		})
		http.Error(w, "Authentication failed: the provider rejected the request.", http.StatusUnauthorized)
		return
	}

	// 4. Strict ID Token validation (OIDC Core 1.0 §3.1.3.7)
	claims, err := p.VerifyIDToken(r.Context(), tokResp.IDToken, flow.Nonce)
	if err != nil {
		s.failureEvent(r, true, "OIDC_ID_TOKEN_REJECTED", providerID, map[string]string{
			"error": sanitizeForLog(err.Error()),
		})
		http.Error(w, "Authentication failed: the identity token was rejected.", http.StatusForbidden)
		return
	}

	// 5. Account reconciliation and enrollment rules
	user, err := s.reconcileUser(r, providerID, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// 6. Establish server-side session in database
	sessionIDBytes, err := generateRandomBytes(32)
	if err != nil {
		http.Error(w, "Session generation error", http.StatusInternalServerError)
		return
	}
	sessionID := hex.EncodeToString(sessionIDBytes)

	ttlMinutes := s.cfg.Session.TTL
	if ttlMinutes <= 0 {
		ttlMinutes = 480 // 8h default
	}
	expiresAt := time.Now().UTC().Add(time.Duration(ttlMinutes) * time.Minute)

	dbSession := &model.Session{
		ID:             sessionID,
		UserID:         user.ID,
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      expiresAt,
		LastActivityAt: time.Now().UTC(),
		IP:             getClientIP(r),
		UserAgent:      sanitizeUserAgent(r.UserAgent()),
	}

	if err := s.repo.SaveSession(dbSession); err != nil {
		log.Printf("oidc: saving the session failed: %v", err)
		http.Error(w, "Error saving the session.", http.StatusInternalServerError)
		return
	}

	// A sign-in leaves a trace or does not happen.
	if err := s.auditEvent(r, "USER_LOGIN_SUCCESS", providerID, "SUCCESS", map[string]string{
		"account_id": user.ID,
		"username":   user.Username,
		"role":       user.Role,
		"sub":        claims.Subject,
	}); err != nil {
		_ = s.repo.DeleteSession(sessionID)
		http.Error(w, "Sign-in unavailable: the audit log cannot be written.", http.StatusInternalServerError)
		return
	}

	// The session this browser held before is ended: a sign-in replaces it, so that a copy of the
	// old cookie stops working.
	if old, err := r.Cookie(SessionCookieName); err == nil && old.Value != "" && old.Value != sessionID {
		if err := s.repo.DeleteSession(old.Value); err != nil {
			log.Printf("oidc: ending the previous session failed: %v", err)
		}
	}

	// Set session cookie
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   ttlMinutes * 60,
	})

	targetURL := sanitizeTarget(flow.TargetURL)
	if targetURL == defaultTargetURL && flow.TargetURL != defaultTargetURL {
		// No page was asked for (or the one asked for was refused): the portal of the role.
		targetURL = model.PortalPath(user.Role)
	}
	http.Redirect(w, r, targetURL, http.StatusSeeOther)
}

// checkFlow verifies a flow cookie against the provider and the state parameter. It returns the
// flow, or nil and the reason the cookie is not a valid sign-in state.
func (s *Service) checkFlow(cookieValue, providerID, queryState string) (*FlowState, string) {
	flow, err := s.decodeFlowCookie(cookieValue)
	if err != nil {
		return nil, err.Error()
	}
	if flow.ProviderID != providerID {
		return nil, "provider mismatch"
	}
	if age := time.Since(flow.CreatedAt); age < -time.Minute || age > flowCookieMaxAge {
		return nil, "flow expired"
	}
	if queryState == "" || !hmac.Equal([]byte(queryState), []byte(flow.State)) {
		return nil, "state mismatch"
	}
	return flow, ""
}

// reconcileUser handles the core identity link and enrollment security policies.
//
// A refusal is audited only within the bounds of refusals.go: an identity with no account is
// logged and counted, an account that exists gets at most one row per reason and window.
func (s *Service) reconcileUser(r *http.Request, providerID string, claims *IDTokenClaims) (*model.User, error) {
	// A. Check if identity (provider, iss, sub) already exists
	existingUser, err := s.repo.GetUserByIdentity(providerID, claims.Issuer, claims.Subject)
	if err == nil && existingUser != nil {
		if existingUser.Status == model.UserStatusDisabled {
			s.refusedAccount(r, "LOGIN_DISABLED_ACCOUNT_REJECTED", providerID, existingUser.ID, map[string]string{
				"account_id": existingUser.ID,
				"username":   existingUser.Username,
				"sub":        claims.Subject,
			})
			return nil, fmt.Errorf("access denied: account %s is disabled", existingUser.Username)
		}
		// A linked identity is accepted only through a provider the account allows.
		if len(existingUser.AllowedProviders) > 0 && !containsString(existingUser.AllowedProviders, providerID) {
			s.refusedAccount(r, "LOGIN_UNAUTHORIZED_PROVIDER_REJECTED", providerID, existingUser.ID, map[string]string{
				"account_id": existingUser.ID,
				"allowed":    strings.Join(existingUser.AllowedProviders, ","),
				"sub":        claims.Subject,
			})
			return nil, fmt.Errorf("access denied: provider %s is not allowed for this account", providerID)
		}
		// Only an active account signs in: one put back to the invited state while a sign-in was
		// in progress has to be invited again.
		if existingUser.EffectiveStatus() != model.UserStatusActive {
			s.refusedAccount(r, "LOGIN_ACCOUNT_NOT_ACTIVE_REJECTED", providerID, existingUser.ID, map[string]string{
				"account_id": existingUser.ID,
				"status":     existingUser.EffectiveStatus(),
				"sub":        claims.Subject,
			})
			return nil, errors.New("access denied: the account is not active")
		}
		return existingUser, nil
	}

	// B. First-time login / Enrollment
	var email string
	if providerID == ProviderEntraID {
		// Same claim as the allowed-domain check (see VerifyIDToken).
		email = claims.EntraAddress()
	} else {
		// Only the e-mail claim, which email_verified covers. preferred_username is chosen by the
		// user at some providers and is not covered by that claim, so it is never an address.
		email = strings.TrimSpace(claims.Email)
	}
	if email == "" {
		s.refusedUnknownIdentity(r, "OIDC_ENROLMENT_MISSING_EMAIL", providerID, map[string]string{
			"sub": claims.Subject,
		})
		return nil, errors.New("access denied: no e-mail address in the identity token")
	}

	// Search matching user in registrar users table (Internal Source of Truth). Addresses with
	// non-ASCII characters are never matched: accounts are invited with ASCII addresses only.
	var user *model.User
	if repository.IsASCII(email) {
		user, err = s.repo.GetUserByEmail(email)
	}
	if user == nil || err != nil {
		// Strict check: No JIT provisioning allowed
		s.refusedUnknownIdentity(r, "UNKNOWN_ACCOUNT_LOGIN_REJECTED", providerID, map[string]string{
			"email": email,
			"sub":   claims.Subject,
		})
		return nil, fmt.Errorf("access denied: no account is registered for the address %s. Please contact an administrator.", sanitizeForLog(email))
	}

	if user.Status == model.UserStatusDisabled {
		s.refusedAccount(r, "LOGIN_DISABLED_ACCOUNT_REJECTED", providerID, user.ID, map[string]string{
			"account_id": user.ID,
			"email":      email,
		})
		return nil, fmt.Errorf("access denied: account %s is disabled", user.Username)
	}

	// Check if this provider is allowed for this user account
	if len(user.AllowedProviders) > 0 && !containsString(user.AllowedProviders, providerID) {
		s.refusedAccount(r, "LOGIN_UNAUTHORIZED_PROVIDER_REJECTED", providerID, user.ID, map[string]string{
			"account_id": user.ID,
			"allowed":    strings.Join(user.AllowedProviders, ","),
			"sub":        claims.Subject,
			"email":      email,
		})
		return nil, fmt.Errorf("access denied: provider %s is not allowed for this account", providerID)
	}

	// Check if the user already has an identity linked for this provider (max 1 per provider)
	for _, ident := range user.Identities {
		if strings.EqualFold(ident.Provider, providerID) {
			s.refusedAccount(r, "DUPLICATE_PROVIDER_LINK_REJECTED", providerID, user.ID, map[string]string{
				"account_id": user.ID,
				"existing":   ident.Sub,
				"new":        claims.Subject,
				"sub":        claims.Subject,
				"email":      email,
			})
			return nil, fmt.Errorf("access denied: the account is already linked to another identity for provider %s", providerID)
		}
	}

	// A new identity is linked only to an account still waiting for its first sign-in.
	if user.Status != model.UserStatusInvited {
		s.refusedAccount(r, "IDENTITY_LINK_NOT_INVITED_REJECTED", providerID, user.ID, map[string]string{
			"account_id": user.ID,
			"status":     string(user.Status),
			"sub":        claims.Subject,
			"email":      email,
		})
		return nil, fmt.Errorf("access denied: no identity of provider %s is linked to this account and it is not in the invited state; ask an administrator to re-invite it", providerID)
	}

	// Link identity. The link, the activation of the account and their audit row are one step:
	// without the audit row nothing is linked.
	identIDBytes, _ := generateRandomBytes(16)
	now := time.Now().UTC()
	identity := &model.UserIdentity{
		ID:                  hex.EncodeToString(identIDBytes),
		UserID:              user.ID,
		Provider:            providerID,
		Iss:                 claims.Issuer,
		Sub:                 claims.Subject,
		EmailAtLink:         email,
		LinkedAt:            now,
		LastAuthenticatedAt: now,
	}

	// The account was invited: it becomes active. Only the status and the sign-in time are
	// written, and only while the account is still invited, so that a role or status changed
	// meanwhile by an administrator is never overwritten by this (older) copy of the account.
	errNoLongerInvited := errors.New("the account is no longer invited")
	err = s.repo.WithTx(r.Context(), func(tx repository.Repository) error {
		activated, err := tx.ActivateInvitedUser(user.ID, now)
		if err != nil {
			return fmt.Errorf("error while activating the account: %w", err)
		}
		if !activated {
			return errNoLongerInvited
		}
		// A session that a sign-in of an earlier holder left for this account (saved while the
		// account was invited again) must not come back to life now that it is active.
		if err := tx.DeleteUserSessions(user.ID); err != nil {
			return fmt.Errorf("error while ending the sessions of the account: %w", err)
		}
		if err := tx.LinkIdentity(identity); err != nil {
			return fmt.Errorf("error while linking the identity: %w", err)
		}
		return repository.RecordAudit(tx, s.newAuditEntry(r, "USER_IDENTITY_LINKED", providerID, "SUCCESS", map[string]string{
			"account_id": user.ID,
			"username":   user.Username,
			"sub":        claims.Subject,
			"email":      email,
		}))
	})
	if err != nil {
		log.Printf("oidc: linking the identity of account %s failed: %v", sanitizeForLog(user.ID), err)
		return nil, errors.New("access denied: the identity could not be linked")
	}

	// The account as stored now (its role and linked organisations may have changed meanwhile).
	fresh, err := s.repo.GetUser(user.ID)
	if err != nil || fresh == nil || fresh.EffectiveStatus() != model.UserStatusActive {
		return nil, errors.New("access denied: the account is not active")
	}
	return fresh, nil
}

// HandleLogout terminates the local session and redirects to IdP end_session_endpoint if supported.
func (s *Service) HandleLogout(w http.ResponseWriter, r *http.Request) {
	// A sign-out is audited only when it ends a session that exists: an anonymous call to this
	// route must not add rows to the audit log.
	var endedSession *model.Session
	sessionCookie, err := r.Cookie(SessionCookieName)
	if err == nil && sessionCookie.Value != "" {
		if sess, err := s.repo.GetSession(sessionCookie.Value); err == nil && sess != nil {
			endedSession = sess
		}
		_ = s.repo.DeleteSession(sessionCookie.Value)
	}

	isSecure := strings.HasPrefix(s.cfg.Server.PublicURL, "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})

	if endedSession != nil {
		s.logSecurityEvent(r, "USER_LOGOUT", "local", "SUCCESS", map[string]string{"account_id": endedSession.UserID})
	}

	// Check if RP-initiated logout is requested for a specific provider
	providerID := r.URL.Query().Get("provider")
	if providerID != "" {
		if p := s.GetProvider(providerID); p != nil {
			if disco, err := p.GetDiscovery(r.Context()); err == nil && disco.EndSessionEndpoint != "" {
				postLogoutRedirect := strings.TrimRight(s.cfg.Server.PublicURL, "/") + "/login"
				u, err := url.Parse(disco.EndSessionEndpoint)
				if err == nil {
					q := u.Query()
					q.Set("post_logout_redirect_uri", postLogoutRedirect)
					u.RawQuery = q.Encode()
					http.Redirect(w, r, u.String(), http.StatusSeeOther)
					return
				}
			}
		}
	}

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// sessionPurgeInterval is how often the expired sessions are removed from the storage.
const sessionPurgeInterval = time.Hour

// purgeSessions removes the expired sessions from the storage, at most once per interval, in the
// background. The server has no scheduler of its own: it runs on the requests that go through the
// session middleware, which is every request of a signed-in user. An expired session is refused
// anyway; this only keeps the table from growing for ever.
func (s *Service) purgeSessions(now time.Time) {
	s.purgeMu.Lock()
	due := now.Sub(s.lastSessionPurge) >= sessionPurgeInterval
	if due {
		s.lastSessionPurge = now
	}
	s.purgeMu.Unlock()
	if !due {
		return
	}
	go func() {
		if n, err := s.repo.DeleteExpiredSessions(now.UTC()); err != nil {
			log.Printf("oidc: purging the expired sessions failed: %v", err)
		} else if n > 0 {
			log.Printf("oidc: %d expired sessions purged", n)
		}
	}()
}

// SessionMiddleware enforces server-side database sessions, idle timeouts, and injects model.User into context.
func (s *Service) SessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sessionID string
		fromCookie := false
		s.purgeSessions(time.Now())

		// 1. Session Cookie
		if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
			sessionID = cookie.Value
			fromCookie = true
		}

		// The session identifier is read from the cookie only: it is not a bearer token. A request
		// whose address is over the public rate limit, and a request for a static file, do not
		// look the session up in the storage.
		if auth.SessionLookupRefused(r.Context()) || isStaticPath(r.URL.Path) {
			sessionID = ""
		}

		resolved := false
		if sessionID != "" {
			sess, err := s.repo.GetSession(sessionID)
			if err == nil && sess != nil {
				now := time.Now().UTC()
				idleTimeout := time.Duration(s.cfg.Session.IdleTimeout) * time.Minute
				if idleTimeout <= 0 {
					idleTimeout = 30 * time.Minute
				}

				// Check expiration and idle timeout
				if now.After(sess.ExpiresAt) || now.Sub(sess.LastActivityAt) > idleTimeout {
					_ = s.repo.DeleteSession(sessionID)
				} else {
					user, err := s.repo.GetUser(sess.UserID)
					if err == nil && user != nil && user.EffectiveStatus() == model.UserStatusActive {
						// Session valid! Refresh the idle timeout, at most once per interval.
						if now.Sub(sess.LastActivityAt) >= sessionTouchInterval {
							_ = s.repo.TouchSession(sessionID, now)
						}
						binding := ""
						if fromCookie {
							binding = sessionID
						}
						r = r.WithContext(auth.WithSession(r.Context(), user, binding))
						resolved = true
					} else {
						// User disabled, invited again or deleted -> revoke session immediately
						_ = s.repo.DeleteSession(sessionID)
					}
				}
			}
		}

		if sessionID != "" && !resolved {
			// The cookie was looked up and no valid session came out of it.
			auth.NoteCredentialRefused(r.Context())
		}
		r = r.WithContext(auth.MarkSessionResolved(r.Context()))
		next.ServeHTTP(w, r)
	})
}

// newAuditEntry builds the audit row of an authentication event. Claims and header values are
// cleaned and bounded again by the storage; the user agent is bounded here as well.
func (s *Service) newAuditEntry(r *http.Request, action, provider, result string, details map[string]string) *model.AuditEntry {
	clean := make(map[string]string, len(details)+1)
	for k, v := range details {
		clean[k] = sanitizeForLog(v)
	}
	clean["provider"] = provider
	return &model.AuditEntry{
		Timestamp:     time.Now().UTC(),
		Actor:         "oidc_subsystem",
		ActorProvider: provider,
		IP:            getClientIP(r),
		UserAgent:     sanitizeUserAgent(r.UserAgent()),
		Action:        action,
		TargetType:    "AUTHENTICATION",
		Result:        result,
		Details:       clean,
	}
}

// auditEvent writes the audit row of an authentication event and returns the error of a failed
// write (logged loudly by repository.RecordAudit).
func (s *Service) auditEvent(r *http.Request, action, provider, result string, details map[string]string) error {
	return repository.RecordAudit(s.repo, s.newAuditEntry(r, action, provider, result, details))
}

// logSecurityEvent records an event of an identified caller (an identity the provider vouched
// for) in the audit log. The event does not condition anything, so a failed write is logged and
// the caller carries on.
func (s *Service) logSecurityEvent(r *http.Request, action, provider, result string, details map[string]string) {
	_ = s.auditEvent(r, action, provider, result, details)
}

// failureEvent records a callback event that is not tied to an account. It is a line of the
// application log, bounded, and is counted in the summary row; it never writes to the audit log
// (see HandleCallback). Whether the request carried a valid sign-in state decides the budget of
// log lines it draws on: a request without one uses the budget of anonymous requests, so that
// requests anyone can send never hide the events that follow a valid state.
func (s *Service) failureEvent(r *http.Request, validState bool, action, provider string, details map[string]string) {
	s.refusalSummary.add(action, "", time.Now())
	if validState {
		s.logEvent(r, s.stateLog.allow(action, time.Now()), action, provider, details)
		return
	}
	s.logEvent(r, s.anonymousLog.allow(time.Now()), action, provider, details)
}

// refusedUnknownIdentity records a sign-in refused because the identity the provider vouched for
// has no account (or no usable address). Anyone with an account at the provider can repeat it, so
// it writes no audit row of its own: it is logged, at a bounded rate, and counted in the summary
// row of the window.
func (s *Service) refusedUnknownIdentity(r *http.Request, action, provider string, details map[string]string) {
	s.failureEvent(r, true, action, provider, details)
}

// refusedAccount records a sign-in refused for an account that exists. It writes one audit row per
// account and reason in each window, carrying the number of refusals left out since the last row
// and a bounded sample of the distinct identities and addresses among them; every refusal is also
// counted in the summary row, which keeps a bounded sample of the distinct attempts too.
func (s *Service) refusedAccount(r *http.Request, action, provider, accountID string, details map[string]string) {
	now := time.Now()
	sample := refusalSample(accountID, details, getClientIP(r))
	s.refusalSummary.add(action, sample, now)
	ok, suppressed, samples := s.refusals.allow(action+"\x00"+accountID, sample, now)
	if !ok {
		return
	}
	clean := make(map[string]string, len(details)+3)
	for k, v := range details {
		clean[k] = v
	}
	if suppressed > 0 {
		clean["suppressed_since_last_row"] = strconv.Itoa(suppressed)
		sampleDetails(clean, "suppressed_sample", samples)
	}
	s.logSecurityEvent(r, action, provider, "DENIED", clean)
}

// refusalSample describes one refused attempt for the samples kept in the audit log: the account,
// the identity (sub) and address the provider vouched for, and the client address.
func refusalSample(accountID string, details map[string]string, ip string) string {
	parts := []string{"account=" + accountID}
	for _, k := range []string{"sub", "email"} {
		if v := details[k]; v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	parts = append(parts, "ip="+ip)
	return sanitizeForLog(strings.Join(parts, " "))
}

// logEvent writes the application log line of a callback event when its budget allows it.
func (s *Service) logEvent(r *http.Request, allowed bool, action, provider string, details map[string]string) {
	if !allowed {
		return
	}
	var parts []string
	for k, v := range details {
		parts = append(parts, k+"="+sanitizeForLog(v))
	}
	sort.Strings(parts)
	log.Printf("oidc: %s provider=%s ip=%s %s", action, sanitizeForLog(provider), sanitizeForLog(getClientIP(r)), strings.Join(parts, " "))
}

// sanitizeUserAgent strips control characters from a User-Agent value and caps its length.
func sanitizeUserAgent(ua string) string {
	const maxUserAgentLen = 256
	v := sanitizeForLog(ua)
	if runes := []rune(v); len(runes) > maxUserAgentLen {
		v = string(runes[:maxUserAgentLen])
	}
	return v
}

// stateCache remembers sign-in states that were already seen, for as long as a flow cookie lives.
type stateCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
	max  int
	ttl  time.Duration
}

func newStateCache(max int, ttl time.Duration) *stateCache {
	return &stateCache{seen: make(map[string]time.Time), max: max, ttl: ttl}
}

// firstUse records the state and reports whether it was not seen before.
func (c *stateCache) firstUse(state string, now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.seen[state]; dup {
		return false
	}
	if len(c.seen) >= c.max {
		for k, t := range c.seen {
			if now.Sub(t) > c.ttl {
				delete(c.seen, k)
			}
		}
		for k := range c.seen { // still full: make room, the cache stays bounded
			if len(c.seen) < c.max {
				break
			}
			delete(c.seen, k)
		}
	}
	c.seen[state] = now
	return true
}

// rateGate allows at most max events per window (fixed window).
type rateGate struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	start  time.Time
	n      int
}

func newRateGate(window time.Duration, max int) *rateGate {
	return &rateGate{window: window, max: max}
}

func (g *rateGate) allow(now time.Time) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.start) >= g.window {
		g.start, g.n = now, 0
	}
	if g.n >= g.max {
		return false
	}
	g.n++
	return true
}

func generateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// getClientIP returns the address recorded in the audit log and in the session (see auth.ClientIP).
func getClientIP(r *http.Request) string { return auth.ClientIP(r) }

func extractProviderFromPath(path, action string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	// /oidc/{provider}/{action}
	if len(parts) >= 3 && parts[0] == "oidc" && parts[2] == action {
		return parts[1]
	}
	return ""
}

// sanitizeTarget returns target if it is a local path, "/declarant" otherwise.
func sanitizeTarget(target string) string {
	if target == "" || target[0] != '/' || len(target) > 2048 {
		return defaultTargetURL
	}
	if len(target) > 1 && (target[1] == '/' || target[1] == '\\') {
		return defaultTargetURL
	}
	for _, c := range target {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return defaultTargetURL
		}
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return defaultTargetURL
	}
	return target
}

// sanitizeForLog removes control characters from an attacker-supplied value and caps its length.
func sanitizeForLog(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
	if runes := []rune(v); len(runes) > maxLoggedValueLen {
		v = string(runes[:maxLoggedValueLen])
	}
	return v
}

// encodeFlowCookie serialises the flow as base64url(JSON) "." base64url(HMAC-SHA256).
func (s *Service) encodeFlowCookie(flow FlowState) (string, error) {
	raw, err := json.Marshal(flow)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + s.flowSignature(payload), nil
}

// decodeFlowCookie verifies the signature in constant time and returns the flow.
func (s *Service) decodeFlowCookie(value string) (*FlowState, error) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return nil, errors.New("malformed flow cookie")
	}
	if !hmac.Equal([]byte(sig), []byte(s.flowSignature(payload))) {
		return nil, errors.New("invalid flow cookie signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, errors.New("malformed flow cookie")
	}
	var flow FlowState
	if err := json.Unmarshal(raw, &flow); err != nil {
		return nil, errors.New("malformed flow cookie")
	}
	return &flow, nil
}

func (s *Service) flowSignature(payload string) string {
	mac := hmac.New(sha256.New, s.flowKey)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// isStaticPath reports whether the path is a static asset, which never depends on the user.
func isStaticPath(path string) bool {
	return strings.HasPrefix(path, "/static/") || path == "/logo-idakto.png" || path == "/favicon.ico"
}

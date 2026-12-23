// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// flashMACPurpose separates the MAC of the administrator banners from every other use of the key.
const flashMACPurpose = "admin-flash/v2"

// flashLifetime is how long a signed banner link stays valid.
const flashLifetime = 2 * time.Minute

// adminFlash returns the message of an administrator banner passed through the
// redirect URL (?success= or ?error=). The value is the code of a flash message
// of the administration pages (admin.accounts.flash.*, admin.debug.flash.*,
// account.error.*) with its parameters in ?arg= (in order), translated into the
// page language. The URL carries a MAC (?sig=) over the name, the code and the
// parameters, which only the server can make: a link written by someone else
// shows nothing, so the banner can never display text chosen by a third party. The MAC is also
// bound to the account that was redirected, to the path of the page it was issued for and to a
// short lifetime (?exp=): a copied link shows nothing to another account, on another page, nor
// after a few minutes.
func (h *UIHandler) adminFlash(r *http.Request, lang string, q url.Values, name string) string {
	v := q.Get(name)
	if !(strings.HasPrefix(v, "admin.accounts.flash.") || strings.HasPrefix(v, "admin.debug.flash.") || strings.HasPrefix(v, "account.error.") || operatorSuccessFlash[v] || operatorOutcomeFlash[v]) || !i18n.Has(v) {
		return ""
	}
	raw := q["arg"]
	user := auth.UserFromContext(r.Context())
	exp, err := strconv.ParseInt(q.Get("exp"), 10, 64)
	if h.authSvc == nil || user == nil || err != nil ||
		!h.authSvc.VerifyMACFor(q.Get("sig"), flashMACPurpose, flashSubject(user), exp, flashMACParts(name, v, r.URL.Path, raw)...) {
		return ""
	}
	if len(raw) > 8 {
		raw = raw[:8]
	}
	args := make([]any, 0, len(raw))
	for _, a := range raw {
		args = append(args, a)
	}
	return i18n.T(lang, v, args...)
}

// flashSubject is the identifier a banner is bound to: the account identifier, or the user name
// of a demonstration account that has none (sign-in in development mode).
func flashSubject(user *model.User) string {
	if user.ID != "" {
		return user.ID
	}
	return user.Username
}

func flashMACParts(name, key, path string, args []string) []string {
	return append([]string{name, key, path}, args...)
}

// accountErrorFlash is the code of the message that tells the administrator why an
// account operation was refused. The causes the service reports are mapped to
// their own message; any other error (storage, for instance) is logged and
// shown as a generic failure.
func accountErrorFlash(err error) string {
	switch {
	case errors.Is(err, auth.ErrLastAdminProtection):
		return "admin.accounts.flash.error_last_admin"
	case errors.Is(err, auth.ErrSelfRoleChangeForbidden):
		return "admin.accounts.flash.error_self_role"
	case errors.Is(err, auth.ErrUserNotFound):
		return "admin.accounts.flash.error_not_found"
	case errors.Is(err, auth.ErrUserAlreadyExists):
		return "admin.accounts.flash.error_exists"
	case errors.Is(err, auth.ErrInvalidEmail):
		return "admin.accounts.flash.error_invalid_email"
	}
	// A refusal that the account service already words for the administrator.
	var worded interface{ MessageKey() string }
	if errors.As(err, &worded) && strings.HasPrefix(worded.MessageKey(), "account.error.") {
		return worded.MessageKey()
	}
	logInternalError("account administration", err)
	return "admin.accounts.flash.error_generic"
}

// adminFlashURL builds the redirect URL that carries the key of a message
// (name = "success" or "error"), its parameters (?arg=, in order) and the MAC
// that makes the banner displayable (see adminFlash), bound to the account of the request.
func (h *UIHandler) adminFlashURL(r *http.Request, path, name, key string, args ...string) string {
	q := url.Values{}
	q.Set(name, key)
	for _, a := range args {
		q.Add("arg", a)
	}
	// Without a signed-in account or an authentication service the banner is not signed, so it
	// is never shown.
	if user := auth.UserFromContext(r.Context()); user != nil && h.authSvc != nil {
		sig, exp := h.authSvc.MACFor(flashMACPurpose, flashSubject(user), flashLifetime, flashMACParts(name, key, path, args)...)
		q.Set("sig", sig)
		q.Set("exp", strconv.FormatInt(exp, 10))
	}
	return path + "?" + q.Encode()
}

// requireAdmin verifies the user is authenticated and has the admin role.
// If unauthenticated, redirects to /login. If authenticated with other role, returns HTTP 403 Forbidden.
func (h *UIHandler) requireAdmin(w http.ResponseWriter, r *http.Request) *model.User {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, fmt.Sprintf("/login?redirect=%s", url.QueryEscape(r.URL.RequestURI())), http.StatusSeeOther)
		return nil
	}
	if !strings.EqualFold(user.Role, model.RoleAdmin) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.forbidden_admin"), http.StatusForbidden)
		return nil
	}
	return user
}

// requireAdminOrOperator verifies user is authenticated and has admin or operator role.
func (h *UIHandler) requireAdminOrOperator(w http.ResponseWriter, r *http.Request) *model.User {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, fmt.Sprintf("/login?redirect=%s", url.QueryEscape(r.URL.RequestURI())), http.StatusSeeOther)
		return nil
	}
	if !strings.EqualFold(user.Role, model.RoleAdmin) && !strings.EqualFold(user.Role, model.RoleOperator) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.forbidden_admin_operator"), http.StatusForbidden)
		return nil
	}
	return user
}

// HandleAdminAccounts serves GET /admin/accounts
func (h *UIHandler) HandleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	lang := h.lang(r)
	users, err := h.repo.ListUsers()
	if err != nil {
		http.Error(w, i18n.T(lang, "admin.error.accounts_load"), http.StatusInternalServerError)
		return
	}

	data := map[string]any{
		"User":           admin,
		"Users":          users,
		"CurrentNav":     "admin",
		"Lang":           lang,
		"PageTitle":      i18n.T(lang, "admin.accounts.page_title"),
		"CSRFToken":      h.authSvc.GetOrSetCSRFToken(w, r),
		"SuccessMessage": h.adminFlash(r, lang, r.URL.Query(), "success"),
		"ErrorMessage":   h.adminFlash(r, lang, r.URL.Query(), "error"),
		"DebugEnabled":   h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "admin_accounts.html", data)
}

// HandleAdminInviteAccount processes POST /admin/accounts/invite
func (h *UIHandler) HandleAdminInviteAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	role := strings.TrimSpace(r.FormValue("role"))
	wrpRaw := strings.TrimSpace(r.FormValue("wrp_identifiers"))

	var wrpIDs []string
	if wrpRaw != "" {
		for _, id := range strings.Split(wrpRaw, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				wrpIDs = append(wrpIDs, id)
			}
		}
	}

	_ = r.ParseForm()
	providers := r.Form["providers"]
	if singleLineRefusal(append([]string{email, role, wrpRaw}, providers...)...) != "" {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", "account.error.invalid_characters"), http.StatusSeeOther)
		return
	}

	// An invitation names at least one identity provider (none selected would let any enabled
	// provider sign the person in), and only organisations that exist: an identifier typed for an
	// organisation that is not registered yet would give access to whichever organisation gets
	// that identifier later.
	if len(providers) == 0 {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", "account.error.provider_required"), http.StatusSeeOther)
		return
	}
	for _, p := range providers {
		if !h.invitableProvider(p) {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", "account.error.provider_unavailable", p), http.StatusSeeOther)
			return
		}
	}
	for _, id := range wrpIDs {
		if wrp, err := h.repo.GetWRP(id); err != nil || wrp == nil || wrp.Identifier != id {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", "account.error.unknown_organisation", id), http.StatusSeeOther)
			return
		}
	}

	accSvc := auth.NewAccountService(h.repo).WithWording(h.messageWording())
	_, err := accSvc.InviteAccount(r.Context(), admin, email, role, wrpIDs, providers)
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", accountErrorFlash(err)), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "success", "admin.accounts.flash.invited"), http.StatusSeeOther)
}

// HandleAdminReinviteAccount processes POST /admin/accounts/{id}/reinvite: the account goes
// back to the invited state and loses its linked identities, sessions and API keys.
func (h *UIHandler) HandleAdminReinviteAccount(w http.ResponseWriter, r *http.Request) {
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}
	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	accSvc := auth.NewAccountService(h.repo).WithWording(h.messageWording())
	target, err := accSvc.ReinviteAccount(r.Context(), admin, r.PathValue("id"))
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", accountErrorFlash(err)), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "success", "admin.accounts.flash.reinvited", target.Email), http.StatusSeeOther)
}

// HandleAdminDeactivateAccount processes POST /admin/accounts/{id}/deactivate
func (h *UIHandler) HandleAdminDeactivateAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	targetID := r.PathValue("id")

	accSvc := auth.NewAccountService(h.repo)
	_, err := accSvc.DeactivateAccount(r.Context(), admin, targetID)
	if errors.Is(err, auth.ErrAccountAlreadyDisabled) {
		http.Error(w, i18n.Localize(h.lang(r), err), http.StatusConflict)
		return
	}
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", accountErrorFlash(err)), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "success", "admin.accounts.flash.deactivated"), http.StatusSeeOther)
}

// HandleAdminReactivateAccount processes POST /admin/accounts/{id}/reactivate
func (h *UIHandler) HandleAdminReactivateAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	targetID := r.PathValue("id")

	accSvc := auth.NewAccountService(h.repo).WithDirectSignIn(h.AuthMode() == "mock")
	_, err := accSvc.ReactivateAccount(r.Context(), admin, targetID)
	if errors.Is(err, auth.ErrAccountNotDisabled) {
		http.Error(w, i18n.Localize(h.lang(r), err), http.StatusConflict)
		return
	}
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "error", accountErrorFlash(err)), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/accounts", "success", "admin.accounts.flash.reactivated"), http.StatusSeeOther)
}

// AdminOIDCProviderView is what the OIDC administration page shows about a
// provider. It never carries the client secret.
type AdminOIDCProviderView struct {
	Enabled        bool
	TenantID       string
	ClientID       string
	AllowedDomains []string
}

// invitableProvider reports whether an invitation may name the identity provider. With OpenID
// Connect sign-in it must be configured and enabled: a person invited for another provider could
// never sign in. Without it (the mock sign-in, or no OpenID Connect settings) it must be one that
// the registrar supports.
func (h *UIHandler) invitableProvider(id string) bool {
	id = strings.ToLower(strings.TrimSpace(id))
	if h.AuthMode() == "oidc" && h.oidcCfg != nil {
		p := h.oidcCfg.Providers[id]
		return p != nil && p.Enabled
	}
	return auth.IsKnownProvider(id)
}

// adminOIDCProviders returns the configured identity providers, by identifier.
func (h *UIHandler) adminOIDCProviders() map[string]AdminOIDCProviderView {
	out := map[string]AdminOIDCProviderView{}
	if h.oidcCfg == nil {
		return out
	}
	for id, p := range h.oidcCfg.Providers {
		if p == nil {
			continue
		}
		out[id] = AdminOIDCProviderView{
			Enabled:        p.Enabled,
			TenantID:       p.TenantID,
			ClientID:       p.ClientID,
			AllowedDomains: p.AllowedDomains,
		}
	}
	return out
}

// HandleAdminOIDC serves GET /admin/oidc
func (h *UIHandler) HandleAdminOIDC(w http.ResponseWriter, r *http.Request) {
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	lang := h.lang(r)
	data := map[string]any{
		"User":         admin,
		"CurrentNav":   "oidc",
		"Lang":         lang,
		"PageTitle":    i18n.T(lang, "admin.oidc.page_title"),
		"CSRFToken":    h.authSvc.GetOrSetCSRFToken(w, r),
		"DebugEnabled": h.DebugEnabled(),
		"Providers":    h.adminOIDCProviders(),
	}

	h.renderTemplate(w, r, "admin_oidc.html", data)
}

// HandleAdminAudit serves GET /admin/audit
func (h *UIHandler) HandleAdminAudit(w http.ResponseWriter, r *http.Request) {
	currentUser := h.requireAdminOrOperator(w, r)
	if currentUser == nil {
		return
	}

	filter := repository.AuditFilter{
		Action:     r.URL.Query().Get("action"),
		TargetType: r.URL.Query().Get("target_type"),
		TargetID:   r.URL.Query().Get("target_id"),
		Result:     r.URL.Query().Get("result"),
		Limit:      100,
	}

	lang := h.lang(r)
	entries, err := h.repo.ListAudit(filter)
	if err != nil {
		logInternalError("audit log: reading it", err)
		http.Error(w, i18n.T(lang, "admin.error.audit_read"), http.StatusInternalServerError)
		return
	}

	// The whole chain is not verified on each view: the banner shows the last verification and
	// its time; the button of the page runs a new one (HandleAdminAuditVerify).
	chain := h.auditChainView(lang)

	data := map[string]any{
		"User":            currentUser,
		"IsAdmin":         strings.EqualFold(currentUser.Role, model.RoleAdmin),
		"CurrentNav":      "audit",
		"Lang":            lang,
		"PageTitle":       i18n.T(lang, "admin.audit.page_title"),
		"Entries":         entries,
		"Filter":          filter,
		"ChainIntegrity":  chain.Integrity,
		"ChainTone":       chain.Tone,
		"ChainMessage":    chain.Message,
		"ChainNote":       chain.Note,
		"ChainVerifiedAt": chain.VerifiedAt,
		"ChainCanVerify":  chain.Integrity != "UNAVAILABLE",
		"VerifiedCount":   chain.Count,
		"CSRFToken":       h.authSvc.GetOrSetCSRFToken(w, r),
		"DebugEnabled":    h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "admin_audit.html", data)
}

// auditExportMaxRows is the number of rows (the most recent ones) that one export holds.
const auditExportMaxRows = 5000

// HandleAdminAuditExport serves POST /admin/audit/export. The export writes an audit row of its
// own, so it is a form post with the CSRF token of the administrator's session (a link from
// another page cannot trigger it), and the filters are read from the form. When the log holds more
// rows than one export takes, the file says so: header X-Audit-Export-Truncated, a file name that
// carries "partial", a last line in the CSV, and the audit row of the export.
func (h *UIHandler) HandleAdminAuditExport(w http.ResponseWriter, r *http.Request) {
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.T(h.lang(r), "server.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}

	filter := repository.AuditFilter{
		Action:     r.PostFormValue("action"),
		TargetType: r.PostFormValue("target_type"),
		TargetID:   r.PostFormValue("target_id"),
		Result:     r.PostFormValue("result"),
		Limit:      auditExportMaxRows + 1, // one more than is exported: tells whether the log was cut
	}

	entries, err := h.repo.ListAudit(filter)
	if err != nil {
		logInternalError("audit log: exporting it", err)
		http.Error(w, i18n.T(h.lang(r), "admin.error.audit_export"), http.StatusInternalServerError)
		return
	}
	truncated := len(entries) > auditExportMaxRows
	if truncated {
		entries = entries[:auditExportMaxRows]
	}

	format := "csv"
	if strings.EqualFold(r.PostFormValue("format"), "json") {
		format = "json"
	}

	// The export is itself an action of the administrator on personal data: its row is written
	// before the file is sent, and when it cannot be written nothing is sent.
	exportRow := h.auditExportEntry(r, admin, format, filter, len(entries))
	if truncated {
		exportRow.Details["truncated"] = "true"
	}
	if err := repository.RecordAudit(h.repo, exportRow); err != nil {
		http.Error(w, i18n.T(h.lang(r), "admin.error.audit_export"), http.StatusInternalServerError)
		return
	}
	name := "audit_log"
	if truncated {
		name = "audit_log_partial_most_recent_" + strconv.Itoa(auditExportMaxRows)
		w.Header().Set("X-Audit-Export-Truncated", "true")
		w.Header().Set("X-Audit-Export-Rows", strconv.Itoa(len(entries)))
	}

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+name+".json\"")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		// An empty export is an empty list (not null); a cut export ends with the same mark as the
		// CSV does.
		items := make([]any, 0, len(entries)+1)
		for _, e := range entries {
			items = append(items, e)
		}
		if truncated {
			items = append(items, map[string]any{"truncated": true, "rows": len(entries), "note": "only the most recent rows are exported; older rows of the log are not in this file"})
		}
		_ = enc.Encode(items)
		return
	}

	// Default CSV. The column headers stay in English whatever the UI language:
	// this is a technical file and an export contract. New columns are added at the end.
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+".csv\"")
	csvWriter := csv.NewWriter(w)
	defer csvWriter.Flush()

	_ = csvWriter.Write([]string{
		"sequence_id",
		"timestamp",
		"actor_provider",
		"actor_account_id",
		"actor_role",
		"ip",
		"request_id",
		"action",
		"target_type",
		"target_id",
		"result",
		"prev_hash",
		"curr_hash",
		"correlation_id",
		"actor",
		"details",
	})

	for _, e := range entries {
		// Rows written by storage that keeps the role under "role" only still have a role column.
		role := e.ActorRole
		if role == "" {
			role = e.Role
		}
		_ = csvWriter.Write([]string{
			strconv.FormatInt(e.SequenceID, 10),
			e.Timestamp.UTC().Format(time.RFC3339),
			csvCell(e.ActorProvider),
			csvCell(e.ActorAccountID),
			csvCell(role),
			csvCell(e.IP),
			csvCell(e.RequestID),
			csvCell(e.Action),
			csvCell(e.TargetType),
			csvCell(e.TargetID),
			csvCell(e.Result),
			e.PrevHash,
			e.CurrHash,
			csvCell(e.Details["correlation_id"]),
			csvCell(e.Actor),
			csvCell(auditDetailsCell(e.Details)),
		})
	}
	if truncated {
		// A last line that says the file stops short: the older rows of the log are not in it.
		mark := make([]string, 16)
		mark[0] = "#truncated"
		mark[15] = `{"truncated":true,"rows":` + strconv.Itoa(len(entries)) + `,"note":"only the most recent rows are exported; older rows of the log are not in this file"}`
		_ = csvWriter.Write(mark)
	}
}

// auditDetailsCell writes the details of a row as one JSON object, keys in alphabetical order.
func auditDetailsCell(details map[string]string) string {
	if len(details) == 0 {
		return ""
	}
	b, err := json.Marshal(details)
	if err != nil {
		return ""
	}
	return string(b)
}

// auditExportEntry is the audit row of an export of the audit log: who exported it, in which
// format, with which filters, and how many rows the file holds.
func (h *UIHandler) auditExportEntry(r *http.Request, admin *model.User, format string, filter repository.AuditFilter, rows int) *model.AuditEntry {
	filters := map[string]string{}
	for k, v := range map[string]string{"action": filter.Action, "target_type": filter.TargetType, "target_id": filter.TargetID, "result": filter.Result} {
		if v != "" {
			filters[k] = v
		}
	}
	filtersJSON, _ := json.Marshal(filters)
	return &model.AuditEntry{
		Timestamp:      time.Now().UTC(),
		Actor:          admin.Username,
		ActorAccountID: admin.ID,
		Role:           admin.Role,
		ActorRole:      admin.Role,
		IP:             auth.ClientIP(r),
		UserAgent:      r.UserAgent(),
		Action:         "AUDIT_LOG_EXPORTED",
		TargetType:     "audit_log",
		TargetID:       "audit_log",
		Result:         "SUCCESS",
		Details: map[string]string{
			"format":  format,
			"filters": string(filtersJSON),
			"rows":    strconv.Itoa(rows),
		},
	}
}

// csvCell neutralises a value that a spreadsheet would run as a formula. Several columns of
// the audit log carry text chosen by a caller (a target identifier, an account name): a
// cell starting with =, +, -, @, a tab or a carriage return is prefixed with an apostrophe,
// which spreadsheets show as plain text.
func csvCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// ============================================================================
// Debug Operations (demo only, flag-gated)
// ============================================================================

// HandleAdminDebug serves GET /admin/debug
func (h *UIHandler) HandleAdminDebug(w http.ResponseWriter, r *http.Request) {
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	wrps, _, err := h.repo.ListWRPs(repository.WRPFilter{Limit: 1000})
	if err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.wrps_read_error")
		return
	}
	certs, _ := h.repo.ListAllCertificates()
	reqs, _, reqsErr := h.repo.ListRequests(repository.RequestFilter{Limit: 1000})

	lang := h.lang(r)
	errorMessage := h.adminFlash(r, lang, r.URL.Query(), "error")
	if reqsErr != nil {
		// The readable requests are listed; the page says that the list is incomplete.
		logInternalError("debug page: listing the requests", reqsErr)
		if errorMessage == "" {
			errorMessage = i18n.T(lang, "server.operator.requests_read_error")
		}
	}
	data := map[string]any{
		"User":           admin,
		"CurrentNav":     "debug",
		"Lang":           lang,
		"PageTitle":      i18n.T(lang, "admin.debug.page_title"),
		"CSRFToken":      h.authSvc.GetOrSetCSRFToken(w, r),
		"Env":            h.env,
		"WRPs":           wrps,
		"Certificates":   certs,
		"Requests":       reqs,
		"SuccessMessage": h.adminFlash(r, lang, r.URL.Query(), "success"),
		"ErrorMessage":   errorMessage,
		"DebugEnabled":   h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "admin_debug.html", data)
}

// HandleAdminDebugEntityDeletePreview serves GET /admin/debug/entities/{id}/delete/preview
func (h *UIHandler) HandleAdminDebugEntityDeletePreview(w http.ResponseWriter, r *http.Request) {
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	targetID := r.PathValue("id")
	if targetID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "entities" && i+1 < len(parts) {
				targetID = parts[i+1]
				break
			}
		}
	}

	preview, err := h.repo.GetEntityDeletePreview(r.Context(), targetID)
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.preview_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	lang := h.lang(r)
	csrfToken := h.authSvc.GetOrSetCSRFToken(w, r)
	data := map[string]any{
		"User":         admin,
		"CurrentNav":   "debug",
		"CSRFToken":    csrfToken,
		"Preview":      preview,
		"Lang":         lang,
		"Env":          h.env,
		"DebugEnabled": h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "admin_debug_preview.html", data)
}

// HandleAdminDebugEntityStatus processes POST /admin/debug/entities/{id}/status
func (h *UIHandler) HandleAdminDebugEntityStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}
	if h.authSvc == nil || !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid_or_missing"), http.StatusForbidden)
		return
	}

	targetID := r.PathValue("id")
	if targetID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "entities" && i+1 < len(parts) {
				targetID = parts[i+1]
				break
			}
		}
	}

	wrp, err := h.repo.GetWRP(targetID)
	if err != nil || wrp == nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.entity_not_found"), http.StatusSeeOther)
		return
	}

	targetStatus := strings.ToUpper(strings.TrimSpace(r.FormValue("status")))
	if targetStatus == "" {
		targetStatus = strings.ToUpper(strings.TrimSpace(r.FormValue("target_status")))
	}

	prevStatus := wrp.Status

	var action string
	var reason string

	switch {
	case prevStatus == model.WRPStatusRegistered && targetStatus == model.WRPStatusSuspended:
		action = "SUSPEND"
		reason = "Direct suspension (debug / demo tool)"
	case prevStatus == model.WRPStatusSuspended && targetStatus == model.WRPStatusRegistered:
		action = "RESUME"
		reason = "Direct lifting of suspension (debug / demo tool)"
	case (prevStatus == model.WRPStatusRegistered || prevStatus == model.WRPStatusSuspended) && targetStatus == model.WRPStatusCancelled:
		action = "CANCEL"
		reason = "cessationOfOperation"
	default:
		// Unsupported or identical transition
		result := "FAILURE"
		repository.TryAudit(h.repo, &model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      admin.Username,
			Role:       admin.Role,
			Action:     "DEBUG_STATUS_CHANGE",
			TargetType: "ENTITY",
			TargetID:   targetID,
			Result:     result,
			Details: map[string]string{
				"actor":       admin.Username,
				"prev_status": prevStatus,
				"new_status":  targetStatus,
				"result":      result,
				"error":       fmt.Sprintf("Unhandled status transition: %s -> %s", prevStatus, targetStatus),
			},
		})
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.unhandled_transition", prevStatus, targetStatus), http.StatusSeeOther)
		return
	}

	err = h.applyLifecycleAction(wrp, lifecycleRequest{Action: action, Reason: reason, Origin: originOperatorInitiated, Actor: admin})
	// The change is recorded and only the publication of the lists is pending: the periodic job
	// publishes them, and the tool says so.
	pending := errors.Is(err, issuance.ErrPublicationPending)
	result := "SUCCESS"
	if err != nil && !pending {
		result = "FAILURE"
	}

	repository.TryAudit(h.repo, &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      admin.Username,
		Role:       admin.Role,
		Action:     "DEBUG_STATUS_CHANGE",
		TargetType: "ENTITY",
		TargetID:   targetID,
		Result:     result,
		Details: map[string]string{
			"actor":       admin.Username,
			"prev_status": prevStatus,
			"new_status":  targetStatus,
			"result":      result,
			"action":      action,
			"reason":      reason,
		},
	})

	if pending {
		logInternalError("debug tools: status change: publication", err)
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.status_changed_publication_pending", targetID, prevStatus, targetStatus, action), http.StatusSeeOther)
		return
	}
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.lifecycle_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.status_changed", targetID, prevStatus, targetStatus, action), http.StatusSeeOther)
}

// HandleAdminDebugDeleteEntity processes POST /admin/debug/entities/{id}/delete
func (h *UIHandler) HandleAdminDebugDeleteEntity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	targetID := r.PathValue("id")
	if targetID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "entities" && i+1 < len(parts) {
				targetID = parts[i+1]
				break
			}
		}
	}

	confirmID := strings.TrimSpace(r.FormValue("confirm_id"))
	if confirmID != targetID {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.confirm_mismatch", confirmID, targetID), http.StatusSeeOther)
		return
	}

	reason := strings.TrimSpace(r.FormValue("revocation_reason"))
	switch reason {
	case "superseded", "keyCompromise":
		// valid RFC 5280 reasons
	default:
		reason = "cessationOfOperation"
	}

	// 0. Collect targeted indices and serials before deletion for verification
	preview, err := h.repo.GetEntityDeletePreview(r.Context(), targetID)
	if err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.entity_read_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}
	expectedIndices := preview.RevokedIndices
	expectedSerials := preview.RevokedSerials

	// 1. Revocation: cascade revoke active certificates and tokens in memory registries & repo
	if h.issuanceSvc == nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.issuance_unavailable"), http.StatusSeeOther)
		return
	}
	if err := h.issuanceSvc.RevokeAllForWRP(targetID, reason, admin.Username); err != nil {
		if errors.Is(err, issuance.ErrPublicationPending) {
			// Recorded and audited; the periodic job publishes the lists again. Nothing is deleted
			// until the revocations are published: the deletion would take the revoked rows with it.
			logInternalError("debug tools: entity revocation: publication", err)
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.revocation_publication_pending", targetID), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.revocation_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	// 2. Publication: Already executed during RevokeAllForWRP via regenerateAllPublished.

	// 3. Check that the affected indices and serial numbers are revoked in the published objects
	if len(expectedIndices) > 0 {
		slRec, err := h.repo.GetStatusList("wrprc")
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.status_list_check_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		revokedIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(slRec.CurrentJWT)
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.status_list_decode_verify_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		idxSet := make(map[int]bool)
		for _, idx := range revokedIndices {
			idxSet[idx] = true
		}
		for _, expectedIdx := range expectedIndices {
			if !idxSet[expectedIdx] {
				http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.index_not_revoked", strconv.Itoa(expectedIdx)), http.StatusSeeOther)
				return
			}
		}
	}

	if len(expectedSerials) > 0 {
		crlRec, err := h.repo.GetCRL("WRPAC")
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.crl_check_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		rl, err := x509.ParseRevocationList(crlRec.CRLBytes)
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.crl_parse_verify_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		for _, expectedSerial := range expectedSerials {
			expBig, ok := new(big.Int).SetString(strings.TrimPrefix(expectedSerial, "0x"), 16)
			if !ok {
				http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.invalid_serial", expectedSerial), http.StatusSeeOther)
				return
			}
			found := false
			for _, entry := range rl.RevokedCertificateEntries {
				if entry.SerialNumber != nil && entry.SerialNumber.Cmp(expBig) == 0 {
					found = true
					break
				}
			}
			if !found {
				http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.serial_not_in_crl", expectedSerial), http.StatusSeeOther)
				return
			}
		}
	}

	// 4. Deletion in ONE repo.WithTx transaction
	if err := h.repo.WithTx(r.Context(), func(txRepo repository.Repository) error {
		if err := txRepo.PurgeEntityCascade(r.Context(), targetID); err != nil {
			return fmt.Errorf("cascade entity purge: %w", err)
		}
		if err := txRepo.LogAudit(&model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      admin.Username,
			Role:       admin.Role,
			Action:     "DEBUG_PURGE_ENTITY",
			TargetType: "ENTITY",
			TargetID:   targetID,
			Details: map[string]string{
				"environment": h.env,
				"cascade":     "true",
				"reason":      reason,
			},
		}); err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		return nil
	}); err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.entity_purge_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	// Clean up the in-memory registries
	if h.issuanceSvc != nil {
		h.issuanceSvc.RemoveEntityFromRegistries(targetID)
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.entity_deleted", targetID), http.StatusSeeOther)
}

// HandleAdminDebugDeleteCertificate processes POST /admin/debug/certificates/{type}/{serial}/delete
func (h *UIHandler) HandleAdminDebugDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	certType := r.PathValue("type")
	serial := r.PathValue("serial")
	if certType == "" || serial == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "certificates" && i+2 < len(parts) {
				certType = parts[i+1]
				serial = parts[i+2]
				break
			}
		}
	}

	entityID := strings.TrimSpace(r.FormValue("entity_id"))
	reason := strings.TrimSpace(r.FormValue("revocation_reason"))
	switch reason {
	case "superseded", "keyCompromise":
	default:
		reason = "cessationOfOperation"
	}

	// 1. Revocation: revoke certificate
	if entityID != "" && h.issuanceSvc != nil {
		// The reason is one of the codes of the list, and is its own text. The withdrawal is
		// recorded with the role of the administrator who made it.
		var err error
		if revoker, ok := h.issuanceSvc.(reasonedRevoker); ok {
			err = revoker.RevokeCertificateWithReasonAs(entityID, serial, reason, reason, admin.Username, admin.Role)
		} else {
			err = h.issuanceSvc.RevokeSingleCertificate(entityID, serial, reason, admin.Username)
		}
		if errors.Is(err, issuance.ErrPublicationPending) {
			// Recorded and audited; the periodic job publishes the lists again. Nothing is deleted
			// until the withdrawal is published.
			logInternalError("debug tools: certificate revocation: publication", err)
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.cert_revoked_publication_pending", serial), http.StatusSeeOther)
			return
		}
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.cert_revocation_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
	}

	// 2. Publication: Already executed during RevokeSingleCertificate via regenerateAllPublished.

	// 3. Check in the published object
	if strings.EqualFold(certType, "WRPAC") {
		crlRec, err := h.repo.GetCRL("WRPAC")
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.crl_check_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		rl, err := x509.ParseRevocationList(crlRec.CRLBytes)
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.crl_parse_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		targetBig, ok := new(big.Int).SetString(strings.TrimPrefix(serial, "0x"), 16)
		if !ok {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.invalid_serial", serial), http.StatusSeeOther)
			return
		}
		found := false
		for _, entry := range rl.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(targetBig) == 0 {
				found = true
				break
			}
		}
		if !found {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.serial_not_in_crl", serial), http.StatusSeeOther)
			return
		}
	} else if strings.EqualFold(certType, "WRPRC") {
		slRec, err := h.repo.GetStatusList("wrprc")
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.status_list_check_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		revokedIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(slRec.CurrentJWT)
		if err != nil {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.status_list_decode_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
			return
		}
		if len(revokedIndices) == 0 {
			http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.no_revoked_index"), http.StatusSeeOther)
			return
		}
	}

	// 4. Deletion in ONE repo.WithTx transaction
	if err := h.repo.WithTx(r.Context(), func(txRepo repository.Repository) error {
		if err := txRepo.DeleteCertificate(certType, serial); err != nil {
			return fmt.Errorf("delete certificate: %w", err)
		}
		if err := txRepo.LogAudit(&model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      admin.Username,
			Role:       admin.Role,
			Action:     "DEBUG_PURGE_CERTIFICATE",
			TargetType: "CERTIFICATE",
			TargetID:   serial,
			Details: map[string]string{
				"type":     certType,
				"entityId": entityID,
				"reason":   reason,
			},
		}); err != nil {
			return fmt.Errorf("log audit: %w", err)
		}
		return nil
	}); err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.cert_purge_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	if h.issuanceSvc != nil {
		h.issuanceSvc.RemoveCertificateFromRegistries(certType, serial)
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.cert_deleted", serial), http.StatusSeeOther)
}

// HandleAdminDebugDeleteRequest processes POST /admin/debug/requests/{id}/delete
func (h *UIHandler) HandleAdminDebugDeleteRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, i18n.T(h.lang(r), "admin.error.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	if !h.DebugEnabled() {
		http.NotFound(w, r)
		return
	}
	admin := h.requireAdmin(w, r)
	if admin == nil {
		return
	}

	if !h.authSvc.ValidateRequestCSRF(r) {
		http.Error(w, i18n.T(h.lang(r), "admin.error.csrf_invalid"), http.StatusForbidden)
		return
	}

	reqID := r.PathValue("id")
	if reqID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "requests" && i+1 < len(parts) {
				reqID = parts[i+1]
				break
			}
		}
	}

	if err := h.repo.WithTx(r.Context(), func(txRepo repository.Repository) error {
		if err := txRepo.DeleteRequest(reqID); err != nil {
			return fmt.Errorf("delete request: %w", err)
		}
		if err := txRepo.LogAudit(&model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      admin.Username,
			Role:       admin.Role,
			Action:     "DEBUG_PURGE_REQUEST",
			TargetType: "REQUEST",
			TargetID:   reqID,
		}); err != nil {
			return fmt.Errorf("log audit: %w", err)
		}
		return nil
	}); err != nil {
		http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "error", "admin.debug.flash.request_purge_error", i18n.Localize(h.lang(r), err)), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/admin/debug", "success", "admin.debug.flash.request_deleted", reqID), http.StatusSeeOther)
}

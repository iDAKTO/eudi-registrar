// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"
	"software.sslmate.com/src/go-pkcs12"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"
	"eudi-registrar/pkg/workflow"
)

var E164Regex = regexp.MustCompile(`^\+[1-9]\d{1,14}$`)
var e164Regex = E164Regex

// LookupTXTFunc allows mocking net.LookupTXT in tests.
var LookupTXTFunc = net.LookupTXT

//go:embed templates/*.html templates/themes/*/*.html templates/shared/*.html static
var contentFS embed.FS

// TrustInfo holds certificate metadata for dynamic display in trust and service pages.
type TrustInfo struct {
	RegisterSignerCN    string
	RegisterSignerCA    string
	WRPACCACN           string
	WRPACRootCN         string
	WRPACSerial         string
	WRPACNotAfter       string
	WRPRCSignerCN       string
	WRPRCSignerCA       string
	WRPRCSignerSerial   string
	WRPRCSignerNotAfter string
	WRPRCStatusCN       string
}

// IssuanceService defines the interface for PKI issuance and lifecycle operations.
type IssuanceService interface {
	RevokeAllForWRP(wrpID, reason, actor string) error
	ResumeWRPAndIssueNewCertificates(wrpID, actor string) error
	RevokeSingleCertificate(entityID, serialOrID, reason, actor string) error
	ApplyAcceptedRequest(req *model.Request, actor string) error
	RemoveEntityFromRegistries(targetID string)
	RemoveCertificateFromRegistries(certType, serial string)
}

// UIHandler serves the server-side rendered public portal.
type UIHandler struct {
	repo             repository.Repository
	publicURL        string
	templates        map[string]*template.Template
	caLoader         *crypto.CALoader
	issuanceSvc      IssuanceService
	authSvc          *auth.Service
	kekSecret        string
	policyCfg        config.PolicyConfig
	notifier         notify.Notifier
	brandMode        string
	catalogValidator validator.CatalogValidator
	catalogClient    *catalogclient.Client
	oidcCfg          *config.OIDCConfig
	authMode         string
	debugEnabled     bool
	env              string
	deployment       config.DeploymentConfig // country and operating authority
	sessionTTL       int                     // maximum duration of the OIDC session, in minutes (cookies page)
	sessionIdle      int                     // idle timeout of the OIDC session, in minutes
	retention        retentionDays           // periods stated on the personal-data page
	auditChain       auditChainStatus        // last verification of the audit chain (admin_audit.html)
	registerSource   RegisterSource          // cached list of the register for the public pages
}

// RegisterSource gives the public pages the whole register from a short-lived cache, so that
// anonymous visits do not each read it from the storage. The list is shared: callers must not
// modify it or what it points to.
type RegisterSource interface {
	Register(ctx context.Context) ([]*model.WalletRelyingParty, error)
}

// SetRegisterSource sets the cached source of the register used by the home page and the service
// list. Without one, they read the storage on each call.
func (h *UIHandler) SetRegisterSource(s RegisterSource) { h.registerSource = s }

// register returns the whole register for the public pages.
func (h *UIHandler) register(ctx context.Context) ([]*model.WalletRelyingParty, error) {
	if h.registerSource != nil {
		return h.registerSource.Register(ctx)
	}
	list, _, err := h.repo.ListWRPs(repository.WRPFilter{})
	return list, err
}

// Default OIDC session durations (pkg/oidc, SessionMiddleware and
// HandleCallback), used when the configuration gives none.
const (
	defaultSessionTTLMinutes  = 480
	defaultSessionIdleMinutes = 30
)

// SetSessionDurations takes the OIDC session durations from the configuration
// (session.ttlMinutes, session.idleTimeoutMinutes) for the cookies page. A zero
// or negative value keeps the default of the OIDC service.
func (h *UIHandler) SetSessionDurations(ttlMinutes, idleMinutes int) {
	h.sessionTTL, h.sessionIdle = ttlMinutes, idleMinutes
}

// retentionDays are the periods, in days, that the personal-data page states: 0 means that the
// software deletes nothing under that rule.
type retentionDays struct{ key, delivered, undelivered int }

// SetRetention takes the retention periods from the configuration (security.keyRetentionDays,
// smtp.outboxRetentionDays, smtp.outboxUndeliveredRetentionDays) for the personal-data page, which
// says what the software does with them. Without it the page states the defaults of the
// configuration.
func (h *UIHandler) SetRetention(keyDays, deliveredNoticeDays, undeliveredNoticeDays int) {
	h.retention = retentionDays{keyDays, deliveredNoticeDays, undeliveredNoticeDays}
}

func (h *UIHandler) sessionDurations() (ttl, idle int) {
	ttl, idle = h.sessionTTL, h.sessionIdle
	if ttl <= 0 {
		ttl = defaultSessionTTLMinutes
	}
	if idle <= 0 {
		idle = defaultSessionIdleMinutes
	}
	return ttl, idle
}

// SetDeployment sets the country and the operating authority named in the
// texts. Empty fields keep the value of the current deployment.
func (h *UIHandler) SetDeployment(d config.DeploymentConfig) {
	def := config.DefaultDeployment()
	if strings.TrimSpace(d.CountryCode) == "" {
		d.CountryCode = def.CountryCode
	}
	d.CountryCode = strings.ToUpper(strings.TrimSpace(d.CountryCode))
	for _, f := range []struct {
		dst *string
		def string
	}{
		{&d.AuthorityName, def.AuthorityName}, {&d.AuthorityRegistration, def.AuthorityRegistration},
		{&d.AuthorityAddress, def.AuthorityAddress}, {&d.AuthorityContact, def.AuthorityContact},
		{&d.PilotName, def.PilotName}, {&d.NotificationLang, def.NotificationLang},
		{&d.SupervisoryAuthorityName, def.SupervisoryAuthorityName}, {&d.SupervisoryAuthorityURI, def.SupervisoryAuthorityURI},
	} {
		if strings.TrimSpace(*f.dst) == "" {
			*f.dst = f.def
		}
	}
	h.deployment = d
}

// Deployment returns the deployment settings.
func (h *UIHandler) Deployment() config.DeploymentConfig { return h.deployment }

// CountryName returns the name of the registry country in a language.
func (h *UIHandler) CountryName(lang string) string {
	return CountryName(lang, h.deployment.CountryCode)
}

// SiteTitle returns the site title in a language.
func (h *UIHandler) SiteTitle(lang string) string {
	return i18n.T(lang, "common.site_title", h.CountryName(lang))
}

// SetCALoader attaches the CA loader.
func (h *UIHandler) SetCALoader(loader *crypto.CALoader) {
	h.caLoader = loader
}

// SetIssuanceService attaches the PKI issuance service.
func (h *UIHandler) SetIssuanceService(svc IssuanceService) {
	h.issuanceSvc = svc
}

// SetAuthService attaches the auth service.
func (h *UIHandler) SetAuthService(svc *auth.Service) {
	h.authSvc = svc
}

// SetKEKSecret sets the KEK secret for decrypting private keys.
func (h *UIHandler) SetKEKSecret(kek string) {
	h.kekSecret = kek
}

// SetPolicyConfig sets the SLA response days and legal appeals configuration.
func (h *UIHandler) SetPolicyConfig(p config.PolicyConfig) {
	h.policyCfg = p
}

// SetNotifier sets the notification service (SMTP / Mailpit).
func (h *UIHandler) SetNotifier(n notify.Notifier) {
	h.notifier = n
}

// SetCatalogValidator attaches the catalog validator.
func (h *UIHandler) SetCatalogValidator(cv validator.CatalogValidator) {
	h.catalogValidator = cv
	if client, ok := cv.(*catalogclient.Client); ok {
		h.catalogClient = client
	}
}

// SetCatalogClient attaches the catalog client.
func (h *UIHandler) SetCatalogClient(client *catalogclient.Client) {
	h.catalogClient = client
}

// SetAuthMode sets the authentication mode ("oidc" or "mock").
func (h *UIHandler) SetAuthMode(mode string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "mock" {
		mode = "oidc"
	}
	h.authMode = mode
}

// AuthMode returns the active auth mode ("oidc" by default, or "mock").
func (h *UIHandler) AuthMode() string {
	if h == nil || h.authMode != "mock" {
		return "oidc"
	}
	return "mock"
}

// SetOIDCConfig attaches OIDC configuration and auth mode.
func (h *UIHandler) SetOIDCConfig(cfg *config.OIDCConfig, authMode string) {
	h.oidcCfg = cfg
	h.SetAuthMode(authMode)
}

// SetDebug configures debug tools enablement and environment.
func (h *UIHandler) SetDebug(enabled bool, env string) {
	h.debugEnabled = enabled
	h.env = env
}

// DebugEnabled returns true if debug tools are enabled and the environment is an
// explicit local, dev or test one (see config.Environment).
func (h *UIHandler) DebugEnabled() bool {
	if h == nil || !h.debugEnabled {
		return false
	}
	return !config.IsProductionEnv(h.env)
}

// StatsData represents summary metrics for the homepage.
type StatsData struct {
	WRPCount         int
	ServiceCount     int
	IntendedUseCount int
}

// DataSummaryPill summarizes requested credentials on the services list.
type DataSummaryPill struct {
	CredentialName string
	ClaimsCount    int
	ClaimsSummary  string
}

// ServiceListItem holds projected service data for directory table.
type ServiceListItem struct {
	WRPIntId          string
	WRPName           string
	WRPOrgId          string
	Country           string
	IsPSB             bool
	ServiceIdentifier string
	ServiceTradeName  string
	Entitlements      []string
	DataSummary       []DataSummaryPill
	Status            string
	CreatedAt         time.Time
}

// ServiceFilterParams represents query parameters for filtering directory.
type ServiceFilterParams struct {
	Query        string
	Entitlement  string
	Credential   string
	Attribute    string
	Status       string
	Intermediary string
	Sort         string
}

// PageItem represents a pagination item.
type PageItem struct {
	Number    int
	IsCurrent bool
}

// ServicesViewData is passed to services.html.
type ServicesViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	Services        []ServiceListItem
	TotalServices   int
	CurrentPage     int
	TotalPages      int
	PrevPage        int
	NextPage        int
	Pages           []PageItem
	QueryString     string
	Filters         ServiceFilterParams
	CSRFToken       string // sign-out button of the layout
	DebugEnabled    bool   // theme header shown to an administrator
}

// ClaimDetail represents a claim with friendly name and technical path.
type ClaimDetail struct {
	Path        string
	DisplayName string
}

// CredentialDetail represents a credential requested in an intended use.
type CredentialDetail struct {
	TypeName string
	Format   string
	Claims   []ClaimDetail
}

// IntendedUseDetail represents an intended use for the service detail page.
type IntendedUseDetail struct {
	ID               string
	Purpose          string
	PrivacyPolicyURI string
	Credentials      []CredentialDetail
}

// ServiceDetailViewData is passed to service_detail.html.
type ServiceDetailViewData struct {
	Lang                string
	CurrentNav          string
	LangSwitchQuery     string
	PageTitle           string
	User                *model.User
	WRP                 *model.WalletRelyingParty
	Service             *model.WalletRelyingPartyService
	ServiceDescriptions string
	IntendedUses        []IntendedUseDetail
	Trust               TrustInfo
	WRPACDescription    string
	CSRFToken           string // sign-out button of the layout
	DebugEnabled        bool   // theme header shown to an administrator
}

// WRPDetailViewData is passed to wrp_detail.html.
type WRPDetailViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	WRP             *model.WalletRelyingParty
	Services        []ServiceListItem
	CSRFToken       string // sign-out button of the layout
	DebugEnabled    bool   // theme header shown to an administrator
}

// BaseViewData is passed to general content pages.
type BaseViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	Stats           StatsData
	User            *model.User
	Trust           TrustInfo
	ResponseDays    int
	AppealText      string
	CSRFToken       string
	DebugEnabled    bool
}

// DeclarantHomeViewData is passed to declarant_home.html.
type DeclarantHomeViewData struct {
	Lang                 string
	CurrentNav           string
	LangSwitchQuery      string
	PageTitle            string
	User                 *model.User
	WRPs                 []*model.WalletRelyingParty
	Requests             []*model.Request
	PendingRequestsCount int
	// Unreadable is the line shown when some stored requests could not be read; empty otherwise.
	Unreadable       string
	ActiveCertsCount int
	ActiveWRPACCount int
	ActiveWRPRCCount int
	CSRFToken        string
	DebugEnabled     bool
}

// NewRequestViewData is passed to new_request.html.
type NewRequestViewData struct {
	BaseViewData
	CatalogAvailable         bool
	CatalogError             string
	CatalogAttestations      []catalogclient.AttestationSummary
	ExistingWRP              *model.WalletRelyingParty
	ExistingService          *model.WalletRelyingPartyService
	InitialCredentialsJSON   template.JS
	InitialProvidedDataJSON  template.JS
	AllowShortcut            bool
	ShortcutBlockedReason    string
	ExistingWRPValidatedDate string
	// NothingChanged is set when the page is shown again because a submitted change changed nothing.
	NothingChanged bool
	// FormError is the reason a submission was refused, when the page is shown again with what was
	// typed; RetainedFormJSON holds those values (never the file).
	FormError        string
	RetainedFormJSON template.JS
	// RetainedStep is the step of the form that holds the fault of a refused submission (0 for none).
	RetainedStep int
}

// RequestDetailViewData is passed to request_detail.html.
type RequestDetailViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	Request         *model.Request
	ResponseDays    int
	AppealText      string
	CSRFToken       string
	DebugEnabled    bool
	CanAbandon      bool   // the user may abandon the request
	CanRespond      bool   // the request waits for the user's answer to a request for more information
	HeldReason      string // why the change waits for an operator, in the language of the page; empty when it is not held
	// AppliedOutcome says which certificates an accepted or applied request issued ("both",
	// "wrpac", "wrprc", "none"); empty when it is not known.
	AppliedOutcome string
	// ActorLabels replaces, in the history, the user name of a member of staff
	// by their role when the viewer is not staff. A name that is not in the
	// map is shown as it is.
	ActorLabels map[string]string
	// PublishedComments are the comments that an operator published to the declarant, without the
	// name of their author.
	PublishedComments []PublishedComment
}

// PublishedComment is a comment of an operator shown on the page of a request.
type PublishedComment struct {
	At      time.Time
	Message string
}

// publishedComments returns the comments of a request that its declarants may read: those of
// staff that are not internal. A message that the history already shows (the request for more
// information) is not repeated.
func publishedComments(req *model.Request) []PublishedComment {
	var out []PublishedComment
nextComment:
	for _, c := range req.Comments {
		if c.IsInternal || !(strings.EqualFold(c.Role, model.RoleOperator) || strings.EqualFold(c.Role, model.RoleAdmin)) {
			continue
		}
		for _, entry := range req.History {
			if strings.Contains(entry.Comment, c.Message) {
				continue nextComment
			}
		}
		out = append(out, PublishedComment{At: c.At, Message: c.Message})
	}
	return out
}

// WRPRCViewItem holds presentation data for a WRPRC token.
type WRPRCViewItem struct {
	ID                   string
	ServiceID            string
	ServiceName          string
	IntendedUseID        string
	Purpose              string
	Status               string
	StatusIndex          int
	IssuedAt             time.Time
	ExpiresAt            time.Time
	RevokedAt            *time.Time
	WithdrawnByOperator  bool // revoked by an operator on its own: nothing replaced it
	DecodedJSON          string
	CredentialsJSON      string
	RawJWT               string
	IssuerInfoJSON       string
	IsIssuer             bool
	Entitlements         []string
	ProvidesAttestations []model.ProvidedAttestation
	DNSNames             []string
}

// ErrorPageViewData is passed to error.html.
type ErrorPageViewData struct {
	BaseViewData
	Title   string
	Message string
	Detail  string
	// BackURL leads back to the request that a refused action was about ("" for none).
	BackURL string
	// BackOrgURL leads back to the organisation that a refused action was about ("" for none).
	BackOrgURL string
}

// CertificatesViewData is passed to certificates.html.
type CertificatesViewData struct {
	Lang             string
	CurrentNav       string
	LangSwitchQuery  string
	PageTitle        string
	User             *model.User
	WRPs             []*model.WalletRelyingParty
	SelectedWRP      *model.WalletRelyingParty
	WRPACCert        *model.CertificateHistoryEntry
	WRPACDescription string
	SANDNSNames      []string
	KeyAvailable     bool
	WRPRCs           []WRPRCViewItem
	CSRFToken        string
	DebugEnabled     bool
	CanSelfSuspend   bool // suspension by the WRP offered
	CanSelfCancel    bool // cancellation by the WRP offered
	SuccessMsg       string
}

// DomainsViewData is passed to domains.html.
type DomainsViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	WRP             *model.WalletRelyingParty
	Service         *model.WalletRelyingPartyService
	SuccessMsg      string
	ErrorMsg        string
	CSRFToken       string
	DebugEnabled    bool // theme header shown to an administrator
}

// OIDCProviderItem represents an identity provider for the login view.
type OIDCProviderItem struct {
	ID   string
	Name string
}

// LoginViewData is passed to login.html.
type LoginViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	Users           []*model.User
	CSRFToken       string
	AuthMode        string
	OIDCProviders   []OIDCProviderItem
	DebugEnabled    bool // theme header shown to an administrator
}

// OperatorFileItem holds summary info for requests in the operator work queue.
type OperatorFileItem struct {
	RequestID      string
	Type           string
	WRPIdentifier  string
	LegalName      string
	SubmittedAt    time.Time
	SubmittedAtStr string
	ResponseDueAt  *time.Time
	DeadlineStr    string
	DaysRemaining  int
	Urgency        string // "NORMAL", "URGENT", "OVERDUE"
	Status         string
	WarningsCount  int
	AssignedTo     string
	IsMine         bool
	HeldReason     string // reason why the change waits for an operator, in the language of the page; empty when it is not held
}

// OperatorFileViewData is passed to operator_queue.html.
type OperatorFileViewData struct {
	Lang             string
	CurrentNav       string
	LangSwitchQuery  string
	PageTitle        string
	User             *model.User
	CurrentTab       string // "todo", "mine", "supplements", "all"
	Items            []OperatorFileItem
	CountTodo        int
	CountMine        int
	CountSupplements int
	CountAll         int
	OverdueAlerts    NoticeAlerts
	// Unreadable is the line shown when some stored requests could not be read; empty otherwise.
	Unreadable   string
	CSRFToken    string
	DebugEnabled bool
}

// DiffField represents a compared field between existing WRP and proposed WRP.
type DiffField struct {
	Label     string
	OldVal    string
	NewVal    string
	IsChanged bool
}

// OperatorInstructionViewData is passed to operator_review.html.
type OperatorInstructionViewData struct {
	Lang                     string
	CurrentNav               string
	LangSwitchQuery          string
	PageTitle                string
	User                     *model.User
	Request                  *model.Request
	HeldReason               string // why the change waits for an operator, in the language of the page; empty when it is not held
	ExistingWRP              *model.WalletRelyingParty
	HasVersionConflict       bool
	ConflictMessage          string
	DiffFields               []DiffField
	HasIdentityDiff          bool
	Trust                    TrustInfo
	DaysRemaining            int
	Urgency                  string
	Checks                   []model.CheckResult
	AppealText               string
	CSRFToken                string
	SuccessMsg               string
	ErrorMsg                 string
	ExistingWRPValidatedDate string
	ExistingWRPOperator      string
	OriginRequestID          string
	HasAnnex3Entitlement     bool
	DebugEnabled             bool
	// MeasuredUses lists the intended uses that accepting the request would issue a certificate for
	// although an operator withdrew a certificate of the same service: each needs a confirmation.
	MeasuredUses []MeasuredUseView
	// MeasureCase is what accepting the request does for them: "issue", "withheld" or "mixed"
	// (see measureCaseOf).
	MeasureCase string
	// MandateView says how the page shows the power of attorney: "statement" (the generated
	// statement, in a sandboxed frame), "image" (the uploaded image, in a sandboxed frame) or
	// "download" (a PDF or any other file: offered as a download, never framed).
	MandateView string
	// RetainedBox and RetainedText: the box of the decision form that was refused ("supplement" or
	// "refusal") and the text typed in it, shown again.
	RetainedBox, RetainedText string
}

// OperatorWRPViewData is passed to operator_wrp.html.
type OperatorWRPViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	WRP             *model.WalletRelyingParty
	ActiveWRPACs    int
	ActiveWRPRCs    int
	HeldRequests    []HeldRequestView // changes of the organisation that wait for an operator
	// LiftViews holds, by certificate identifier, what lifting each measure would sign.
	LiftViews map[string]LiftView
	// RenewalsHeld lists the renewals that the periodic job left as they are, for an operator.
	RenewalsHeld []RenewalHeldView
	// AccessCertificateBeyondRecord: the access certificate certifies more than the record holds.
	AccessCertificateBeyondRecord bool
	// RenewalBlockedReason: why the renewal of the registration certificates is blocked by the
	// access certificate; "" when it is not.
	RenewalBlockedReason string
	CSRFToken            string
	SuccessMsg           string
	ErrorMsg             string
	DebugEnabled         bool
	// EditableDomains: the organisation is registered, so a change of domain names is accepted.
	EditableDomains bool
}

// SurveillanceItem represents a declared intended use in the surveillance dashboard.
type SurveillanceItem struct {
	WRPIdentifier     string
	WRPLegalName      string
	WRPStatus         string
	ServiceIdentifier string
	ServiceTradeName  string
	IntendedUseID     string
	Purpose           string
	CredentialFormat  string
	CredentialType    string
	Claims            []model.Claim
	SensitiveClaims   []string
	HasSensitive      bool
	DeclaredAt        time.Time
}

// OperatorSurveillanceViewData is passed to operator_surveillance.html.
type OperatorSurveillanceViewData struct {
	Lang            string
	CurrentNav      string
	LangSwitchQuery string
	PageTitle       string
	User            *model.User
	Items           []SurveillanceItem
	TotalUses       int
	SensitiveCount  int
	CSRFToken       string
	DebugEnabled    bool
}

func (h *UIHandler) getTrustInfo() TrustInfo {
	info := TrustInfo{
		RegisterSignerCN: "DEMO Registrar Signer",
		WRPRCSignerCN:    "DEMO WRPRC Provider Signer 01",
		WRPACCACN:        "DEMO AC WRPAC",
	}
	if h.caLoader != nil {
		if h.caLoader.RegisterSigner != nil && h.caLoader.RegisterSigner.Certificate != nil {
			info.RegisterSignerCN = h.caLoader.RegisterSigner.Certificate.Subject.CommonName
			if len(h.caLoader.RegisterSigner.Chain) > 0 {
				info.RegisterSignerCA = h.caLoader.RegisterSigner.Chain[0].Subject.CommonName
			}
		}
		if h.caLoader.WRPACCA != nil && h.caLoader.WRPACCA.Certificate != nil {
			info.WRPACCACN = h.caLoader.WRPACCA.Certificate.Subject.CommonName
			if h.caLoader.WRPACCA.RootCert != nil {
				info.WRPACRootCN = h.caLoader.WRPACCA.RootCert.Subject.CommonName
			}
			info.WRPACSerial = fmt.Sprintf("%X", h.caLoader.WRPACCA.Certificate.SerialNumber)
			info.WRPACNotAfter = h.caLoader.WRPACCA.Certificate.NotAfter.Format("02/01/2006")
		}
		if h.caLoader.WRPRCSigner != nil && h.caLoader.WRPRCSigner.Certificate != nil {
			info.WRPRCSignerCN = h.caLoader.WRPRCSigner.Certificate.Subject.CommonName
			if len(h.caLoader.WRPRCSigner.Chain) > 0 {
				info.WRPRCSignerCA = h.caLoader.WRPRCSigner.Chain[0].Subject.CommonName
			}
			info.WRPRCSignerSerial = fmt.Sprintf("%X", h.caLoader.WRPRCSigner.Certificate.SerialNumber)
			info.WRPRCSignerNotAfter = h.caLoader.WRPRCSigner.Certificate.NotAfter.Format("02/01/2006")
		}
		if h.caLoader.WRPRCStatusSigner != nil && h.caLoader.WRPRCStatusSigner.Certificate != nil {
			info.WRPRCStatusCN = h.caLoader.WRPRCStatusSigner.Certificate.Subject.CommonName
		}
	}
	return info
}

// DefaultTheme is the theme used when none is selected.
const DefaultTheme = "idakto"

// Themes returns the names of the themes shipped in the binary, that is the
// directories of templates/themes, sorted.
func Themes() []string {
	entries, err := contentFS.ReadDir("templates/themes")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// resolveTheme returns the shipped theme named by mode: an empty value means
// the default theme, an unknown value is an error that names the setting and
// the accepted values.
func resolveTheme(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return DefaultTheme, nil
	}
	themes := Themes()
	for _, t := range themes {
		if t == mode {
			return mode, nil
		}
	}
	return "", fmt.Errorf("unknown theme %q in REGISTRAR_BRAND_MODE (brandMode): accepted values are %s", mode, strings.Join(themes, ", "))
}

// NewUIHandler creates and parses templates for the UIHandler. The theme is the
// optional brandMode argument, else REGISTRAR_BRAND_MODE, else the default
// theme; a value that is not a shipped theme is an error.
func NewUIHandler(repo repository.Repository, publicURL string, brandMode ...string) (*UIHandler, error) {
	mode := ""
	if len(brandMode) > 0 {
		mode = brandMode[0]
	}
	if strings.TrimSpace(mode) == "" {
		mode = os.Getenv("REGISTRAR_BRAND_MODE")
	}
	mode, err := resolveTheme(mode)
	if err != nil {
		return nil, err
	}

	h := &UIHandler{
		repo:       repo,
		publicURL:  strings.TrimRight(publicURL, "/"),
		brandMode:  mode,
		authMode:   "oidc",
		templates:  make(map[string]*template.Template),
		deployment: config.DefaultDeployment(),
	}
	def := config.DefaultConfig()
	h.retention = retentionDays{def.Security.KeyRetentionDays, def.SMTP.OutboxRetentionDays, def.SMTP.OutboxUndeliveredRetentionDays}

	if err := h.loadTemplates(); err != nil {
		return nil, err
	}

	return h, nil
}

// BrandMode returns the name of the active theme.
func (h *UIHandler) BrandMode() string {
	return h.brandMode
}

// SetBrandMode switches the active theme and reloads templates. A value that is
// not a shipped theme is an error and leaves the active theme unchanged.
func (h *UIHandler) SetBrandMode(mode string) error {
	mode, err := resolveTheme(mode)
	if err != nil {
		return err
	}
	h.brandMode = mode
	return h.loadTemplates()
}

// TemplateFuncNames returns the names of the template functions (template
// analysis, pkg/i18n/lint).
func TemplateFuncNames() []string {
	var out []string
	for n := range (&UIHandler{}).funcMap() {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// funcMap returns the template functions.
func (h *UIHandler) funcMap() template.FuncMap {
	return template.FuncMap{
		// Translation: T and TN return the text of a key of the catalogue
		// (pkg/i18n); Tr is an alias of T.
		"T":  tmplT,
		"TN": tmplTN,
		"Tr": tmplT,
		// TOr: translation of the key if it is in the catalogue, otherwise the
		// fallback (text stored with the data, for example the title of a check).
		"TOr": func(lang any, key string, fallback any, args ...any) any {
			if i18n.Has(key) {
				return tmplT(lang, key, args...)
			}
			return fallback
		},
		"jsT": func(lang any, prefix string) map[string]string {
			return i18n.Default().Prefix(langOf(lang), prefix)
		},
		"asciiForm":      asciiForm,
		"certAddresses":  certAddresses,
		"date":           dateFunc(i18n.StyleDate),
		"datetime":       dateFunc(i18n.StyleDateTime),
		"datetimeSec":    dateFunc(i18n.StyleDateTimeSec),
		"dayMonth":       dateFunc(i18n.StyleDayMonth),
		"dateLong":       dateFunc(i18n.StyleLong),
		"dateLongTime":   dateFunc(i18n.StyleLongTime),
		"num":            numFunc,
		"historyComment": func(lang any, comment string) string { return historyComment(langOf(lang), comment) },
		"statusLabel": func(lang any, status any) string {
			if status == nil {
				return ""
			}
			return StatusLabel(langOf(lang), fmt.Sprint(status))
		},
		// wrpStatus is the stored status of an organisation in the spelling the software writes
		// (REGISTERED, SUSPENDED, CANCELLED): the templates compare that, never the stored text.
		"wrpStatus": model.CanonicalWRPStatus,
		"wrpStatusLabel": func(lang any, status any) string {
			if status == nil {
				return ""
			}
			return WRPStatusLabel(langOf(lang), fmt.Sprint(status))
		},
		"requestType": func(lang any, typ any) string {
			return RequestTypeLabel(langOf(lang), fmt.Sprint(typ))
		},
		"pickLang": func(lang any, values []model.LanguageString) string {
			return PickLang(langOf(lang), values)
		},
		"userStatusLabel": func(lang any, status any) string {
			return UserStatusLabel(langOf(lang), fmt.Sprint(status))
		},
		"country": func(lang any, code any) string {
			return CountryName(langOf(lang), fmt.Sprint(code))
		},
		"identifierTypes": IdentifierTypeOptions,
		"langs":           func(current any) []LangOption { return h.langOptions(langOf(current)) },
		"langHref":        langHref,
		"siteTitle":       func(lang any) string { return h.SiteTitle(langOf(lang)) },
		"countryName":     func(lang any) string { return h.CountryName(langOf(lang)) },
		"deployment":      func() config.DeploymentConfig { return h.deployment },
		"TrEntitlement": func(lang any, ent any) string {
			return TrEntitlement(langOf(lang), fmt.Sprint(ent))
		},
		"TrClaim": func(lang any, path any) string { return TrClaim(langOf(lang), path) },
		"TrCredentialType": func(lang any, t any) string {
			return TrCredentialType(langOf(lang), fmt.Sprint(t))
		},
		"dict": func(values ...any) (map[string]any, error) {
			if len(values)%2 != 0 {
				return nil, fmt.Errorf("invalid dict call: odd number of arguments (%d)", len(values))
			}
			d := make(map[string]any, len(values)/2)
			for i := 0; i < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					return nil, fmt.Errorf("dict keys must be strings, got %T", values[i])
				}
				d[key] = values[i+1]
			}
			return d, nil
		},
		// hashPrefix: the first 12 characters of an audit log hash, without
		// error if it is shorter or empty.
		"hashPrefix": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"cond": func(condition bool, ifTrue, ifFalse any) any {
			if condition {
				return ifTrue
			}
			return ifFalse
		},
		// isStaff: operator or administrator, from the roles of pkg/model.
		"isStaff": func(u *model.User) bool { return auth.IsStaff(u) },
		// csrfToken: the CSRF token of the page's view (the sign-out button of the layouts).
		"csrfToken": func(view any) string { return viewString(view, "CSRFToken") },
	}
}

func (h *UIHandler) loadTemplates() error {
	funcMap := h.funcMap()

	pages := []string{
		"home.html",
		"services.html",
		"service_detail.html",
		"wrp_detail.html",
		"trust.html",
		"registration_policy.html",
		"policies_general_access.html",
		"login.html",
		"declarant_home.html",
		"new_request.html",
		"request_detail.html",
		"certificates.html",
		"domains.html",
		"operator_queue.html",
		"operator_review.html",
		"operator_wrp.html",
		"operator_surveillance.html",
		"accessibility.html",
		"legal_notice.html",
		"personal_data.html",
		"cookies.html",
		"admin_accounts.html",
		"admin_oidc.html",
		"admin_audit.html",
		"admin_debug.html",
		"admin_debug_preview.html",
		"error.html",
	}

	themePattern := "templates/themes/" + h.brandMode + "/*.html"
	for _, page := range pages {
		tmpl, err := template.New("layout").Funcs(funcMap).ParseFS(contentFS, themePattern, "templates/shared/*.html", "templates/"+page)
		if err != nil {
			return fmt.Errorf("parsing template %s (theme %s): %w", page, h.brandMode, err)
		}
		h.templates[page] = tmpl
	}
	return nil
}

// noListingFS serves files and nothing else: a directory is reported as missing,
// so the file server neither lists its content nor serves its index.
type noListingFS struct{ fs.FS }

func (f noListingFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if info, err := file.Stat(); err != nil || info.IsDir() {
		_ = file.Close()
		return nil, fs.ErrNotExist
	}
	return file, nil
}

// StaticHandler serves embedded static files with strict theme isolation.
func (h *UIHandler) StaticHandler() http.Handler {
	staticSub, err := fs.Sub(contentFS, "static")
	if err != nil {
		log.Fatalf("sub filesystem error: %v", err)
	}
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(noListingFS{staticSub})))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/static/")
		// Theme isolation: only the assets of the active theme are served.
		for _, theme := range Themes() {
			if theme != h.brandMode && strings.HasPrefix(path, theme+"/") {
				http.NotFound(w, r)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}

// HandleLogo serves logo-idakto.png at root.
func (h *UIHandler) HandleLogo(w http.ResponseWriter, r *http.Request) {
	data, err := contentFS.ReadFile("static/logo-idakto.png")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(data)
}

// buildLangSwitchQuery preserves existing query params while stripping 'lang'.
func buildLangSwitchQuery(r *http.Request) string {
	q := r.URL.Query()
	q.Del("lang")
	encoded := q.Encode()
	if encoded != "" {
		return encoded + "&"
	}
	return ""
}

func isStatusMatch(entityStatus, filterStatus string) bool {
	if filterStatus == "" || strings.EqualFold(filterStatus, "ALL") {
		return true
	}
	st := strings.ToUpper(strings.TrimSpace(entityStatus))
	f := strings.ToUpper(strings.TrimSpace(filterStatus))

	switch f {
	case "ACTIVE":
		return st == "ACTIVE" || st == "REGISTERED"
	case "SUSPENDED":
		return st == "SUSPENDED"
	case "REVOKED":
		return st == "REVOKED" || st == "CANCELLED"
	default:
		return st == f
	}
}

func normalizeStatus(entityStatus string) string {
	st := strings.ToUpper(strings.TrimSpace(entityStatus))
	switch st {
	case "REGISTERED", "ACTIVE":
		return "ACTIVE"
	case "SUSPENDED":
		return "SUSPENDED"
	case "CANCELLED", "REVOKED":
		return "REVOKED"
	default:
		if st == "" {
			return "ACTIVE"
		}
		return st
	}
}

// HandleHome serves GET /
func (h *UIHandler) HandleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		h.pageNotFound(w, r)
		return
	}

	lang := h.lang(r)
	wrps, err := h.register(r.Context())
	if err != nil {
		h.httpError(w, r, http.StatusServiceUnavailable, "server.error.register_unavailable")
		return
	}

	activeWRPs := 0
	serviceCount := 0
	iuseCount := 0

	for _, wItem := range wrps {
		if normalizeStatus(wItem.Status) == "ACTIVE" {
			activeWRPs++
		}
		for _, s := range wItem.Services {
			if normalizeStatus(s.Status) == "ACTIVE" {
				serviceCount++
				iuseCount += len(s.IntendedUses)
			}
		}
	}

	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "home",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       Tr(lang, "common.nav_home"),
		Stats: StatsData{
			WRPCount:         activeWRPs,
			ServiceCount:     serviceCount,
			IntendedUseCount: iuseCount,
		},
		DebugEnabled: h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "home.html", data)
}

// HandleServices serves GET /services
func (h *UIHandler) HandleServices(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	q := r.URL.Query()

	// Default status to ACTIVE if parameter is not present
	statusParam := "ACTIVE"
	if _, ok := q["status"]; ok {
		statusParam = strings.TrimSpace(q.Get("status"))
	}

	filters := ServiceFilterParams{
		Query:        strings.TrimSpace(q.Get("q")),
		Entitlement:  strings.TrimSpace(q.Get("entitlement")),
		Credential:   strings.TrimSpace(q.Get("credential")),
		Attribute:    strings.TrimSpace(q.Get("attribute")),
		Status:       statusParam,
		Intermediary: strings.TrimSpace(q.Get("intermediary")),
		Sort:         strings.TrimSpace(q.Get("sort")),
	}

	wrps, err := h.register(r.Context())
	if err != nil {
		h.httpError(w, r, http.StatusServiceUnavailable, "server.error.register_unavailable")
		return
	}

	var allServices []ServiceListItem
	for _, wrp := range wrps {
		// Filter by WRP status if requested
		if !isStatusMatch(wrp.Status, filters.Status) {
			continue
		}

		for _, srv := range wrp.Services {
			// Filter by text query
			if filters.Query != "" {
				queryL := strings.ToLower(filters.Query)
				matches := strings.Contains(strings.ToLower(srv.ServiceTradeName), queryL) ||
					strings.Contains(strings.ToLower(srv.ServiceIdentifier), queryL) ||
					strings.Contains(strings.ToLower(wrp.LegalName), queryL) ||
					strings.Contains(strings.ToLower(wrp.TradeName), queryL) ||
					strings.Contains(strings.ToLower(wrp.Identifier), queryL)
				if !matches {
					continue
				}
			}

			// Filter by entitlement
			if filters.Entitlement != "" {
				hasEnt := false
				for _, ent := range srv.Entitlements {
					if strings.EqualFold(ent, filters.Entitlement) {
						hasEnt = true
						break
					}
				}
				if !hasEnt {
					continue
				}
			}

			// Filter by intermediary
			if filters.Intermediary == "yes" && len(srv.ServedWRPServices) == 0 {
				continue
			} else if filters.Intermediary == "no" && len(srv.ServedWRPServices) > 0 {
				continue
			}

			// Summarize requested credentials and filter by credential/attribute
			var summary []DataSummaryPill
			matchesCredFilter := (filters.Credential == "")
			matchesAttrFilter := (filters.Attribute == "")

			for _, iuse := range srv.IntendedUses {
				for _, cred := range iuse.Credentials {
					credName := TrCredentialType(lang, cred.Type)
					if filters.Credential != "" {
						if strings.Contains(strings.ToLower(cred.Type), strings.ToLower(filters.Credential)) {
							matchesCredFilter = true
						}
					}

					var claimLabels []string
					for _, c := range cred.Claims {
						cLabel := TrClaim(lang, c.Path)
						claimLabels = append(claimLabels, cLabel)
						if filters.Attribute != "" {
							if c.MatchesPath(filters.Attribute) ||
								strings.Contains(strings.ToLower(cLabel), strings.ToLower(filters.Attribute)) {
								matchesAttrFilter = true
							}
						}
					}

					summary = append(summary, DataSummaryPill{
						CredentialName: credName,
						ClaimsCount:    len(cred.Claims),
						ClaimsSummary:  strings.Join(claimLabels, ", "),
					})
				}
			}

			if !matchesCredFilter || !matchesAttrFilter {
				continue
			}

			// Status priority: service status or WRP status
			srvStatus := normalizeStatus(srv.Status)
			if srv.Status == "" {
				srvStatus = normalizeStatus(wrp.Status)
			}

			allServices = append(allServices, ServiceListItem{
				WRPIntId:          wrp.Identifier,
				WRPName:           wrp.LegalName,
				WRPOrgId:          wrp.OrganizationIdentifier,
				Country:           wrp.Country,
				IsPSB:             wrp.IsPSB,
				ServiceIdentifier: srv.ServiceIdentifier,
				ServiceTradeName:  srv.ServiceTradeName,
				Entitlements:      srv.Entitlements,
				DataSummary:       summary,
				Status:            srvStatus,
			})
		}
	}

	// Sorting
	if filters.Sort == "date" {
		// By date descending (or stable)
	} else {
		// Default: by ServiceTradeName alphabetically
		sort.Slice(allServices, func(i, j int) bool {
			return strings.ToLower(allServices[i].ServiceTradeName) < strings.ToLower(allServices[j].ServiceTradeName)
		})
	}

	// Pagination (10 items per page)
	pageSize := 10
	totalServices := len(allServices)
	totalPages := (totalServices + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}

	page := 1
	if pStr := q.Get("page"); pStr != "" {
		if pVal, err := strconv.Atoi(pStr); err == nil && pVal >= 1 {
			page = pVal
		}
	}
	if page > totalPages {
		page = totalPages
	}

	start := (page - 1) * pageSize
	end := start + pageSize
	if start > totalServices {
		start = totalServices
	}
	if end > totalServices {
		end = totalServices
	}
	pageServices := allServices[start:end]

	var pageItems []PageItem
	for i := 1; i <= totalPages; i++ {
		pageItems = append(pageItems, PageItem{
			Number:    i,
			IsCurrent: i == page,
		})
	}

	// Build queryString preserving search params
	qCopy := url.Values{}
	for k, v := range q {
		if k != "page" {
			qCopy[k] = v
		}
	}
	if qCopy.Get("lang") == "" {
		qCopy.Set("lang", lang)
	}

	viewData := ServicesViewData{
		Lang:            lang,
		CurrentNav:      "services",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       Tr(lang, "common.nav_services"),
		User:            auth.UserFromContext(r.Context()),
		Services:        pageServices,
		TotalServices:   totalServices,
		CurrentPage:     page,
		TotalPages:      totalPages,
		PrevPage:        page - 1,
		NextPage:        page + 1,
		Pages:           pageItems,
		QueryString:     qCopy.Encode(),
		Filters:         filters,
		DebugEnabled:    h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "services.html", viewData)
}

// HandleServiceDetail serves GET /services/{wrp}/{service}
func (h *UIHandler) HandleServiceDetail(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 3 {
		h.pageNotFound(w, r)
		return
	}
	wrpID := parts[1]
	srvID := parts[2]

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil {
		h.pageNotFound(w, r)
		return
	}

	var matchedSrv *model.WalletRelyingPartyService
	for _, s := range wrp.Services {
		if strings.EqualFold(s.ServiceIdentifier, srvID) {
			sCopy := s
			matchedSrv = &sCopy
			break
		}
	}
	if matchedSrv == nil {
		h.pageNotFound(w, r)
		return
	}

	// Service description in target language
	desc := ""
	for _, d := range matchedSrv.ServiceDescription {
		if strings.EqualFold(d.Lang, lang) {
			desc = d.Value
			break
		}
	}
	if desc == "" && len(matchedSrv.ServiceDescription) > 0 {
		desc = matchedSrv.ServiceDescription[0].Value
	}

	// Build friendly intended use structure with human-readable claim display names
	var iuseList []IntendedUseDetail
	for _, u := range matchedSrv.IntendedUses {
		purpose := ""
		for _, p := range u.Purpose {
			if strings.EqualFold(p.Lang, lang) {
				purpose = p.Value
				break
			}
		}
		if purpose == "" && len(u.Purpose) > 0 {
			purpose = u.Purpose[0].Value
		}

		var credList []CredentialDetail
		for _, c := range u.Credentials {
			var claimList []ClaimDetail
			for _, cl := range c.Claims {
				dispName := ""
				for _, dl := range cl.DisplayName {
					if strings.EqualFold(dl.Lang, lang) {
						dispName = dl.Value
						break
					}
				}
				if dispName == "" {
					dispName = TrClaim(lang, cl.Path)
				}
				claimList = append(claimList, ClaimDetail{
					Path:        cl.DisplayPath(),
					DisplayName: dispName,
				})
			}
			credList = append(credList, CredentialDetail{
				TypeName: TrCredentialType(lang, c.Type),
				Format:   c.Format,
				Claims:   claimList,
			})
		}

		iuseList = append(iuseList, IntendedUseDetail{
			ID:               u.IntendedUseID,
			Purpose:          purpose,
			PrivacyPolicyURI: u.PrivacyPolicy.PolicyURI,
			Credentials:      credList,
		})
	}

	// SANITIZE: Strictly clean any sensitive fields before passing to view
	cleanWRP := *wrp
	cleanWRP.PostalAddress = nil
	cleanWRP.LegalRepresentative = nil
	cleanWRP.StatusHistory = nil
	cleanWRP.Status = normalizeStatus(cleanWRP.Status)

	// Find active or latest WRPAC certificate and render OpenSSL text
	var wrpacSerial string
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && (c.Status == "VALID" || wrpacSerial == "") {
			wrpacSerial = c.SerialHex
			if c.Status == "VALID" {
				break
			}
		}
	}
	wrpacDesc := ""
	if wrpacSerial != "" {
		if certPEM, err := h.repo.GetWRPACCert(wrp.Identifier, wrpacSerial); err == nil && len(certPEM) > 0 {
			wrpacDesc = crypto.FormatCertOpenSSLText(certPEM)
		}
	}

	viewData := ServiceDetailViewData{
		Lang:                lang,
		CurrentNav:          "services",
		LangSwitchQuery:     buildLangSwitchQuery(r),
		PageTitle:           matchedSrv.ServiceTradeName,
		User:                auth.UserFromContext(r.Context()),
		WRP:                 &cleanWRP,
		Service:             matchedSrv,
		ServiceDescriptions: desc,
		IntendedUses:        iuseList,
		WRPACDescription:    wrpacDesc,
		DebugEnabled:        h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "service_detail.html", viewData)
}

// HandleWRPDetail serves GET /wrp/{id} in HTML for browser requests.
func (h *UIHandler) HandleWRPDetail(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	wrpID := strings.TrimPrefix(r.URL.Path, "/wrp/")
	// Strip any query
	if idx := strings.Index(wrpID, "?"); idx != -1 {
		wrpID = wrpID[:idx]
	}

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil {
		h.pageNotFound(w, r)
		return
	}

	var services []ServiceListItem
	for _, srv := range wrp.Services {
		var summary []DataSummaryPill
		for _, iuse := range srv.IntendedUses {
			for _, cred := range iuse.Credentials {
				credName := TrCredentialType(lang, cred.Type)
				var claimLabels []string
				for _, c := range cred.Claims {
					claimLabels = append(claimLabels, TrClaim(lang, c.Path))
				}
				summary = append(summary, DataSummaryPill{
					CredentialName: credName,
					ClaimsCount:    len(cred.Claims),
					ClaimsSummary:  strings.Join(claimLabels, ", "),
				})
			}
		}

		srvStatus := srv.Status
		if srvStatus == "" {
			srvStatus = wrp.Status
		}

		services = append(services, ServiceListItem{
			WRPIntId:          wrp.Identifier,
			WRPName:           wrp.LegalName,
			WRPOrgId:          wrp.OrganizationIdentifier,
			Country:           wrp.Country,
			IsPSB:             wrp.IsPSB,
			ServiceIdentifier: srv.ServiceIdentifier,
			ServiceTradeName:  srv.ServiceTradeName,
			Entitlements:      srv.Entitlements,
			DataSummary:       summary,
			Status:            srvStatus,
		})
	}

	// SANITIZE: Strictly clean any sensitive fields before passing to view
	cleanWRP := *wrp
	cleanWRP.PostalAddress = nil
	cleanWRP.LegalRepresentative = nil
	cleanWRP.StatusHistory = nil
	cleanWRP.Status = normalizeStatus(cleanWRP.Status)

	viewData := WRPDetailViewData{
		Lang:            lang,
		CurrentNav:      "services",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       cleanWRP.LegalName,
		WRP:             &cleanWRP,
		Services:        services,
		DebugEnabled:    h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "wrp_detail.html", viewData)
}

// HandleTrust serves GET /trust
func (h *UIHandler) HandleTrust(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "trust",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       Tr(lang, "common.nav_trust"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "trust.html", data)
}

// HandleRegistrationPolicy serves GET /registration-policy
func (h *UIHandler) HandleRegistrationPolicy(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	respDays := h.policyCfg.ResponseDays
	if respDays <= 0 {
		respDays = 10
	}
	appealText := h.getAppealText(lang)

	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "policy",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       Tr(lang, "common.nav_policy"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		ResponseDays:    respDays,
		AppealText:      appealText,
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "registration_policy.html", data)
}

// HandleGeneralAccessPolicy serves GET /policies/general-access
func (h *UIHandler) HandleGeneralAccessPolicy(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "policy",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       Tr(lang, "common.nav_general_access"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "policies_general_access.html", data)
}

// HandleAccessibility serves GET /accessibility (accessibility statement)
func (h *UIHandler) HandleAccessibility(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "accessibility",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.accessibility"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "accessibility.html", data)
}

// HandleLegalNotice serves GET /legal-notice
func (h *UIHandler) HandleLegalNotice(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "legal-notice",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.legal_notice"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "legal_notice.html", data)
}

// HandlePersonalData serves GET /personal-data (RGPD)
func (h *UIHandler) HandlePersonalData(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	data := BaseViewData{
		Lang:            lang,
		CurrentNav:      "personal-data",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.personal_data"),
		User:            auth.UserFromContext(r.Context()),
		Trust:           h.getTrustInfo(),
		DebugEnabled:    h.DebugEnabled(),
	}
	ttl, idle := h.sessionDurations()
	h.renderTemplate(w, r, "personal_data.html", PersonalDataViewData{
		BaseViewData:         data,
		SessionMax:           DurationLabel(lang, ttl),
		SessionIdle:          DurationLabel(lang, idle),
		KeyRetention:         retentionLabel(lang, h.retention.key),
		DeliveredRetention:   retentionLabel(lang, h.retention.delivered),
		UndeliveredRetention: retentionLabel(lang, h.retention.undelivered),
	})
}

// PersonalDataViewData is the data of the personal-data page: the retention periods and the
// session durations of the configuration, already written in the page language.
type PersonalDataViewData struct {
	BaseViewData
	KeyRetention         string
	DeliveredRetention   string
	UndeliveredRetention string
	SessionMax           string
	SessionIdle          string
}

// retentionLabel writes a retention period given in days, or "no time limit" for 0.
func retentionLabel(lang string, days int) string {
	if days <= 0 {
		return i18n.T(lang, "legal.privacy.retention_none")
	}
	return i18n.N(lang, "legal.privacy.retention_days", days)
}

// HandleCookies serves GET /cookies
func (h *UIHandler) HandleCookies(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	ttl, idle := h.sessionDurations()
	data := CookiesViewData{
		BaseViewData: BaseViewData{
			Lang:            lang,
			CurrentNav:      "cookies",
			LangSwitchQuery: buildLangSwitchQuery(r),
			PageTitle:       i18n.T(lang, "server.title.cookies"),
			User:            auth.UserFromContext(r.Context()),
			Trust:           h.getTrustInfo(),
			DebugEnabled:    h.DebugEnabled(),
		},
		OIDCSessionMax:  DurationLabel(lang, ttl),
		OIDCSessionIdle: DurationLabel(lang, idle),
	}
	h.renderTemplate(w, r, "cookies.html", data)
}

// CookiesViewData is the data of the cookies page, with the OIDC session
// durations of the configuration, already written in the page language.
type CookiesViewData struct {
	BaseViewData
	OIDCSessionMax  string
	OIDCSessionIdle string
}

// DurationLabel writes a duration given in minutes in the language: in hours
// when it is a whole number of hours, otherwise in minutes.
func DurationLabel(lang string, minutes int) string {
	if minutes > 0 && minutes%60 == 0 {
		return i18n.N(lang, "legal.cookies.duration_hours", minutes/60)
	}
	return i18n.N(lang, "legal.cookies.duration_minutes", minutes)
}

// HandleLogin serves GET /login and POST /login (mock authentication)
func (h *UIHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)

	if r.Method == http.MethodPost {
		// Defense in depth: forbid local mock login if authMode is not mock
		if h.AuthMode() != "mock" {
			h.httpError(w, r, http.StatusForbidden, "server.login.local_disabled")
			return
		}

		if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
			h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
			return
		}
		username := strings.TrimSpace(r.FormValue("username"))
		if username != "" && h.authSvc != nil {
			tokenStr, signedIn, err := h.authSvc.Authenticate(username)
			if err == nil {
				http.SetCookie(w, &http.Cookie{
					Name:     "session_token",
					Value:    tokenStr,
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
					SameSite: http.SameSiteStrictMode,
					MaxAge:   86400,
				})
				http.Redirect(w, r, model.PortalPath(signedIn.Role)+"?lang="+lang, http.StatusSeeOther)
				return
			}
		}
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	var users []*model.User
	if h.AuthMode() == "mock" {
		users, _ = h.repo.ListUsers()
	}

	var oidcProviders []OIDCProviderItem
	if h.oidcCfg != nil {
		for id, p := range h.oidcCfg.Providers {
			if p.Enabled {
				name := p.Name
				if name == "" {
					name = id
				}
				oidcProviders = append(oidcProviders, OIDCProviderItem{
					ID:   id,
					Name: name,
				})
			}
		}
	}

	data := LoginViewData{
		Lang:            lang,
		CurrentNav:      "login",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.login"),
		User:            auth.UserFromContext(r.Context()),
		Users:           users,
		CSRFToken:       csrfToken,
		AuthMode:        h.AuthMode(),
		OIDCProviders:   oidcProviders,
		DebugEnabled:    h.DebugEnabled(),
	}
	h.renderTemplate(w, r, "login.html", data)
}

// historyActorLabels names the staff who acted on a request by their role, for a
// viewer who is not staff: a declarant is told what the registrar did, not which
// of its people did it.
func (h *UIHandler) historyActorLabels(lang string, viewer *model.User, req *model.Request) map[string]string {
	if auth.IsStaff(viewer) {
		return nil
	}
	labels := map[string]string{}
	for _, entry := range req.History {
		if _, done := labels[entry.By]; done || entry.By == "" || entry.By == "system" {
			continue
		}
		if u, err := h.repo.GetUser(entry.By); err == nil && u != nil && auth.IsStaff(u) {
			labels[entry.By] = i18n.T(lang, "admin.role."+strings.ToLower(u.Role))
		}
	}
	return labels
}

// RequireCSRF wraps a state-changing handler: the request must carry the CSRF
// token of its session (form field or X-CSRF-Token header).
func (h *UIHandler) RequireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.authSvc == nil || !h.authSvc.ValidateRequestCSRF(r) {
			h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
			return
		}
		next(w, r)
	}
}

// HandleLogoutPage serves GET /logout. Signing out is a POST with the CSRF
// token (RequireCSRF); a GET changes nothing and only goes to the home page, so
// that a link or a redirect from another site cannot sign a user out.
func (h *UIHandler) HandleLogoutPage(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/?lang="+url.QueryEscape(h.lang(r)), http.StatusSeeOther)
}

// HandleLogout ends the session in mock sign-in mode (POST /logout).
func (h *UIHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
}

// HandleDeclarantHome serves GET /declarant (declarant dashboard)
func (h *UIHandler) HandleDeclarantHome(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}

	allWRPs, _, err := h.repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		// An empty list would tell the declarant that the organisation does not exist.
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.wrps_read_error")
		return
	}
	var userWRPs []*model.WalletRelyingParty
	for _, wrp := range allWRPs {
		if auth.CanAccessWRP(user, wrp.Identifier) {
			userWRPs = append(userWRPs, wrp)
		}
	}

	allReqs, unreadable, err := h.listRequestsCounting(repository.RequestFilter{})
	if err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.requests_read_error")
		return
	}
	var userReqs []*model.Request
	pendingCount := 0
	for _, req := range allReqs {
		if auth.CanAccessRequest(user, req) {
			userReqs = append(userReqs, req)
			if req.Status == model.ReqStatusUnderReview || req.Status == model.ReqStatusSubmitted {
				pendingCount++
			}
		}
	}

	activeCertsCount := 0
	activeWRPACCount := 0
	activeWRPRCCount := 0
	for _, wrp := range userWRPs {
		if status := model.CanonicalWRPStatus(wrp.Status); status == model.WRPStatusSuspended || status == model.WRPStatusCancelled {
			continue
		}
		for _, c := range wrp.Certificates {
			if c.Status == "VALID" {
				activeCertsCount++
				if c.Type == "WRPAC" {
					activeWRPACCount++
				} else if c.Type == "WRPRC" {
					activeWRPRCCount++
				}
			}
		}
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	data := DeclarantHomeViewData{
		Lang:                 lang,
		CurrentNav:           "declarant",
		LangSwitchQuery:      buildLangSwitchQuery(r),
		PageTitle:            i18n.T(lang, "server.title.declarant_portal"),
		User:                 user,
		WRPs:                 userWRPs,
		Requests:             userReqs,
		PendingRequestsCount: pendingCount,
		Unreadable:           unreadableRequestsNotice(lang, unreadable),
		ActiveCertsCount:     activeCertsCount,
		ActiveWRPACCount:     activeWRPACCount,
		ActiveWRPRCCount:     activeWRPRCCount,
		CSRFToken:            csrfToken,
		DebugEnabled:         h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "declarant_home.html", data)
}

func (h *UIHandler) renderTemplate(w http.ResponseWriter, r *http.Request, page string, data any) {
	h.renderTemplateStatus(w, r, page, data, http.StatusOK)
}

// renderTemplateStatus renders a page with the given status (the form shown again after a refusal
// answers with the status of the refusal).
func (h *UIHandler) renderTemplateStatus(w http.ResponseWriter, r *http.Request, page string, data any, status int) {
	tmpl, ok := h.templates[page]
	if !ok {
		log.Printf("[UI] Template not found: %s", page)
		lang := h.lang(r)
		h.renderErrorPage(w, r, http.StatusInternalServerError, i18n.T(lang, "server.error.internal_title"), i18n.T(lang, "server.error.template_not_found"), i18n.T(lang, "server.error.template_not_loaded", page))
		return
	}

	h.rememberLang(w, r)
	data = withPageDefaults(r, data)
	data = h.withSignOutToken(r, data)

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		log.Printf("[UI] Error rendering template %s: %v", page, err)
		lang := h.lang(r)
		h.renderErrorPage(w, r, http.StatusInternalServerError, i18n.T(lang, "server.error.render_title"), i18n.T(lang, "server.error.render_message"), "")
		return
	}

	h.writeHTMLPage(w, r, status, buf.Bytes())
}

// withSignOutToken gives the layout the CSRF token of the session of a signed-in
// user, for the sign-out button that every page of the layout shows. A page that
// already carries a token keeps it. The token is derived from the cookie that
// authenticated the request, the one pkg/auth validates: a "session_token" cookie
// planted next to an OIDC session decides nothing.
func (h *UIHandler) withSignOutToken(r *http.Request, data any) any {
	if h.authSvc == nil || auth.UserFromContext(r.Context()) == nil {
		return data
	}
	session := auth.SessionCookieValue(r)
	if session == "" {
		return data
	}
	return withStringField(data, "CSRFToken", h.authSvc.GenerateCSRFToken(session))
}

// RenderTemplateForTest exposes buffered template rendering for package tests.
func (h *UIHandler) RenderTemplateForTest(w http.ResponseWriter, r *http.Request, page string, data any) {
	h.renderTemplate(w, r, page, data)
}

func (h *UIHandler) renderErrorPage(w http.ResponseWriter, r *http.Request, statusCode int, title, message, detail string) {
	user := auth.UserFromContext(r.Context())
	data := ErrorPageViewData{
		BaseViewData: BaseViewData{
			Lang:            h.lang(r),
			CurrentNav:      "",
			LangSwitchQuery: buildLangSwitchQuery(r),
			PageTitle:       title,
			User:            user,
			DebugEnabled:    h.DebugEnabled(),
		},
		Title:      title,
		Message:    message,
		Detail:     detail,
		BackURL:    backToRequest(r),
		BackOrgURL: backToOrganisation(r),
	}
	if tmpl, ok := h.templates["error.html"]; ok {
		var buf bytes.Buffer
		// The layout carries a sign-out form: it needs the CSRF token here too.
		err := tmpl.ExecuteTemplate(&buf, "layout", h.withSignOutToken(r, data))
		if err == nil {
			h.writeHTMLPage(w, r, statusCode, buf.Bytes())
			return
		}
		log.Printf("[UI] Error rendering template error.html: %v", err)
	}
	http.Error(w, message, statusCode)
}

// IdentifierTypes lists the types of identifier a declarant can pick when registering an
// organisation. The registration page builds its list from it and the server accepts no other
// type (organisations already registered keep whatever type they have: it is read, never
// checked against this list).
var IdentifierTypes = []string{"SIREN", "VAT", "LEI", "EORI", "EUID", "EXCISE", "TAX", "OTHER"}

// IdentifierTypeOption is one entry of the list of identifier types shown by the registration page.
type IdentifierTypeOption struct {
	Code     string
	LabelKey string
}

// IdentifierTypeOptions returns the entries of IdentifierTypes with the catalogue key of their label.
func IdentifierTypeOptions() []IdentifierTypeOption {
	out := make([]IdentifierTypeOption, 0, len(IdentifierTypes))
	for _, t := range IdentifierTypes {
		out = append(out, IdentifierTypeOption{Code: t, LabelKey: "newreq.identity.id_type_" + strings.ToLower(t)})
	}
	return out
}

// IsIdentifierType reports whether idType (any case) is one of IdentifierTypes.
func IsIdentifierType(idType string) bool {
	idType = strings.ToUpper(strings.TrimSpace(idType))
	for _, t := range IdentifierTypes {
		if t == idType {
			return true
		}
	}
	return false
}

// NormalizeIdentifier normalizes country, idType and raw value according to rules. A missing
// type, or a type that is not in IdentifierTypes, is refused.
func NormalizeIdentifier(country, idType, rawVal string) (string, string, error) {
	val := strings.TrimSpace(rawVal)
	val = strings.ReplaceAll(val, " ", "")
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		country = "FR"
	}
	idType = strings.ToUpper(strings.TrimSpace(idType))
	if idType == "" {
		return "", "", i18n.M("server.declarant.identifier_type_required")
	}
	if !IsIdentifierType(idType) {
		return "", "", i18n.M("server.declarant.identifier_type_unknown")
	}

	upperVal := strings.ToUpper(val)
	if strings.HasPrefix(upperVal, fmt.Sprintf("%s-%s-", country, idType)) ||
		strings.HasPrefix(upperVal, "FR-SIREN-") ||
		strings.HasPrefix(upperVal, "FR-NTR-") {
		// Deferred message: Error() returns the English text, the UI translates it.
		return "", "", i18n.M("server.declarant.identifier_prefixed", idType)
	}

	if country == "FR" && (idType == "SIREN" || idType == "NTR") {
		if strings.HasPrefix(upperVal, "FR") {
			val = val[2:]
		}
	}

	identifier := fmt.Sprintf("%s-%s-%s", country, idType, val)
	return val, identifier, nil
}

// IdentifierCheckResponse represents the JSON output for GET /api/v1/ui/identifier-check
type IdentifierCheckResponse struct {
	ValidFormat    bool   `json:"valid_format"`
	LuhnOK         bool   `json:"luhn_ok"`
	Exists         bool   `json:"exists"`
	Status         string `json:"status"`
	PendingRequest bool   `json:"pending_request"`
}

// HandleIdentifierCheck handles GET /api/v1/ui/identifier-check
func (h *UIHandler) HandleIdentifierCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	user := auth.UserFromContext(r.Context())
	if user == nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": i18n.T(h.lang(r), "server.api.auth_required")})
		return
	}

	// Only the wizard uses this check, and the wizard is the declarant's: it
	// tells whether an organisation is already registered or has a request
	// open, which staff read in the queue and nobody else needs.
	if !auth.IsDeclarant(user) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": i18n.T(h.lang(r), "server.api.auth_required")})
		return
	}

	// Shared declarant service.
	res, err := h.checkIdentifier(user, r.URL.Query().Get("country"), r.URL.Query().Get("type"), r.URL.Query().Get("value"))
	if err != nil {
		// The wizard goes on without the live check when it gets no answer; the filing itself
		// checks again, on every row.
		logInternalError("checking an identifier: listing the requests", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": i18n.T(h.lang(r), "server.operator.requests_read_error")})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

// jsonForScript makes marshalled JSON safe to embed in a <script> element: the
// characters that could close the element, open a comment or be taken for a
// line terminator by a script are written as \u escapes (the JSON stays the
// same). encoding/json already does this by default; the explicit pass keeps
// the guarantee independent of how the value was encoded.
func jsonForScript(b []byte) string {
	return scriptJSONReplacer.Replace(string(b))
}

var scriptJSONReplacer = strings.NewReplacer(
	"<", `\u003c`,
	">", `\u003e`,
	"&", `\u0026`,
	"\u2028", `\u2028`,
	"\u2029", `\u2029`,
)

// HandleNewRequest serves GET and POST /declarant/new-request (wizard)
func (h *UIHandler) HandleNewRequest(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}

	// Filing a request is the declarant's part of the procedure; staff review
	// requests and do not file them (an operator cannot review their own).
	if auth.IsStaff(user) {
		h.renderErrorPage(w, r, http.StatusForbidden, i18n.T(lang, "server.declarant.access_denied_title"), i18n.T(lang, "server.new_request.staff_refused"), "")
		return
	}

	var retained *retainedNewRequest
	if r.Method == http.MethodPost {
		if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
			h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
			return
		}

		_ = r.ParseMultipartForm(10 << 20) // 10 MB max
		if FormHasNUL(r) {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.comment_invalid_characters")
			return
		}
		if !FormIsUTF8(r) {
			h.httpError(w, r, http.StatusBadRequest, "server.error.invalid_encoding")
			return
		}

		// Shared declarant service: the checks live in declarant_service.go.
		input, errD := requestInputFromForm(r)
		var res *SubmissionResult
		if errD == nil {
			res, errD = h.submitRequest(user, input)
		}
		if errD != nil {
			// A refusal of a field (wrong file type, a missing or malformed value) shows the form
			// again with what was typed and the reason; the other refusals have their own page.
			if errD.Page || (errD.Status != http.StatusBadRequest && errD.Status != http.StatusRequestEntityTooLarge) {
				h.writeUIError(w, r, errD)
				return
			}
			retained = &retainedNewRequest{Status: errD.Status, Message: errD.text(lang), Step: wizardStepOfRefusal(errD), Values: postedFormValues(r)}
		} else {
			if res.TargetID == "" {

				// Nothing was filed because nothing changed: back to the form, which says so.
				q := url.Values{"nochange": {"1"}, "lang": {lang}}
				if res.WRP != "" {
					q.Set("from_wrp", res.WRP)
				}
				if res.ServiceID != "" {
					q.Set("service_id", res.ServiceID)
				}
				http.Redirect(w, r, "/declarant/new-request?"+q.Encode(), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/declarant/requests/%s?lang=%s", res.TargetID, lang), http.StatusSeeOther)
			return
		}
	}

	respDays := h.policyCfg.ResponseDays
	if respDays <= 0 {
		respDays = 10
	}
	appealText := h.getAppealText(lang)

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	catalogAvailable := true
	var catalogErr string
	var attestations []catalogclient.AttestationSummary

	if h.catalogClient != nil {
		list, err := h.catalogClient.ListAttestations(r.Context())
		if err != nil {
			catalogAvailable = false
			catalogErr = i18n.T(lang, "server.new_request.catalog_unreachable")
		} else if list != nil {
			attestations = list.Attestations
		}
	} else {
		catalogAvailable = false
		catalogErr = i18n.T(lang, "server.new_request.catalog_not_configured")
	}

	fromWRPID := strings.TrimSpace(r.URL.Query().Get("from_wrp"))
	if fromWRPID == "" && user != nil && len(user.WRPIdentifiers) == 1 {
		fromWRPID = user.WRPIdentifiers[0]
	}
	fromSrvID := strings.TrimSpace(r.URL.Query().Get("service_id"))
	if retained != nil {
		fromWRPID = strings.TrimSpace(r.FormValue("from_wrp"))
		fromSrvID = strings.TrimSpace(r.FormValue("service_id"))
	}

	var existingWRP *model.WalletRelyingParty
	var existingSrv *model.WalletRelyingPartyService
	var initialCredsJSON string
	var initialProvidedJSON string

	if fromWRPID != "" {
		if wrp, err := h.repo.GetWRP(fromWRPID); err == nil && wrp != nil {
			if auth.CanAccessWRP(user, wrp.Identifier) {
				existingWRP = wrp
				if fromSrvID != "" {
					for _, s := range wrp.Services {
						if strings.EqualFold(s.ServiceIdentifier, fromSrvID) {
							sCopy := s
							existingSrv = &sCopy
							break
						}
					}
				}
				if existingSrv == nil && len(wrp.Services) > 0 {
					sCopy := wrp.Services[0]
					existingSrv = &sCopy
				}

				if existingSrv != nil && len(existingSrv.IntendedUses) > 0 {
					var credsToExport []model.Credential
					for _, u := range existingSrv.IntendedUses {
						credsToExport = append(credsToExport, u.Credentials...)
					}
					if len(credsToExport) > 0 {
						if b, err := json.Marshal(credsToExport); err == nil {
							initialCredsJSON = jsonForScript(b)
						}
					}
				}

				if existingSrv != nil {
					provData := map[string]interface{}{
						"entitlements":          existingSrv.Entitlements,
						"sub_entitlements":      existingSrv.SubEntitlements,
						"provided_attestations": existingSrv.ProvidesAttestations,
						"entitlement_sources":   map[string]string{},
					}
					sources := map[string]string{}
					if existingWRP != nil {
						reqs, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: existingWRP.Identifier})
						if err != nil {
							logInternalError("opening the form of a change: listing the requests of the organisation", err)
							h.httpError(w, r, http.StatusInternalServerError, "server.operator.requests_read_error")
							return
						}
						for _, req := range reqs {
							for _, ev := range req.Evidence {
								if ev.Kind == "entitlement_source" {
									if strings.HasPrefix(ev.Ref, "PID_Provider: ") {
										sources["pid"] = strings.TrimPrefix(ev.Ref, "PID_Provider: ")
									} else if strings.HasPrefix(ev.Ref, "PuB_EAA_Provider: ") {
										sources["pub_eaa"] = strings.TrimPrefix(ev.Ref, "PuB_EAA_Provider: ")
									} else if strings.HasPrefix(ev.Ref, "PUB_EAA_Provider: ") {
										sources["pub_eaa"] = strings.TrimPrefix(ev.Ref, "PUB_EAA_Provider: ")
									} else if strings.HasPrefix(ev.Ref, "PrB_EAA_Provider: ") {
										sources["prb_eaa"] = strings.TrimPrefix(ev.Ref, "PrB_EAA_Provider: ")
									} else if strings.HasPrefix(ev.Ref, "QEAA_Provider: ") {
										sources["qeaa"] = strings.TrimPrefix(ev.Ref, "QEAA_Provider: ")
									}
								}
							}
						}
					}
					provData["entitlement_sources"] = sources
					if b, err := json.Marshal(provData); err == nil {
						initialProvidedJSON = jsonForScript(b)
					}
				}
			}
		}
	}

	allowShortcut := false
	shortcutBlockedReason := ""
	existingWRPValidatedDate := ""

	if existingWRP != nil {
		allowShortcut = true
		if !existingWRP.RegisteredAt.IsZero() {
			existingWRPValidatedDate = existingWRP.RegisteredAt.Format("02/01/2006")
		} else if !existingWRP.UpdatedAt.IsZero() {
			existingWRPValidatedDate = existingWRP.UpdatedAt.Format("02/01/2006")
		} else {
			existingWRPValidatedDate = "15/10/2026"
		}

		// Condition 1: no suspension is in progress
		if model.CanonicalWRPStatus(existingWRP.Status) == model.WRPStatusSuspended {
			allowShortcut = false
			shortcutBlockedReason = i18n.T(lang, "server.new_request.shortcut_suspended")
		} else if model.CanonicalWRPStatus(existingWRP.Status) != model.WRPStatusRegistered || existingWRP.Version < 1 {
			// Condition 2: the entity has a validated version
			allowShortcut = false
			shortcutBlockedReason = i18n.T(lang, "server.new_request.shortcut_no_version")
		}

		// Condition 3: no "Modification of the entity" request is in progress
		if allowShortcut {
			pendingRequests, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: existingWRP.Identifier})
			if err != nil {
				logInternalError("opening the form of a change: listing the requests of the organisation", err)
				h.httpError(w, r, http.StatusInternalServerError, "server.operator.requests_read_error")
				return
			}
			for _, req := range pendingRequests {
				if req.Status == model.ReqStatusSubmitted || req.Status == model.ReqStatusUnderReview || req.Status == model.ReqStatusNeedsSupplement {
					if req.Type == model.ReqTypeUpdateIdentity || req.Type == model.ReqTypeCreate {
						allowShortcut = false
						shortcutBlockedReason = i18n.T(lang, "server.new_request.shortcut_pending", req.RequestID)
						break
					}
				}
			}
		}

		// Condition 4: the representative's mandate has not expired, if a date is stored
		if allowShortcut && existingWRP.LegalRepresentative != nil && existingWRP.LegalRepresentative.MandateExpiresAt != nil {
			if time.Now().After(*existingWRP.LegalRepresentative.MandateExpiresAt) {
				allowShortcut = false
				shortcutBlockedReason = i18n.T(lang, "server.new_request.shortcut_mandate_expired", *existingWRP.LegalRepresentative.MandateExpiresAt)
			}
		}
	}

	pageTitle := i18n.T(lang, "server.title.new_request")
	if existingWRP != nil && allowShortcut {
		pageTitle = i18n.T(lang, "server.title.change_uses", existingWRP.LegalName)
	}

	status := http.StatusOK
	var formError string
	var retainedJSON template.JS
	retainedStep := 0
	if retained != nil {
		status, formError, retainedJSON, retainedStep = retained.Status, retained.Message, retained.json(), retained.Step
		// What the declarant chose goes back as it was: the attestations and the attestations
		// provided, which the page builds from these two documents.
		if creds := strings.TrimSpace(r.FormValue("credentials_json")); creds != "" && json.Valid([]byte(creds)) {
			initialCredsJSON = jsonForScript([]byte(creds))
		}
		if b, err := json.Marshal(map[string]any{"provided_attestations": providedAttestationsOfForm(r)}); err == nil {
			initialProvidedJSON = jsonForScript(b)
		}
	}

	data := NewRequestViewData{
		BaseViewData: BaseViewData{
			Lang:            lang,
			CurrentNav:      "declarant",
			LangSwitchQuery: buildLangSwitchQuery(r),
			PageTitle:       pageTitle,
			User:            user,
			ResponseDays:    respDays,
			AppealText:      appealText,
			CSRFToken:       csrfToken,
			DebugEnabled:    h.DebugEnabled(),
		},
		CatalogAvailable:         catalogAvailable,
		CatalogError:             catalogErr,
		CatalogAttestations:      attestations,
		ExistingWRP:              existingWRP,
		ExistingService:          existingSrv,
		InitialCredentialsJSON:   template.JS(initialCredsJSON),
		InitialProvidedDataJSON:  template.JS(initialProvidedJSON),
		AllowShortcut:            allowShortcut,
		ShortcutBlockedReason:    shortcutBlockedReason,
		ExistingWRPValidatedDate: existingWRPValidatedDate,
		NothingChanged:           r.URL.Query().Get("nochange") == "1",
		FormError:                formError,
		RetainedFormJSON:         retainedJSON,
		RetainedStep:             retainedStep,
	}
	h.renderTemplateStatus(w, r, "new_request.html", data, status)
}

// requireCatalogSession answers 401 to a request without a signed-in session.
// The catalogue endpoints are a proxy to an internal service: they are only
// for the pages of the portal, so a visitor who is not signed in gets nothing.
func (h *UIHandler) requireCatalogSession(w http.ResponseWriter, r *http.Request) bool {
	if auth.UserFromContext(r.Context()) != nil {
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": i18n.T(h.lang(r), "server.api.auth_required")})
	return false
}

// HandleCatalogAttestations proxies GET /api/catalog/attestations
func (h *UIHandler) HandleCatalogAttestations(w http.ResponseWriter, r *http.Request) {
	if !h.requireCatalogSession(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if h.catalogClient == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": i18n.T(h.lang(r), "server.api.catalog_not_configured")})
		return
	}
	res, err := h.catalogClient.ListAttestations(r.Context())
	if err != nil {
		log.Printf("[UI] catalogue: listing attestations failed: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": i18n.T(h.lang(r), "server.api.catalog_unreachable")})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

// HandleCatalogClaims proxies GET /api/catalog/attestations/{doctype}/claims
func (h *UIHandler) HandleCatalogClaims(w http.ResponseWriter, r *http.Request) {
	if !h.requireCatalogSession(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if h.catalogClient == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": i18n.T(h.lang(r), "server.api.catalog_not_configured")})
		return
	}
	doctype := r.PathValue("doctype")
	if doctype == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			doctype = parts[len(parts)-2]
		}
	}
	res, err := h.catalogClient.GetAttestationClaims(r.Context(), doctype)
	if err != nil {
		log.Printf("[UI] catalogue: reading the claims of an attestation failed: %v", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": i18n.T(h.lang(r), "server.api.catalog_claims_not_found")})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

// requireJSONRequest guards a state-changing JSON route of the pages, as the JSON routes of the
// API are guarded: the body must be declared application/json (415 otherwise), so that a form or
// a "simple" cross-site request cannot reach the handler, and a request authenticated by a
// session cookie must carry the CSRF token of that session in the X-CSRF-Token header (403).
func (h *UIHandler) requireJSONRequest(w http.ResponseWriter, r *http.Request) bool {
	deny := func(status int, key string) bool {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": i18n.T(h.lang(r), key)})
		return false
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || !strings.EqualFold(mt, "application/json") {
		return deny(http.StatusUnsupportedMediaType, "server.api.json_required")
	}
	if auth.CookieSessionFromContext(r.Context()) != "" && (h.authSvc == nil || !h.authSvc.ValidateCSRFHeader(r)) {
		return deny(http.StatusForbidden, "server.error.csrf_invalid")
	}
	return true
}

// HandleCatalogValidate proxies POST /api/catalog/validate for client-side pre-validation
func (h *UIHandler) HandleCatalogValidate(w http.ResponseWriter, r *http.Request) {
	if !h.requireCatalogSession(w, r) || !h.requireJSONRequest(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if h.catalogClient == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": i18n.T(h.lang(r), "server.api.catalog_not_configured")})
		return
	}

	var req catalogclient.ValidateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("[UI] catalogue: validation request is not valid JSON: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": i18n.T(h.lang(r), "server.api.invalid_json")})
		return
	}

	// Normalize claim paths (split on ~ for mdoc if single string)
	for i := range req.Credentials {
		cred := &req.Credentials[i]
		if cred.Format == "mso_mdoc" || (cred.Meta.DoctypeValue != "" && cred.Format == "") {
			for j := range cred.Claims {
				cl := &cred.Claims[j]
				if len(cl.Path) == 1 {
					if s, ok := cl.Path[0].(string); ok && strings.Contains(s, "~") {
						parts := strings.SplitN(s, "~", 2)
						cl.Path = []any{parts[0], parts[1]}
					}
				}
			}
		}
	}

	res, err := h.catalogClient.Validate(r.Context(), &req)
	if err != nil {
		log.Printf("[UI] catalogue: validation call failed: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": i18n.T(h.lang(r), "server.api.catalog_call_error")})
		return
	}

	_ = json.NewEncoder(w).Encode(res)
}

// HandleRequestDetail serves GET /declarant/requests/{id}
func (h *UIHandler) HandleRequestDetail(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}

	reqID := r.PathValue("id")
	if reqID == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			reqID = parts[len(parts)-1]
		}
	}

	req, err := h.repo.GetRequest(reqID)
	// The request of another organisation is answered like a missing request,
	// so as not to reveal that it exists.
	if err != nil || req == nil || !auth.CanAccessRequest(user, req) {
		h.pageNotFound(w, r)
		return
	}

	respDays := h.policyCfg.ResponseDays
	if respDays <= 0 {
		respDays = 10
	}
	appealText := h.getAppealText(lang)

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	data := RequestDetailViewData{
		Lang:            lang,
		CurrentNav:      "declarant",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.request", req.RequestID),
		User:            user,
		Request:         withHeldReasonTranslated(lang, withoutIssuedClaim(req)),
		ResponseDays:    respDays,
		AppealText:      appealText,
		CSRFToken:       csrfToken,
		DebugEnabled:    h.DebugEnabled(),
		CanAbandon:      canAbandonRequest(user, req),
		CanRespond:      canRespondToRequest(user, req),
		ActorLabels:     h.historyActorLabels(lang, user, req),

		PublishedComments: publishedComments(req),
	}
	if isHeldRequest(req) {
		data.HeldReason = heldReasonText(lang, req.HeldReason)
	}
	if req.Status == model.ReqStatusApplied || req.Status == model.ReqStatusAccepted {
		data.AppliedOutcome = appliedOutcome(h.repo, req)
	}

	h.renderTemplate(w, r, "request_detail.html", data)
}

// HandleCertificates serves GET /declarant/certificates
func (h *UIHandler) HandleCertificates(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}

	allWRPs, _, err := h.repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		// An empty list would tell the declarant that the organisation does not exist.
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.wrps_read_error")
		return
	}
	var userWRPs []*model.WalletRelyingParty
	for _, wrp := range allWRPs {
		if auth.CanAccessWRP(user, wrp.Identifier) {
			userWRPs = append(userWRPs, wrp)
		}
	}

	if len(userWRPs) == 0 {
		http.Redirect(w, r, "/declarant?lang="+lang, http.StatusSeeOther)
		return
	}

	targetWRPID := r.URL.Query().Get("wrp")
	var selectedWRP *model.WalletRelyingParty
	if targetWRPID != "" {
		for _, wrp := range userWRPs {
			if wrp.Identifier == targetWRPID {
				selectedWRP = wrp
				break
			}
		}
	}
	if selectedWRP == nil && len(userWRPs) > 0 {
		selectedWRP = userWRPs[0]
	}

	// Find active WRPAC
	var wrpacEntry *model.CertificateHistoryEntry
	keyAvailable := false
	if selectedWRP != nil {
		for i := range selectedWRP.Certificates {
			c := &selectedWRP.Certificates[i]
			if c.Type == "WRPAC" && c.Status == "VALID" {
				wrpacEntry = c
				if auth.IsDeclarant(user) {
					if encKey, err := h.repo.GetWRPACKeyEnc(selectedWRP.Identifier, c.SerialHex); err == nil && len(encKey) > 0 {
						keyAvailable = true
					}
				}
				break
			}
		}
	}

	// Prepare WRPRC entries with decoded payload
	var wrprcItems []WRPRCViewItem
	if selectedWRP != nil {
		seenIDs := make(map[string]bool)

		// 1. Process all WRPRC entries in selectedWRP.Certificates
		for _, c := range selectedWRP.Certificates {
			if c.Type != "WRPRC" {
				continue
			}
			wrprcID := c.ID
			if wrprcID == "" {
				continue
			}
			seenIDs[wrprcID] = true

			status := c.Status
			if model.CanonicalWRPStatus(selectedWRP.Status) == model.WRPStatusSuspended {
				status = "REVOKED"
			}

			srvName := ""
			serviceID := c.ServiceID
			var srvDNSNames []string
			purposeVal := ""
			intendedUseID := c.IUseID
			isIssuer := (c.IUseID == "")

			// Search matching service and intended use
			for _, srv := range selectedWRP.Services {
				if srv.ServiceIdentifier == c.ServiceID || (c.ServiceID == "" && len(selectedWRP.Services) == 1) {
					serviceID = srv.ServiceIdentifier
					srvName = srv.ServiceTradeName
					srvDNSNames = srv.DNSNames
					if srvName == "" {
						srvName = srv.ServiceIdentifier
					}
					if !isIssuer {
						for _, u := range srv.IntendedUses {
							if u.IntendedUseID == c.IUseID {
								intendedUseID = u.IntendedUseID
								if len(u.Purpose) > 0 {
									purposeVal = u.Purpose[0].Value
								}
								break
							}
						}
					}
					break
				}
			}
			// Search across all services if not found
			if !isIssuer && (srvName == "" || purposeVal == "") {
				for _, srv := range selectedWRP.Services {
					for _, u := range srv.IntendedUses {
						if u.IntendedUseID == c.IUseID {
							if srvName == "" {
								serviceID = srv.ServiceIdentifier
								srvName = srv.ServiceTradeName
								if srvName == "" {
									srvName = srv.ServiceIdentifier
								}
							}
							if purposeVal == "" && len(u.Purpose) > 0 {
								purposeVal = u.Purpose[0].Value
							}
							break
						}
					}
				}
			}
			if srvName == "" {
				srvName = selectedWRP.FindServiceName(c.ServiceID)
			}
			if !isIssuer && purposeVal == "" {
				purposeVal = selectedWRP.FindIntendedUsePurpose(c.IUseID)
			}

			rawJWT := ""
			issuerInfoJSON := ""
			decodedJSON := ""
			credentialsJSON := ""
			statusIndex := 0
			var decodedEnts []string
			var decodedPAs []model.ProvidedAttestation
			tokenBytes, err := h.repo.GetWRPRCJWS(selectedWRP.Identifier, wrprcID)
			if err == nil {
				rawJWT = string(tokenBytes)
				issuerInfoMap := map[string]string{
					"format": "registration_cert",
					"data":   rawJWT,
				}
				if infoB, err := json.MarshalIndent(issuerInfoMap, "", "  "); err == nil {
					issuerInfoJSON = string(infoB)
				}
				parts := strings.Split(rawJWT, ".")
				if len(parts) >= 2 {
					if payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
						var doc map[string]any
						if json.Unmarshal(payloadBytes, &doc) == nil {
							if stIdx, _, err := crypto.ParseWRPRCStatus(doc["status"]); err == nil {
								statusIndex = stIdx
							}
							if credsRaw, ok := doc["credentials"]; ok {
								if prettyCreds, err := json.MarshalIndent(credsRaw, "", "  "); err == nil {
									credentialsJSON = string(prettyCreds)
								}
							}
							if entsRaw, ok := doc["entitlements"].([]any); ok {
								for _, er := range entsRaw {
									if es, ok := er.(string); ok {
										decodedEnts = append(decodedEnts, es)
									}
								}
							}
							if paRaw, ok := doc["provides_attestations"].([]any); ok {
								if b, err := json.Marshal(paRaw); err == nil {
									var rawClaims []struct {
										Format string `json:"format"`
										Meta   struct {
											DoctypeValue string   `json:"doctype_value"`
											VctValues    []string `json:"vct_values"`
										} `json:"meta"`
									}
									if err := json.Unmarshal(b, &rawClaims); err == nil {
										for _, rc := range rawClaims {
											typ := rc.Meta.DoctypeValue
											if typ == "" && len(rc.Meta.VctValues) > 0 {
												typ = rc.Meta.VctValues[0]
											}
											decodedPAs = append(decodedPAs, model.ProvidedAttestation{
												Format: rc.Format,
												Type:   typ,
											})
										}
									}
								}
							}
							if pretty, err := json.MarshalIndent(doc, "", "  "); err == nil {
								decodedJSON = string(pretty)
							}
						}
					}
				}
			}
			if isIssuer {
				intendedUseID = ""
				purposeVal = ""
			}
			if decodedJSON == "" {
				decodedJSON = wrprcReadyJSON(lang)
			}

			wrprcItems = append(wrprcItems, WRPRCViewItem{
				ID:                   wrprcID,
				ServiceID:            serviceID,
				ServiceName:          srvName,
				IntendedUseID:        intendedUseID,
				Purpose:              purposeVal,
				Status:               status,
				StatusIndex:          statusIndex,
				IssuedAt:             c.IssuedAt,
				ExpiresAt:            c.ExpiresAt,
				RevokedAt:            c.RevokedAt,
				WithdrawnByOperator:  c.OperatorHold,
				DecodedJSON:          decodedJSON,
				CredentialsJSON:      credentialsJSON,
				RawJWT:               rawJWT,
				IssuerInfoJSON:       issuerInfoJSON,
				IsIssuer:             isIssuer,
				Entitlements:         decodedEnts,
				ProvidesAttestations: decodedPAs,
				DNSNames:             srvDNSNames,
			})
		}

		// 2. Also ensure any intended uses in Services without an explicit entry in Certificates are listed
		for _, srv := range selectedWRP.Services {
			for _, u := range srv.IntendedUses {
				alreadyCovered := false
				for _, it := range wrprcItems {
					if it.IntendedUseID == u.IntendedUseID {
						alreadyCovered = true
						break
					}
				}
				if !alreadyCovered {
					wrprcID := u.IntendedUseID
					status := "VALID"
					if model.CanonicalWRPStatus(selectedWRP.Status) == model.WRPStatusSuspended {
						status = "REVOKED"
					}
					purposeVal := ""
					if len(u.Purpose) > 0 {
						purposeVal = u.Purpose[0].Value
					}
					if purposeVal == "" {
						purposeVal = i18n.T(lang, "server.certs.default_purpose")
					}
					srvName := srv.ServiceTradeName
					if srvName == "" {
						srvName = srv.ServiceIdentifier
					}
					rawJWT := ""
					issuerInfoJSON := ""
					decodedJSON := ""
					credentialsJSON := ""
					statusIndex := 0
					if tokenBytes, err := h.repo.GetWRPRCJWS(selectedWRP.Identifier, wrprcID); err == nil {
						rawJWT = string(tokenBytes)
						issuerInfoMap := map[string]string{
							"format": "registration_cert",
							"data":   rawJWT,
						}
						if infoB, err := json.MarshalIndent(issuerInfoMap, "", "  "); err == nil {
							issuerInfoJSON = string(infoB)
						}
						parts := strings.Split(rawJWT, ".")
						if len(parts) >= 2 {
							if payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
								var doc map[string]any
								if json.Unmarshal(payloadBytes, &doc) == nil {
									if stIdx, _, err := crypto.ParseWRPRCStatus(doc["status"]); err == nil {
										statusIndex = stIdx
									}
									if credsRaw, ok := doc["credentials"]; ok {
										if prettyCreds, err := json.MarshalIndent(credsRaw, "", "  "); err == nil {
											credentialsJSON = string(prettyCreds)
										}
									}
									if pretty, err := json.MarshalIndent(doc, "", "  "); err == nil {
										decodedJSON = string(pretty)
									}
								}
							}
						}
					}
					if decodedJSON == "" {
						decodedJSON = wrprcReadyJSON(lang)
					}
					wrprcItems = append(wrprcItems, WRPRCViewItem{
						ID:              wrprcID,
						ServiceID:       srv.ServiceIdentifier,
						ServiceName:     srvName,
						IntendedUseID:   u.IntendedUseID,
						Purpose:         purposeVal,
						Status:          status,
						StatusIndex:     statusIndex,
						IssuedAt:        selectedWRP.RegisteredAt,
						ExpiresAt:       selectedWRP.RegisteredAt.AddDate(1, 0, 0),
						DecodedJSON:     decodedJSON,
						CredentialsJSON: credentialsJSON,
						RawJWT:          rawJWT,
						IssuerInfoJSON:  issuerInfoJSON,
						DNSNames:        srv.DNSNames,
					})
				}
			}
		}

		// 3. Sort WRPRCs: VALID first, then by IssuedAt descending (newest first)
		sort.SliceStable(wrprcItems, func(i, j int) bool {
			if wrprcItems[i].Status == "VALID" && wrprcItems[j].Status != "VALID" {
				return true
			}
			if wrprcItems[i].Status != "VALID" && wrprcItems[j].Status == "VALID" {
				return false
			}
			return wrprcItems[i].IssuedAt.After(wrprcItems[j].IssuedAt)
		})
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	wrpacDesc := ""
	if wrpacEntry != nil && wrpacEntry.SerialHex != "" && selectedWRP != nil {
		if certPEM, err := h.repo.GetWRPACCert(selectedWRP.Identifier, wrpacEntry.SerialHex); err == nil && len(certPEM) > 0 {
			wrpacDesc = crypto.FormatCertOpenSSLText(certPEM)
		}
	}

	data := CertificatesViewData{
		Lang:             lang,
		CurrentNav:       "declarant",
		LangSwitchQuery:  buildLangSwitchQuery(r),
		PageTitle:        i18n.T(lang, "server.title.certificates"),
		User:             user,
		WRPs:             userWRPs,
		SelectedWRP:      selectedWRP,
		WRPACCert:        wrpacEntry,
		WRPACDescription: wrpacDesc,
		SANDNSNames:      crypto.ExtractSANDNSNames(selectedWRP),
		KeyAvailable:     keyAvailable,
		WRPRCs:           wrprcItems,
		CSRFToken:        csrfToken,
		DebugEnabled:     h.DebugEnabled(),
		CanSelfSuspend:   selectedWRP != nil && auth.IsDeclarant(user) && model.WRPStatusAllowsSelfSuspension(selectedWRP.Status),
		CanSelfCancel:    selectedWRP != nil && auth.IsDeclarant(user) && model.WRPStatusAllowsSelfCancellation(selectedWRP.Status),
		SuccessMsg:       h.adminFlash(r, lang, r.URL.Query(), "success"),
	}

	h.renderTemplate(w, r, "certificates.html", data)
}

// NotOwnRequest enforces the separation of duties on every review action of a request
// (assignment, domain verification and override, comments, version sync), as the review
// page and the decision already do: the person who submitted a request does not take part
// in its review. The request identifier is the {id} of the route. Authentication, role and
// CSRF checks stay in the wrapped handler.
func (h *UIHandler) NotOwnRequest(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user := auth.UserFromContext(r.Context()); user != nil && user.Username != "" {
			if req, err := h.repo.GetRequest(r.PathValue("id")); err == nil && req != nil && req.SubmittedBy == user.Username {
				h.httpError(w, r, http.StatusForbidden, "server.operator.own_request_review")
				return
			}
		}
		next(w, r)
	}
}

// minP12PasswordLen is the minimum length of the password protecting a PKCS#12 export.
const minP12PasswordLen = 12

// HandleDownloadKey serves POST /declarant/certificates/download-key
// Downloads the WRPAC private key in .p12, .pem, or JWK format, and immediately purges it from the server.
func (h *UIHandler) HandleDownloadKey(w http.ResponseWriter, r *http.Request) {
	// A private key, or a file protected by a password the user just typed, is
	// never kept by a cache, whatever cookie the session uses.
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	wrpID := r.FormValue("wrp_id")
	serialHex := r.FormValue("serial_hex")
	format := strings.ToLower(strings.TrimSpace(r.FormValue("format")))
	password := r.FormValue("password")

	// The key belongs to the organisation: only a declarant linked to it receives it. Staff
	// can read a WRP but must not obtain, and thereby consume, its private key.
	if !auth.IsDeclarant(user) || !auth.CanAccessWRP(user, wrpID) {
		h.httpError(w, r, http.StatusForbidden, "server.download_key.forbidden")
		return
	}
	if !h.wrpOwnsCertificate(wrpID, "WRPAC", serialHex) {
		h.pageNotFound(w, r)
		return
	}
	// Everything that can be refused is refused before the key is touched.
	switch format {
	case "p12":
		if len(password) < minP12PasswordLen {
			h.httpError(w, r, http.StatusBadRequest, "server.download_key.password_required")
			return
		}
	case "pem", "jwk":
	default:
		h.httpError(w, r, http.StatusBadRequest, "server.download_key.unsupported_format")
		return
	}

	// 1. Get encrypted key
	encKey, err := h.repo.GetWRPACKeyEnc(wrpID, serialHex)
	if err != nil || len(encKey) == 0 {
		h.keyGone(w, r)
		return
	}

	// 2. Decrypt private key
	privKey, err := crypto.DecryptKeyAESGCM(encKey, h.kekSecret, wrpID, serialHex)
	if err != nil {
		logInternalError("key download: decrypting the stored key", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.decrypt_error")
		return
	}

	// 3. Load WRPAC certificate and chain
	certPEM, _ := h.repo.GetWRPACCert(wrpID, serialHex)
	block, _ := pem.Decode(certPEM)
	if block == nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.cert_not_found")
		return
	}
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		logInternalError("key download: reading the certificate", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.cert_parse_error")
		return
	}

	var caCerts []*x509.Certificate
	if h.caLoader != nil && h.caLoader.WRPACCA != nil {
		caCerts = append(caCerts, h.caLoader.WRPACCA.Certificate)
		if h.caLoader.WRPACCA.RootCert != nil {
			caCerts = append(caCerts, h.caLoader.WRPACCA.RootCert)
		}
	}

	var outBytes []byte
	var filename string
	var contentType string

	switch format {
	case "p12":
		pfxData, err := pkcs12.Modern.Encode(privKey, x509Cert, caCerts, password)
		if err != nil {
			logInternalError("key download: building the PKCS#12 file", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.download_key.p12_error")
			return
		}
		outBytes = pfxData
		filename = fmt.Sprintf("wrpac-%s.p12", wrpID)
		contentType = "application/x-pkcs12"

	case "pem":
		pkcs8DER, err := x509.MarshalPKCS8PrivateKey(privKey)
		if err != nil {
			logInternalError("key download: encoding the key as PKCS#8", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.download_key.pkcs8_error")
			return
		}
		pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
		outBytes = append(pemKey, certPEM...)
		filename = fmt.Sprintf("wrpac-%s.key.pem", wrpID)
		contentType = "application/x-pem-file"

	case "jwk":
		jwk := jose.JSONWebKey{
			Key:       privKey,
			KeyID:     serialHex,
			Algorithm: "ES256",
			Use:       "sig",
		}
		jwkJSON, err := jwk.MarshalJSON()
		if err != nil {
			logInternalError("key download: encoding the key as a JWK", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.download_key.jwk_error")
			return
		}
		outBytes = jwkJSON
		filename = fmt.Sprintf("wrpac-%s-key.json", wrpID)
		contentType = "application/json"

	default:
		h.httpError(w, r, http.StatusBadRequest, "server.download_key.unsupported_format")
		return
	}

	// 4. The export of a private key never happens without its audit row: the row that says it
	// starts is written first, and the download is refused when it cannot be written (the key is
	// then still stored and the declarant can try again).
	// Every row of one download carries the same correlation identifier (started, failed,
	// delivered, consumed without confirmation), so that simultaneous downloads of one key can
	// be told apart.
	var corr [8]byte
	if _, err := rand.Read(corr[:]); err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.delivery_error")
		return
	}
	correlationID := hex.EncodeToString(corr[:])
	exportRow := func(action, result string, details map[string]string) *model.AuditEntry {
		d := map[string]string{"wrp": wrpID, "format": format, "correlation_id": correlationID}
		for k, v := range details {
			d[k] = v
		}
		return &model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      user.Username,
			Role:       user.Role,
			Action:     action,
			TargetType: "CERTIFICATE",
			TargetID:   serialHex,
			Result:     result,
			Details:    d,
		}
	}
	if err := repository.RecordAudit(h.repo, exportRow("WRPAC_KEY_EXPORT_STARTED", "SUCCESS", nil)); err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.delivery_error")
		return
	}

	// Single delivery: the stored key is taken (read and deleted in one atomic step) before
	// anything is sent. A parallel download, or a purge, that took it first leaves nothing here.
	if _, err := h.repo.TakeWRPACKeyEnc(wrpID, serialHex); err != nil {
		repository.TryAudit(h.repo, exportRow("WRPAC_KEY_EXPORT_FAILED", "FAILURE", map[string]string{"reason": "key_not_taken"}))
		if errors.Is(err, repository.ErrNotFound) {
			h.keyGone(w, r)
			return
		}
		log.Printf("[ERROR] download-key: cannot purge the stored key of %s: %v", serialHex, err)
		if errors.Is(err, repository.ErrKeyTakenNotRestored) {
			// The key could not be put back: it is gone, and trying again cannot help.
			h.httpError(w, r, http.StatusInternalServerError, "server.download_key.lost")
			return
		}
		h.httpError(w, r, http.StatusInternalServerError, "server.download_key.delivery_error")
		return
	}

	// The key is written to the response at once: nothing stands between taking it
	// (it can be downloaded once) and writing it. The response is flushed before the
	// rest is recorded, so that the browser does not wait for it.
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(outBytes)))
	w.WriteHeader(http.StatusOK)
	_, writeErr := w.Write(outBytes)
	if flushErr := http.NewResponseController(w).Flush(); writeErr == nil {
		writeErr = flushErr
	}

	now := time.Now().UTC()
	if writeErr != nil {
		// The client dropped the connection (or the write failed): the key was taken and cannot
		// be shown again, so the record says that it was consumed and that the delivery is not
		// confirmed, and does not say "delivered". No date of delivery is stored and no message
		// is sent. The declarant has to ask for a new certificate.
		log.Printf("[ERROR] download-key: the key of %s was taken but could not be written to the client: %v", serialHex, writeErr)
		repository.TryAudit(h.repo, exportRow("WRPAC_KEY_CONSUMED_NOT_CONFIRMED", "FAILURE", map[string]string{"error": writeErr.Error()}))
		return
	}

	// 5. Update certificate history with KeyDeliveredAt
	// The date is a record the registrar keeps, not registered content: it raises the stored version
	// only, and does not make a pending request stale. A conflict with a concurrent write is
	// resolved by reading the record again.
	if err := repository.UpdateWRP(h.repo, wrpID, func(wrp *model.WalletRelyingParty) bool {
		changed := false
		for i := range wrp.Certificates {
			if wrp.Certificates[i].SerialHex == serialHex {
				wrp.Certificates[i].KeyDeliveredAt = &now
				changed = true
			}
		}
		return changed
	}); err != nil && !errors.Is(err, repository.ErrNotFound) {
		log.Printf("[ERROR] download-key: the delivery of the key of %s could not be recorded: %v", serialHex, err)
	}

	// 6. Log audit: the key was handed to the connection and purged.
	repository.TryAudit(h.repo, exportRow("WRPAC_KEY_DELIVERED_AND_PURGED", "SUCCESS", nil))

	// 7. Security notification e-mail: queued in the outbox (the mail server is never
	// waited for, and a failed send is retried).
	if h.notifier != nil {
		// The alert goes to the address of the account that downloaded the key, never to the contact
		// address of the declaration, which nobody verified.
		if user.Email == "" {
			log.Printf("[WARN] No key-download alert was queued for %s: the account has no e-mail address", serialHex)
		} else if wrp, err := h.repo.GetWRP(wrpID); err == nil && wrp != nil {
			h.logNoticeQueueError("key downloaded", h.notifier.NotifyKeyDownloaded(r.Context(), wrp, format, user.Email))
		}
	}
}

// HandleDeclarantDomains serves GET and POST /declarant/domains
func (h *UIHandler) HandleDeclarantDomains(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}

	// Filing a request is the declarant's part of the procedure; staff review
	// requests and do not file them (an operator cannot review their own).
	if auth.IsStaff(user) {
		h.renderErrorPage(w, r, http.StatusForbidden, i18n.T(lang, "server.declarant.access_denied_title"), i18n.T(lang, "server.declarant.domains_staff_refused"), "")
		return
	}

	wrpID := strings.TrimSpace(r.URL.Query().Get("wrp"))
	if wrpID == "" {
		wrpID = strings.TrimSpace(r.FormValue("wrp"))
	}
	// An organisation that is not named is the first one of the account for the page, and, for a
	// submission, only where the account has no other: a submission among several must say which.
	if wrpID == "" && len(user.WRPIdentifiers) > 1 && r.Method == http.MethodPost {
		h.httpError(w, r, http.StatusBadRequest, "server.declarant.domains_org_required")
		return
	}
	if wrpID == "" && len(user.WRPIdentifiers) > 0 {
		wrpID = user.WRPIdentifiers[0]
	}

	if wrpID == "" {
		http.Redirect(w, r, "/declarant?lang="+lang, http.StatusSeeOther)
		return
	}

	if !auth.CanAccessWRP(user, wrpID) {
		h.renderErrorPage(w, r, http.StatusForbidden, i18n.T(lang, "server.declarant.access_denied_title"), i18n.T(lang, "server.declarant.settings_access_denied"), i18n.T(lang, "server.declarant.org_detail", wrpID))
		return
	}

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		h.renderErrorPage(w, r, http.StatusNotFound, i18n.T(lang, "server.declarant.org_not_found_title"), i18n.T(lang, "server.declarant.org_not_found"), i18n.T(lang, "server.declarant.org_detail", wrpID))
		return
	}

	serviceID := strings.TrimSpace(r.URL.Query().Get("service_id"))
	if serviceID == "" {
		serviceID = strings.TrimSpace(r.FormValue("service_id"))
	}
	var selectedSrv *model.WalletRelyingPartyService
	if serviceID != "" {
		for i := range wrp.Services {
			if wrp.Services[i].ServiceIdentifier == serviceID {
				selectedSrv = &wrp.Services[i]
				break
			}
		}
	}
	// A service that is named and not found is refused, never replaced by another one. A service
	// that is not named is the first only where it is the only one, or on the page (which names
	// the service it shows); a submission among several must say which one.
	if serviceID != "" && selectedSrv == nil && len(wrp.Services) > 0 {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.service_not_in_org")
		return
	}
	if serviceID == "" && len(wrp.Services) > 1 && r.Method == http.MethodPost {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.service_not_in_org")
		return
	}
	if selectedSrv == nil && len(wrp.Services) > 0 {
		selectedSrv = &wrp.Services[0]
		serviceID = selectedSrv.ServiceIdentifier
	}
	if selectedSrv == nil {
		h.renderErrorPage(w, r, http.StatusBadRequest, i18n.T(lang, "server.declarant.no_service_title"), i18n.T(lang, "server.declarant.no_service"), i18n.T(lang, "server.declarant.org_detail", wrpID))
		return
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	if r.Method == http.MethodPost {
		if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
			h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
			return
		}
		_ = r.ParseMultipartForm(2 << 20)
		if FormHasNUL(r) {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.comment_invalid_characters")
			return
		}
		if !FormIsUTF8(r) {
			h.httpError(w, r, http.StatusBadRequest, "server.error.invalid_encoding")
			return
		}
		rawDNS, ok := dnsNamesOfForm(r)
		if !ok {
			h.httpError(w, r, http.StatusBadRequest, "server.error.dns_missing")
			return
		}

		// Shared declarant service: status check, DNS validation, request.
		res, errD := h.changeDomains(user, wrp.Identifier, selectedSrv.ServiceIdentifier, rawDNS)
		if errD != nil {
			if errD.ShowForm {
				data := DomainsViewData{
					Lang:            lang,
					CurrentNav:      "declarant",
					LangSwitchQuery: buildLangSwitchQuery(r),
					PageTitle:       i18n.T(lang, "server.title.domains"),
					User:            user,
					WRP:             wrp,
					Service:         selectedSrv,
					ErrorMsg:        errD.text(lang),
					CSRFToken:       csrfToken,
					DebugEnabled:    h.DebugEnabled(),
				}
				h.renderTemplate(w, r, "domains.html", data)
				return
			}
			h.writeUIError(w, r, errD)
			return
		}

		http.Redirect(w, r, fmt.Sprintf("/declarant/requests/%s?lang=%s", res.Request.RequestID, lang), http.StatusSeeOther)
		return
	}

	data := DomainsViewData{
		Lang:            lang,
		CurrentNav:      "declarant",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.domains"),
		User:            user,
		WRP:             wrp,
		Service:         selectedSrv,
		CSRFToken:       csrfToken,
		DebugEnabled:    h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "domains.html", data)
}

// wrpOwnsCertificate reports whether the certificate history of the WRP holds a
// certificate of that type with that serial number (WRPAC) or identifier (WRPRC).
//
// The download routes check access to the WRP given in the request, then load
// the file by its serial number or identifier. PostgresRepository
// looks those up without filtering on the organisation, and FileRepository
// joins the serial number to a path: without this check, a declarant could
// fetch, with the WRP of their own organisation, the certificate, the WRPRC or
// the pending private key of another organisation.
func (h *UIHandler) wrpOwnsCertificate(wrpID, certType, ref string) bool {
	if wrpID == "" || ref == "" {
		return false
	}
	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		return false
	}
	for _, c := range wrp.Certificates {
		if !strings.EqualFold(c.Type, certType) {
			continue
		}
		if (certType == "WRPAC" && c.SerialHex == ref) || (certType == "WRPRC" && c.ID == ref) {
			return true
		}
	}
	return false
}

// HandleDownloadWRPRC serves GET /declarant/certificates/download-wrprc/{id}
func (h *UIHandler) HandleDownloadWRPRC(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	wrprcID := r.PathValue("id")
	if wrprcID == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			wrprcID = parts[len(parts)-1]
		}
	}
	wrpID := r.URL.Query().Get("wrp")

	if !auth.CanAccessWRP(user, wrpID) {
		h.httpError(w, r, http.StatusForbidden, "server.error.forbidden")
		return
	}
	if !h.wrpOwnsCertificate(wrpID, "WRPRC", wrprcID) {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrprc_not_found")
		return
	}

	jwsBytes, err := h.repo.GetWRPRCJWS(wrpID, wrprcID)
	if err != nil {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrprc_not_found")
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wrprc-%s.jwt"`, wrprcID))
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Content-Length", strconv.Itoa(len(jwsBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jwsBytes)
}

// HandleDownloadWRPAC serves GET /declarant/certificates/download-wrpac/{serial}
func (h *UIHandler) HandleDownloadWRPAC(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	serialHex := r.PathValue("serial")
	if serialHex == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			serialHex = parts[len(parts)-1]
		}
	}
	wrpID := r.URL.Query().Get("wrp")

	if !auth.CanAccessWRP(user, wrpID) {
		h.httpError(w, r, http.StatusForbidden, "server.error.forbidden")
		return
	}
	if !h.wrpOwnsCertificate(wrpID, "WRPAC", serialHex) {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrpac_not_found")
		return
	}

	certPEM, err := h.repo.GetWRPACCert(wrpID, serialHex)
	if err != nil || len(certPEM) == 0 {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrpac_not_found")
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wrpac-%s.crt"`, serialHex))
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Length", strconv.Itoa(len(certPEM)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certPEM)
}

// HandleDownloadWRPACChain serves GET /declarant/certificates/download-wrpac-chain/{serial}
func (h *UIHandler) HandleDownloadWRPACChain(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	serialHex := r.PathValue("serial")
	if serialHex == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			serialHex = parts[len(parts)-1]
		}
	}
	wrpID := r.URL.Query().Get("wrp")

	if !auth.CanAccessWRP(user, wrpID) {
		h.httpError(w, r, http.StatusForbidden, "server.error.forbidden")
		return
	}
	if !h.wrpOwnsCertificate(wrpID, "WRPAC", serialHex) {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrpac_chain_not_found")
		return
	}

	chainPEM, err := h.repo.GetWRPACChain(wrpID, serialHex)
	if err != nil || len(chainPEM) == 0 {
		h.httpError(w, r, http.StatusNotFound, "server.download.wrpac_chain_not_found")
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wrpac-%s-chain.pem"`, serialHex))
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Length", strconv.Itoa(len(chainPEM)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chainPEM)
}

// HandleSuspendWRP serves POST /declarant/wrp/{id}/suspend (art. 9(3)):
// suspension requested by the WRP itself.
func (h *UIHandler) HandleSuspendWRP(w http.ResponseWriter, r *http.Request) {
	h.handleSelfLifecycle(w, r, "SUSPEND")
}

// HandleCancelWRP serves POST /declarant/wrp/{id}/cancel (art. 9(3)):
// cancellation requested by the WRP itself.
func (h *UIHandler) HandleCancelWRP(w http.ResponseWriter, r *http.Request) {
	h.handleSelfLifecycle(w, r, "CANCEL")
}

// handleSelfLifecycle applies a suspension or a cancellation requested by the WRP.
//
//   - only a declarant account linked to the WRP may use it; operators and
//     administrators use /operator/wrp/{id}/lifecycle, which records the origin
//     of the decision and the proportionality assessment;
//   - the starting status is checked on the server:
//     suspension from REGISTERED, cancellation from REGISTERED or SUSPENDED;
//     CANCELLED is terminal. Otherwise 409 and nothing changes;
//   - the change goes through applyLifecycleAction, like the operator's: status
//     history of the WRP with the origin WRP_SELF, revocation of all
//     certificates; and an audit entry in the name of the declarant
//     (WRP_SUSPENDED or WRP_CANCELLED).
func (h *UIHandler) handleSelfLifecycle(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	wrpID := r.PathValue("id")
	if wrpID == "" {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) >= 4 {
			wrpID = parts[len(parts)-2]
		}
	}

	// Shared declarant service.
	res, errD := h.declarantLifecycle(user, wrpID, action)
	if errD != nil {
		h.writeUIError(w, r, errD)
		return
	}
	if res.PublicationPending != nil {
		// The certificates are revoked and the status is recorded; only the publication of the lists is
		// pending, and the page says when the registrar tries again.
		logInternalError("lifecycle action by the organisation: publication", res.PublicationPending)
		http.Redirect(w, r, h.adminFlashURL(r, "/declarant/certificates", "success", "server.declarant.lifecycle_publication_pending", publicationRetryMinutes(res.PublicationPending))+"&wrp="+url.QueryEscape(wrpID), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/declarant/certificates?wrp=%s", wrpID), http.StatusSeeOther)
}

// ============================================================================
// Operator area
// ============================================================================

// requireOperator verifies the user is authenticated and has an operator or admin role.
// If unauthenticated, redirects to /login. If declarant, returns HTTP 403 Forbidden.
func (h *UIHandler) requireOperator(w http.ResponseWriter, r *http.Request) *model.User {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, fmt.Sprintf("/login?redirect=%s", url.QueryEscape(r.URL.RequestURI())), http.StatusSeeOther)
		return nil
	}
	if !strings.EqualFold(user.Role, model.RoleOperator) && !strings.EqualFold(user.Role, model.RoleAdmin) {
		h.httpError(w, r, http.StatusForbidden, "server.operator.forbidden")
		return nil
	}
	return user
}

// getAppealText returns the text of the appeal routes in a language (workflow.AppealText).
func (h *UIHandler) getAppealText(lang string) string {
	return workflow.AppealText(h.policyCfg.AppealText, lang)
}

// notificationLang returns the language of the texts stored with a decision
// and sent by e-mail (appeal routes, reason for refusal): that of the
// deployment's notifications (English by default).
func (h *UIHandler) notificationLang() string {
	return workflow.NotificationLang(h.deployment.NotificationLang)
}

// httpError answers with a plain-text error, translated into the language of
// the request (catalogue key and parameters).
func (h *UIHandler) httpError(w http.ResponseWriter, r *http.Request, status int, key string, args ...any) {
	http.Error(w, i18n.T(h.lang(r), key, args...), status)
}

// dnsNamesOfForm reads the list of domain names of a form. A form that does not carry the field at
// all is not an empty list (an empty list is sent as a field with no text): ok is false then, so
// that a request that forgot the field cannot clear the domains of a service.
func dnsNamesOfForm(r *http.Request) (names []string, ok bool) {
	if v, present := r.Form["dns_names[]"]; present {
		return v, true
	}
	v, present := r.Form["dns_names"]
	return v, present
}

// internalCommentOfForm tells whether the comment of an operator is an internal note. A note is
// internal unless the form says plainly that it is public (the page sends "false" first and "true"
// with the ticked box), so that a missing field takes the private side.
func internalCommentOfForm(r *http.Request) bool {
	values := r.Form["is_internal"]
	public := false
	for _, v := range values {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "on":
			return true
		case "false":
			public = true
		}
	}
	return !public
}

// keyGone answers a download of a private key that was already delivered. A browser gets the
// themed page that explains it; any other caller gets the plain text.
func (h *UIHandler) keyGone(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.renderErrorPage(w, r, http.StatusGone, i18n.T(lang, "server.download_key.gone_title"), i18n.T(lang, "server.download_key.gone"), i18n.T(lang, "server.download_key.gone_detail"))
		return
	}
	h.httpError(w, r, http.StatusGone, "server.download_key.gone")
}

// pageNotFound answers 404 in plain text, in the language of the request.
func (h *UIHandler) pageNotFound(w http.ResponseWriter, r *http.Request) {
	h.httpError(w, r, http.StatusNotFound, "server.error.not_found")
}

// Messages that a redirect hands to an operator page, or to the certificates page of a declarant, travel in the URL (?success=) as the
// code of a catalogue message from this list, signed for the account that was redirected and
// for the page (adminFlashURL, adminFlash). Anything else, which a link from another site could
// have put there, shows nothing. Operator pages show no ?error= banner: a refusal is an error page.
var (
	operatorSuccessFlash = map[string]bool{
		"server.operator.accepted":                                     true,
		"server.operator.accepted_issued_both":                         true,
		"server.operator.accepted_issued_wrpac":                        true,
		"server.operator.accepted_issued_wrprc":                        true,
		"server.operator.accepted_nothing_measure":                     true,
		"server.operator.accepted_nothing":                             true,
		"server.operator.supplement_sent":                              true,
		"server.operator.refused":                                      true,
		"server.operator.refused_no_address":                           true,
		"server.operator.refused_no_notifier":                          true,
		"server.operator.refused_not_queued":                           true,
		"server.operator.cert_revoked":                                 true,
		"server.operator.cert_revoked_publication_pending":             true,
		"server.operator.lifecycle_done":                               true,
		"server.operator.lifecycle_done_publication_pending":           true,
		"server.operator.lifecycle_done_no_notice_publication_pending": true,
		"server.declarant.lifecycle_publication_pending":               true,
		"server.operator.lifecycle_done_no_notice":                     true,
		"server.operator.rebased":                                      true,
		"server.operator.hold_lifted":                                  true,
		"server.operator.hold_lifted_several":                          true,
		"server.operator.hold_lifted_nothing_issued":                   true,
	}
)

// yesNo returns the displayed form of a boolean (comparison in the review).
func yesNo(lang string, b bool) string {
	if b {
		return i18n.T(lang, "common.yes")
	}
	return i18n.T(lang, "common.no")
}

// wrprcReadyJSON returns the content shown in place of the decoded WRPRC when
// the token is not readable.
func wrprcReadyJSON(lang string) string {
	b, err := json.MarshalIndent(map[string]string{"message": i18n.T(lang, "server.certs.wrprc_ready")}, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

func (h *UIHandler) getResponseDays() int {
	if h.policyCfg.ResponseDays > 0 {
		return h.policyCfg.ResponseDays
	}
	return 10
}

// HandleOperatorFile serves GET /operator
func (h *UIHandler) HandleOperatorFile(w http.ResponseWriter, r *http.Request) {
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}

	lang := h.lang(r)
	tab := r.URL.Query().Get("tab")
	if tab == "" {
		tab = "todo"
	}

	allReqs, unreadable, err := h.listRequestsCounting(repository.RequestFilter{})
	if err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.requests_read_error")
		return
	}

	var countTodo, countMine, countSupplements, countAll int
	var fileItems []OperatorFileItem

	now := time.Now().UTC()
	respDays := h.getResponseDays()

	for _, req := range allReqs {
		// The queue lists the requests of the identity block (art. 6(3a)) and the changes held for an
		// operator, which would otherwise wait for someone to type their address.
		if req.Type != model.ReqTypeCreate && req.Type != model.ReqTypeUpdateIdentity && req.HeldReason == "" {
			continue
		}

		countAll++
		if req.Status == model.ReqStatusUnderReview || req.Status == model.ReqStatusSubmitted {
			countTodo++
		}
		if req.AssignedTo == user.Username && req.Status != model.ReqStatusApplied && req.Status != model.ReqStatusRefused && req.Status != model.ReqStatusAbandoned {
			countMine++
		}
		if req.Status == model.ReqStatusNeedsSupplement {
			countSupplements++
		}

		// Filter according to selected tab
		matched := false
		switch tab {
		case "todo":
			matched = (req.Status == model.ReqStatusUnderReview || req.Status == model.ReqStatusSubmitted)
		case "mine":
			matched = (req.AssignedTo == user.Username && req.Status != model.ReqStatusApplied && req.Status != model.ReqStatusRefused && req.Status != model.ReqStatusAbandoned)
		case "supplements":
			matched = (req.Status == model.ReqStatusNeedsSupplement)
		case "all":
			matched = true
		}

		if !matched {
			continue
		}

		var due time.Time
		if req.ResponseDueAt != nil {
			due = *req.ResponseDueAt
		} else {
			due = req.CreatedAt.Add(time.Duration(respDays) * 24 * time.Hour)
		}

		daysRem := int(time.Until(due).Hours() / 24)
		urgency := "NORMAL"
		if now.After(due) {
			urgency = "OVERDUE"
		} else if daysRem <= 3 {
			urgency = "URGENT"
		}

		warnCount := 0
		for _, chk := range req.Checks {
			if strings.EqualFold(chk.Result, "WARN") || strings.EqualFold(chk.Result, "WARNING") {
				warnCount++
			}
		}

		subStr := req.CreatedAt.Format("02/01/2006 15:04")
		if req.SubmittedAt != nil {
			subStr = req.SubmittedAt.Format("02/01/2006 15:04")
		}

		heldReason := ""
		if isHeldRequest(req) {
			heldReason = heldReasonText(lang, req.HeldReason)
		}
		fileItems = append(fileItems, OperatorFileItem{
			HeldReason:     heldReason,
			RequestID:      req.RequestID,
			Type:           req.Type,
			WRPIdentifier:  req.Proposed.Identifier,
			LegalName:      req.Proposed.LegalName,
			SubmittedAt:    req.CreatedAt,
			SubmittedAtStr: subStr,
			ResponseDueAt:  &due,
			DeadlineStr:    due.Format("02/01/2006"),
			DaysRemaining:  daysRem,
			Urgency:        urgency,
			Status:         req.Status,
			WarningsCount:  warnCount,
			AssignedTo:     req.AssignedTo,
			IsMine:         req.AssignedTo == user.Username,
		})
	}

	// Sort: OVERDUE first, then URGENT, then NORMAL, then by CreatedAt asc
	sort.SliceStable(fileItems, func(i, j int) bool {
		urgencyRank := func(u string) int {
			switch u {
			case "OVERDUE":
				return 0
			case "URGENT":
				return 1
			default:
				return 2
			}
		}
		if urgencyRank(fileItems[i].Urgency) != urgencyRank(fileItems[j].Urgency) {
			return urgencyRank(fileItems[i].Urgency) < urgencyRank(fileItems[j].Urgency)
		}
		return fileItems[i].SubmittedAt.Before(fileItems[j].SubmittedAt)
	})

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	overdueAlerts := h.noticeAlerts(r, lang)

	data := OperatorFileViewData{
		Lang:             lang,
		CurrentNav:       "operator",
		LangSwitchQuery:  buildLangSwitchQuery(r),
		PageTitle:        i18n.T(lang, "server.title.operator_queue"),
		User:             user,
		CurrentTab:       tab,
		Items:            fileItems,
		CountTodo:        countTodo,
		CountMine:        countMine,
		CountSupplements: countSupplements,
		CountAll:         countAll,
		OverdueAlerts:    overdueAlerts,
		Unreadable:       unreadableRequestsNotice(lang, unreadable),
		CSRFToken:        csrfToken,
		DebugEnabled:     h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "operator_queue.html", data)
}

// HandleOperatorAssign serves POST /operator/requests/{id}/assign
func (h *UIHandler) HandleOperatorAssign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	assignee := strings.TrimSpace(r.FormValue("assignee"))
	if assignee == "" {
		assignee = user.Username
	}
	// The assignee is an existing, active operator or administrator account.
	if utf8.RuneCountInString(assignee) > maxAssigneeLength || !h.isAssignable(assignee, user) {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.assignee_invalid")
		return
	}

	_, err := h.updateRequest(r.Context(), reqID, true, requestIsOpen, func(req *model.Request) (*model.AuditEntry, error) {
		// The person who filed a request does not take part in its review (also as assignee).
		if req.SubmittedBy != "" && req.SubmittedBy == assignee {
			return nil, errAssigneeIsAuthor
		}
		previous := req.AssignedTo
		req.AssignedTo = assignee
		req.UpdatedAt = time.Now().UTC()
		return h.auditEntry(r, user, "REQUEST_ASSIGNED", req.RequestID, map[string]string{
			"wrp_id": req.WRPIdentifier, "assignee": assignee, "previous_assignee": previous,
		}), nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errAssigneeIsAuthor):
			h.httpError(w, r, http.StatusBadRequest, "server.operator.assignee_invalid")
		case h.requestUpdateStatus(w, r, err):
		default:
			logInternalError("assigning a request", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
		}
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s", reqID), http.StatusSeeOther)
}

// maxAssigneeLength bounds the account name given as the assignee of a request.
const maxAssigneeLength = 128

var errAssigneeIsAuthor = errors.New("the assignee filed the request")

// isAssignable reports whether name is the account of an active operator or administrator.
// The signed-in operator is always accepted: their own account is what authenticated the call.
func (h *UIHandler) isAssignable(name string, signedIn *model.User) bool {
	if signedIn != nil && name == signedIn.Username {
		return true
	}
	u, err := h.repo.GetUser(name)
	return err == nil && u != nil && auth.IsStaff(u) && u.EffectiveStatus() == model.UserStatusActive
}

// HandleOperatorInstruction serves GET /operator/requests/{id}
func (h *UIHandler) HandleOperatorInstruction(w http.ResponseWriter, r *http.Request) {
	user := h.requireOperator(w, r)
	if user == nil {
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

	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}

	// Separation of duties: an operator cannot review their own request
	if req.SubmittedBy != "" && user.Username != "" && req.SubmittedBy == user.Username {
		h.httpError(w, r, http.StatusForbidden, "server.operator.own_request_review")
		return
	}

	lang := h.lang(r)

	// Check existing WRP and conflict: a request is stale when the registered content is no longer
	// the one it was prepared on (a version raised by a key delivery or a notice does not count).
	existingWRP, _ := h.repo.GetWRP(req.Proposed.Identifier)

	// Opening an open request may store a change: it is taken into review when it was filed
	// without being sent to the operators, and the data the page needs is initialised. The
	// change is made on the locked, freshly read request, and only while it is still open: a
	// decision taken meanwhile is never undone by a page view.
	baseAhead := existingWRP != nil && req.BaseVersion > 0 && existingWRP.Version < req.BaseVersion
	if requestIsOpen(req) && (req.Status == model.ReqStatusSubmitted || len(req.DomainValidations) == 0 || baseAhead) {
		updated, err := h.updateRequest(r.Context(), reqID, true, requestIsOpen, func(locked *model.Request) (*model.AuditEntry, error) {
			if existingWRP != nil && locked.BaseVersion > 0 && existingWRP.Version < locked.BaseVersion {
				locked.BaseVersion = existingWRP.Version
			}
			if len(locked.DomainValidations) == 0 {
				locked.InitDomainValidationsWithExisting(existingWRP)
			}
			return nil, nil
		})
		switch {
		case err == nil:
			req = updated
		case errors.Is(err, repository.ErrRequestAlreadyProcessed):
			// Decided meanwhile: the page shows the request as it now is.
			if fresh, gerr := h.repo.GetRequest(reqID); gerr == nil && fresh != nil {
				req = fresh
			}
		default:
			logInternalError("opening a request", err)
		}
	}

	// Check the version conflict
	hasConflict := false
	conflictMsg := ""
	if existingWRP != nil && req.Status == model.ReqStatusUnderReview {
		switch {
		case req.BaseContent != "":
			if !req.BaseIsCurrent(existingWRP) {
				hasConflict = true
				conflictMsg = i18n.T(lang, "server.instruction.version_conflict", existingWRP.Identifier, existingWRP.Version, req.BaseVersion)
			}
		case req.BaseVersion > 0 && existingWRP.Version > req.BaseVersion:
			hasConflict = true
			conflictMsg = i18n.T(lang, "server.instruction.version_conflict", existingWRP.Identifier, existingWRP.Version, req.BaseVersion)
		}
	}

	// Compute diff fields
	var diffFields []DiffField
	if existingWRP != nil {
		addDiff := func(label, oldV, newV string) {
			diffFields = append(diffFields, DiffField{
				Label:     label,
				OldVal:    oldV,
				NewVal:    newV,
				IsChanged: oldV != newV,
			})
		}
		addDiff(i18n.T(lang, "server.instruction.diff_legal_name"), existingWRP.LegalName, req.Proposed.LegalName)
		addDiff(i18n.T(lang, "server.instruction.diff_trade_name"), existingWRP.TradeName, req.Proposed.TradeName)
		addDiff(i18n.T(lang, "server.instruction.diff_country"), existingWRP.Country, req.Proposed.Country)
		addDiff(i18n.T(lang, "server.instruction.diff_psb"), yesNo(lang, existingWRP.IsPSB), yesNo(lang, req.Proposed.IsPSB))
		addDiff(i18n.T(lang, "server.instruction.diff_url"), existingWRP.URL, req.Proposed.URL)

		oldAddr, newAddr := "—", "—"
		if existingWRP.PostalAddress != nil {
			oldAddr = fmt.Sprintf("%s, %s %s, %s", existingWRP.PostalAddress.StreetAddress, existingWRP.PostalAddress.PostalCode, existingWRP.PostalAddress.Locality, existingWRP.PostalAddress.Country)
		}
		if req.Proposed.PostalAddress != nil {
			newAddr = fmt.Sprintf("%s, %s %s, %s", req.Proposed.PostalAddress.StreetAddress, req.Proposed.PostalAddress.PostalCode, req.Proposed.PostalAddress.Locality, req.Proposed.PostalAddress.Country)
		}
		addDiff(i18n.T(lang, "server.instruction.diff_address"), oldAddr, newAddr)

		oldRep, newRep := "—", "—"
		if existingWRP.LegalRepresentative != nil {
			oldRep = fmt.Sprintf("%s (%s, %s)", existingWRP.LegalRepresentative.Name, existingWRP.LegalRepresentative.Role, existingWRP.LegalRepresentative.Email)
		}
		if req.Proposed.LegalRepresentative != nil {
			newRep = fmt.Sprintf("%s (%s, %s)", req.Proposed.LegalRepresentative.Name, req.Proposed.LegalRepresentative.Role, req.Proposed.LegalRepresentative.Email)
		}
		addDiff(i18n.T(lang, "server.instruction.diff_legal_rep"), oldRep, newRep)

		oldDPA, newDPA := existingWRP.SupervisoryAuthority.Name, req.Proposed.SupervisoryAuthority.Name
		addDiff(i18n.T(lang, "server.instruction.diff_dpa"), oldDPA, newDPA)

		oldDNS := strings.Join(crypto.ExtractSANDNSNames(existingWRP), ", ")
		newDNS := strings.Join(crypto.ExtractSANDNSNames(&req.Proposed), ", ")
		addDiff(i18n.T(lang, "server.instruction.diff_dns"), oldDNS, newDNS)
	}

	if len(req.DomainValidations) == 0 {
		// Display only: a request that is not open is not written by a page view.
		req.InitDomainValidationsWithExisting(existingWRP)
	}

	respDays := h.getResponseDays()
	var due time.Time
	if req.ResponseDueAt != nil {
		due = *req.ResponseDueAt
	} else {
		due = req.CreatedAt.Add(time.Duration(respDays) * 24 * time.Hour)
	}
	daysRem := int(time.Until(due).Hours() / 24)
	urgency := "NORMAL"
	if time.Now().After(due) {
		urgency = "OVERDUE"
	} else if daysRem <= 3 {
		urgency = "URGENT"
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	successMsg := h.adminFlash(r, lang, r.URL.Query(), "success")
	errorMsg := ""
	retained := retainedDecisionOf(r.Context())
	if retained != nil {
		errorMsg = retained.Message
	}

	hasIdentityDiff := true
	if existingWRP != nil {
		diff := workflow.ClassifyDiff(existingWRP, &req.Proposed)
		hasIdentityDiff = diff.HasIdentityDiff
	} else if req.Type == model.ReqTypeUpdateTransparency {
		hasIdentityDiff = false
	}

	originReqID := ""
	originOp := ""
	originDate := ""
	if existingWRP != nil {
		reqs, unreadable, err := h.listRequestsCounting(repository.RequestFilter{WRPIdentifier: existingWRP.Identifier})
		if err != nil {
			logInternalError("opening the review of a request: listing the requests of the organisation", err)
			unreadable = 0
			if errorMsg == "" {
				errorMsg = i18n.T(lang, "server.operator.requests_read_error")
			}
		}
		if errorMsg == "" {
			errorMsg = unreadableRequestsNotice(lang, unreadable)
		}
		for _, r := range reqs {
			if r.Status == model.ReqStatusApplied || r.Status == model.ReqStatusAccepted {
				if originReqID == "" || r.Type == model.ReqTypeCreate {
					originReqID = r.RequestID
					if r.Decision != nil && r.Decision.DecidedBy != "" {
						originOp = r.Decision.DecidedBy
					} else {
						originOp = r.SubmittedBy
					}
					if r.Decision != nil && !r.Decision.DecidedAt.IsZero() {
						originDate = r.Decision.DecidedAt.Format("02/01/2006")
					}
				}
			}
		}
		if originDate == "" && !existingWRP.RegisteredAt.IsZero() {
			originDate = existingWRP.RegisteredAt.Format("02/01/2006")
		}
		if originOp == "" {
			originOp = "operator_audit"
		}
		if originReqID == "" {
			originReqID = "req-origin-001"
		}
	}

	hasAnnex3 := false
	for _, srv := range req.Proposed.Services {
		for _, ent := range srv.Entitlements {
			if isAnnex3Entitlement(ent) {
				hasAnnex3 = true
				break
			}
		}
		if hasAnnex3 {
			break
		}
	}

	// The page shows the reason of a hold as a catalogue message, never as the stored error text.
	shown := withHeldReasonTranslated(lang, req)
	heldReason := ""
	if isHeldRequest(req) {
		heldReason = heldReasonText(lang, req.HeldReason)
	}

	measuredUses := h.measuredUsesOf(lang, req)
	data := OperatorInstructionViewData{
		HeldReason:               heldReason,
		Lang:                     lang,
		CurrentNav:               "operator",
		LangSwitchQuery:          buildLangSwitchQuery(r),
		PageTitle:                i18n.T(lang, "server.title.instruction", req.RequestID),
		User:                     user,
		Request:                  shown,
		ExistingWRP:              existingWRP,
		HasVersionConflict:       hasConflict,
		ConflictMessage:          conflictMsg,
		DiffFields:               diffFields,
		HasIdentityDiff:          hasIdentityDiff,
		Trust:                    h.getTrustInfo(),
		DaysRemaining:            daysRem,
		Urgency:                  urgency,
		Checks:                   shown.Checks,
		AppealText:               h.getAppealText(lang),
		CSRFToken:                csrfToken,
		SuccessMsg:               successMsg,
		ErrorMsg:                 errorMsg,
		ExistingWRPValidatedDate: originDate,
		ExistingWRPOperator:      originOp,
		OriginRequestID:          originReqID,
		HasAnnex3Entitlement:     hasAnnex3,
		DebugEnabled:             h.DebugEnabled(),
		MeasuredUses:             measuredUses,
		MeasureCase:              measureCaseOf(measuredUses),
		MandateView:              mandateViewKind(h.mandateDocument(req)),
	}
	status := http.StatusOK
	if retained != nil {
		status, data.RetainedBox, data.RetainedText = http.StatusBadRequest, retained.Box, retained.Text
	}

	h.renderTemplateStatus(w, r, "operator_review.html", data, status)
}

// HandleOperatorDecision serves POST /operator/requests/{id}/decision
func (h *UIHandler) HandleOperatorDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}

	// Separation of duties: an operator cannot decide on their own request
	if req.SubmittedBy != "" && user.Username != "" && req.SubmittedBy == user.Username {
		h.httpError(w, r, http.StatusForbidden, "server.operator.own_request_decide")
		return
	}

	// The action is checked before the request is taken into review or changed: a missing or unknown one is
	// refused, and so is an acceptance that carries a refusal reason or a request for documents
	// (the form of a decision other than the one the operator meant).
	action := strings.ToUpper(strings.TrimSpace(r.FormValue("action")))
	switch action {
	case "ACCEPT":
		for _, field := range []string{"refusal_reason", "reason", "supplement_message", "message"} {
			if strings.TrimSpace(r.FormValue(field)) != "" {
				h.httpError(w, r, http.StatusBadRequest, "server.operator.accept_with_text")
				return
			}
		}
	case "SUPPLEMENT", "REFUSE":
	default:
		h.httpError(w, r, http.StatusBadRequest, "server.error.unknown_action")
		return
	}

	// A request filed without being sent to the operators (SUBMITTED) is taken into review
	// here, so that it can be decided.
	if req.Status == model.ReqStatusSubmitted {
		if _, err := h.updateRequest(r.Context(), reqID, true, requestInReview, nil); err != nil {
			if !h.requestUpdateStatus(w, r, err) {
				logInternalError("operator decision: taking the request into review", err)
				h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
			}
			return
		}
		if req, err = h.repo.GetRequest(reqID); err != nil || req == nil {
			h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
			return
		}
	}

	// Idempotence: the request must be under review
	if req.Status != model.ReqStatusUnderReview {
		h.httpError(w, r, http.StatusConflict, "server.operator.already_processed")
		return
	}

	now := time.Now().UTC()

	switch action {
	case "ACCEPT":
		// The preconditions of an acceptance are shared with the API (workflow.CheckAcceptance):
		// version, review grid, Annex III status and domain validation.
		existingWRP, _ := h.repo.GetWRP(req.Proposed.Identifier)
		acceptance, err := workflow.CheckAcceptance(existingWRP, req, user.Username, func(criterion string) bool {
			v := r.FormValue(criterion)
			return v == "on" || v == "true" || v == "1"
		})
		if err != nil {
			var missing *workflow.CriterionMissingError
			var domains *workflow.DomainsNotValidatedError
			switch {
			case errors.Is(err, workflow.ErrNotUnderReview):
				h.httpError(w, r, http.StatusConflict, "server.operator.already_processed")
			case errors.Is(err, workflow.ErrOwnRequest):
				h.httpError(w, r, http.StatusForbidden, "server.operator.own_request_decide")
			case errors.Is(err, workflow.ErrVersionConflict):
				h.httpError(w, r, http.StatusBadRequest, "server.operator.version_conflict_blocking")
			case errors.Is(err, workflow.ErrAlreadyRegistered):
				h.httpError(w, r, http.StatusConflict, "decision.error.already_registered")
			case errors.As(err, &missing) && missing.Criterion == workflow.CheckAnnexIIIStatus:
				h.httpError(w, r, http.StatusBadRequest, "server.operator.criterion_annex3")
			case errors.As(err, &missing) && missing.FullGrid:
				h.httpError(w, r, http.StatusBadRequest, "server.operator.criterion_missing_all", missing.Criterion)
			case errors.As(err, &missing):
				h.httpError(w, r, http.StatusBadRequest, "server.operator.criterion_missing", missing.Criterion)
			case errors.As(err, &domains):
				h.httpError(w, r, http.StatusBadRequest, "server.operator.domains_unvalidated", strings.Join(domains.Domains, ", "))
			default:
				logInternalError("operator decision: checking the acceptance", err)
				h.httpError(w, r, http.StatusInternalServerError, "server.operator.apply_error")
			}
			return
		}
		// An intended use that the acceptance would issue under an operator measure needs the
		// operator's explicit confirmation, use by use. Without it nothing is issued or stored.
		applyOpts, unconfirmed, err := h.confirmedMeasures(req, r.Form["confirm_measure"])
		if err != nil {
			logInternalError("operator decision: looking for measures on the intended uses", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.operator.apply_error")
			return
		}
		if unconfirmed != "" {
			h.httpError(w, r, http.StatusConflict, "server.operator.measure_unconfirmed", unconfirmed)
			return
		}
		// A lowered base version stays on this copy: ApplyAcceptedRequest stores it with the
		// application, under the lock of the request. Storing the copy here, outside any lock,
		// could put a request decided meanwhile back to review.
		reviewGrid := acceptance.ReviewGrid

		// 3. Prepare decision and applied status on request
		prevStatus := req.Status
		req.Status = model.ReqStatusApplied
		req.Decision = &model.Decision{
			DecidedAt:  now,
			DecidedBy:  user.Username,
			Outcome:    "ACCEPTED",
			Reason:     workflow.AcceptedDecisionReason,
			Appeals:    h.getAppealText(h.notificationLang()),
			ReviewGrid: reviewGrid,
		}
		req.History = append(req.History, model.RequestHistoryEntry{
			At:      now,
			By:      user.Username,
			From:    prevStatus,
			To:      model.ReqStatusApplied,
			Comment: acceptanceComment,
		})
		req.UpdatedAt = now

		// Apply request: issues certificates in-memory and writes entity, certs, tokens, and request in a single atomic transaction
		if h.issuanceSvc != nil {
			if err := h.applyAccepted(req, user.Username, applyOpts); err != nil {
				req.Status = prevStatus
				if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
					h.httpError(w, r, http.StatusConflict, "server.operator.processed_concurrently")
					return
				}
				if errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
					h.httpError(w, r, http.StatusConflict, "server.operator.measure_unconfirmed", err.Error()[strings.LastIndex(err.Error(), ": ")+2:])
					return
				}
				if errors.Is(err, issuance.ErrWRPNotActive) {
					h.httpError(w, r, http.StatusConflict, "server.operator.wrp_not_active")
					return
				}
				if errors.Is(err, repository.ErrDuplicateOrganisation) {
					h.httpError(w, r, http.StatusConflict, "server.operator.identifier_taken")
					return
				}
				if errors.Is(err, issuance.ErrCertificateOnHold) {
					h.httpError(w, r, http.StatusConflict, "server.operator.certificate_on_hold")
					return
				}
				// The registered content changed, or the request did, between the checks above and the write.
				if errors.Is(err, issuance.ErrStaleRequest) {
					h.httpError(w, r, http.StatusConflict, "server.operator.request_stale")
					return
				}
				if errors.Is(err, issuance.ErrRequestChanged) {
					h.httpError(w, r, http.StatusConflict, "server.operator.request_changed")
					return
				}
				// The organisation changed between the checks above and the write.
				if errors.Is(err, repository.ErrConflict) {
					h.httpError(w, r, http.StatusConflict, "server.operator.processed_concurrently")
					return
				}
				if errors.Is(err, issuance.ErrDomainsNotValidated) {
					_, unvalidated := req.AllDomainsValidated()
					h.httpError(w, r, http.StatusBadRequest, "server.operator.domains_unvalidated", strings.Join(unvalidated, ", "))
					return
				}
				logInternalError("operator decision: applying the request", err)
				h.httpError(w, r, http.StatusInternalServerError, "server.operator.apply_error")
				return
			}
		}

		if h.notifier != nil {
			workflow.NotifyDecision(r.Context(), h.repo, h.notifier, req, prevStatus, h.notificationLang(), workflow.AcceptedDecisionReason)
		}

		http.Redirect(w, r, h.adminFlashURL(r, "/operator/requests/"+reqID, "success", acceptanceBannerKey(h.repo, req)), http.StatusSeeOther)

	case "SUPPLEMENT":
		msg := strings.TrimSpace(r.FormValue("supplement_message"))
		if msg == "" {
			msg = strings.TrimSpace(r.FormValue("message"))
		}
		if msg == "" {
			h.refuseDecisionText(w, r, "supplement", msg, "server.operator.supplement_required")
			return
		}
		if key := commentRefusal(msg); key != "" {
			h.refuseDecisionText(w, r, "supplement", msg, key)
			return
		}

		prevStatus := req.Status
		stored, err := h.reviewOutcome(r.Context(), reqID, func(req *model.Request) (*model.AuditEntry, error) {
			prevStatus = req.Status
			req.Status = model.ReqStatusNeedsSupplement
			req.Comments = append(req.Comments, model.CommentEntry{
				ID:         fmt.Sprintf("comm-%d", time.Now().UnixNano()),
				At:         now,
				Author:     user.Username,
				Role:       user.Role,
				Message:    msg,
				IsInternal: false,
			})
			req.History = append(req.History, model.RequestHistoryEntry{
				At:      now,
				By:      user.Username,
				From:    prevStatus,
				To:      model.ReqStatusNeedsSupplement,
				Comment: fmt.Sprintf("Additional information requested: %s", msg),
			})
			req.UpdatedAt = now
			return h.auditEntry(r, user, "REQUEST_INFO_REQUESTED", req.RequestID, map[string]string{
				"outcome": "INFO_REQUIRED",
				"message": msg,
				"wrp":     req.WRPIdentifier,
			}), nil
		})
		if err != nil {
			if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
				h.httpError(w, r, http.StatusConflict, "server.operator.processed_concurrently")
				return
			}
			logInternalError("operator decision: saving the request", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
			return
		}
		req = stored

		if h.notifier != nil {
			if declarantEmail := h.declarantNoticeAddress(req); declarantEmail != "" {
				h.logNoticeQueueError("request status", h.notifier.NotifyRequestStatus(r.Context(), req, prevStatus, model.ReqStatusNeedsSupplement, msg, declarantEmail))
			}
		}

		http.Redirect(w, r, h.adminFlashURL(r, "/operator/requests/"+reqID, "success", "server.operator.supplement_sent"), http.StatusSeeOther)

	case "REFUSE":
		reason := strings.TrimSpace(r.FormValue("refusal_reason"))
		if reason == "" {
			reason = strings.TrimSpace(r.FormValue("reason"))
		}
		if reason == "" {
			h.refuseDecisionText(w, r, "refusal", reason, "server.operator.refusal_reason_required")
			return
		}
		if key := commentRefusal(reason); key != "" {
			h.refuseDecisionText(w, r, "refusal", reason, key)
			return
		}

		fullReason := workflow.RefusalReason(h.notificationLang(), reason, h.getAppealText(h.notificationLang()))
		prevStatus := req.Status
		stored, err := h.reviewOutcome(r.Context(), reqID, func(req *model.Request) (*model.AuditEntry, error) {
			prevStatus = req.Status
			req.Status = model.ReqStatusRefused
			req.Decision = &model.Decision{
				DecidedAt: now,
				DecidedBy: user.Username,
				Outcome:   "REFUSED",
				Reason:    fullReason,
				Appeals:   h.getAppealText(h.notificationLang()),
			}
			req.History = append(req.History, model.RequestHistoryEntry{
				At:      now,
				By:      user.Username,
				From:    prevStatus,
				To:      model.ReqStatusRefused,
				Comment: fmt.Sprintf("Request refused: %s", fullReason),
			})
			req.UpdatedAt = now
			// The same action and details as the refusal through the API.
			return h.auditEntry(r, user, "REQUEST_REFUSED", req.RequestID, map[string]string{
				"outcome": "REFUSED",
				"reason":  reason,
				"wrp":     req.WRPIdentifier,
			}), nil
		})
		if err != nil {
			if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
				h.httpError(w, r, http.StatusConflict, "server.operator.processed_concurrently")
				return
			}
			logInternalError("operator decision: saving the request", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
			return
		}
		req = stored

		// The banner says what happened to the notice, not that it was sent.
		banner := "server.operator.refused_no_notifier"
		if h.notifier != nil {
			switch {
			case workflow.NotifyDecision(r.Context(), h.repo, h.notifier, req, prevStatus, h.notificationLang(), fullReason):
				banner = "server.operator.refused"
			case workflow.DeclarantEmail(h.repo, req) == "":
				banner = "server.operator.refused_no_address"
			default:
				banner = "server.operator.refused_not_queued"
			}
		}

		http.Redirect(w, r, h.adminFlashURL(r, "/operator/requests/"+reqID, "success", banner), http.StatusSeeOther)

	default:
		h.httpError(w, r, http.StatusBadRequest, "server.error.unknown_action")
	}
}

// HandleOperatorComment serves POST /operator/requests/{id}/comment
func (h *UIHandler) HandleOperatorComment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	msg := strings.TrimSpace(r.FormValue("comment_message"))
	if msg != "" {
		if key := commentRefusal(msg); key != "" {
			h.httpError(w, r, http.StatusBadRequest, key)
			return
		}
		isInternal := internalCommentOfForm(r)
		_, err := h.updateRequest(r.Context(), reqID, true, requestIsOpen, func(req *model.Request) (*model.AuditEntry, error) {
			now := time.Now().UTC()
			req.Comments = append(req.Comments, model.CommentEntry{
				ID:         fmt.Sprintf("comm-%d", now.UnixNano()),
				At:         now,
				Author:     user.Username,
				Role:       user.Role,
				Message:    msg,
				IsInternal: isInternal,
			})
			req.UpdatedAt = now
			return nil, nil
		})
		if err != nil {
			if !h.requestUpdateStatus(w, r, err) {
				logInternalError("commenting a request", err)
				h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
			}
			return
		}
	} else if req, err := h.repo.GetRequest(reqID); err != nil || req == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}

	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s", reqID), http.StatusSeeOther)
}

// maxCommentLength bounds a comment of an operator, in characters.
const maxCommentLength = 4000

// commentRefusal returns the catalogue key of the reason why a free text is refused, "" when it is
// accepted: too long, holding a control character other than a line break or a tab (a NUL
// character cannot be stored in PostgreSQL), or holding a bidirectional or invisible formatting
// character (Unicode category Cf), which changes the order or the appearance of the text around it
// and which names refuse as well. A zero-width joiner is among them: the emoji that it joins are
// refused, the plain ones are accepted.
func commentRefusal(s string) string {
	if utf8.RuneCountInString(s) > maxCommentLength {
		return "server.operator.comment_too_long"
	}
	if model.CheckText(s) != nil {
		return "server.operator.comment_invalid_characters"
	}
	if strings.IndexFunc(s, isFormatCharacter) >= 0 {
		return "server.operator.comment_invisible_characters"
	}
	return ""
}

// HandleOperatorDomainsVerify serves POST /operator/requests/{id}/domains/verify
func (h *UIHandler) HandleOperatorDomainsVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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
	// The DNS lookups run first, on a copy and outside any lock; their result is then applied to
	// the request as it is stored when the row is locked.
	seen, err := h.repo.GetRequest(reqID)
	if err != nil || seen == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}
	existingWRP, _ := h.repo.GetWRP(seen.Proposed.Identifier)
	seen.InitDomainValidationsWithExisting(existingWRP)

	matchedDomains := map[string]bool{}
	var verifyErrors []string
	for _, entry := range seen.DomainValidations {
		if entry.Status == "verified" || entry.Status == "manual_override" {
			continue
		}
		fqdn := entry.TXTRecord
		if fqdn == "" {
			fqdn = fmt.Sprintf("_eudi-registrar.%s", entry.Domain)
		}
		records, err := LookupTXTFunc(fqdn)
		if err != nil {
			verifyErrors = append(verifyErrors, fmt.Sprintf("%s: DNS TXT check failed (%v)", entry.Domain, err))
			continue
		}
		matched := false
		for _, rec := range records {
			cleanRec := strings.Trim(strings.TrimSpace(rec), `"`)
			if cleanRec == entry.ExpectedTXT || strings.Contains(cleanRec, entry.ExpectedTXT) {
				matched = true
				break
			}
		}
		if matched {
			matchedDomains[entry.Domain] = true
		} else {
			verifyErrors = append(verifyErrors, fmt.Sprintf("%s: TXT token not found", entry.Domain))
		}
	}

	req, err := h.updateRequest(r.Context(), reqID, true, requestInReview, func(req *model.Request) (*model.AuditEntry, error) {
		req.InitDomainValidationsWithExisting(existingWRP)
		now := time.Now().UTC()
		updatedCount := 0
		for _, entry := range req.DomainValidations {
			if entry.Status == "verified" || entry.Status == "manual_override" || !matchedDomains[entry.Domain] {
				continue
			}
			entry.Status = "verified"
			entry.VerifiedAt = &now
			entry.VerifiedBy = user.Username
			entry.Comment = "DNS TXT validated"
			updatedCount++
		}
		req.UpdatedAt = now
		return h.auditEntry(r, user, "DOMAINS_DNS_VERIFIED", req.RequestID, map[string]string{
			"updated_count": fmt.Sprintf("%d", updatedCount),
			"errors":        strings.Join(verifyErrors, "; "),
		}), nil
	})
	if err != nil {
		if !h.requestUpdateStatus(w, r, err) {
			logInternalError("verifying the domains of a request", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
		}
		return
	}

	lang := h.lang(r)
	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s?lang=%s", req.RequestID, lang), http.StatusSeeOther)
}

// HandleOperatorDomainsOverride serves POST /operator/requests/{id}/domains/override
func (h *UIHandler) HandleOperatorDomainsOverride(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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
	domain := strings.ToLower(strings.TrimSpace(r.FormValue("domain")))
	comment := strings.TrimSpace(r.FormValue("comment"))
	if comment == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.override_comment_required")
		return
	}
	if key := commentRefusal(comment); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}

	seen, err := h.repo.GetRequest(reqID)
	if err != nil || seen == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}
	existingWRP, _ := h.repo.GetWRP(seen.Proposed.Identifier)

	req, err := h.updateRequest(r.Context(), reqID, true, requestInReview, func(req *model.Request) (*model.AuditEntry, error) {
		req.InitDomainValidationsWithExisting(existingWRP)
		now := time.Now().UTC()
		found := false
		for d, entry := range req.DomainValidations {
			if strings.EqualFold(d, domain) || strings.EqualFold(entry.Domain, domain) {
				entry.Status = "manual_override"
				entry.VerifiedAt = &now
				entry.VerifiedBy = user.Username
				entry.Comment = comment
				found = true
				break
			}
		}
		if !found {
			return nil, errDomainNotInRequest
		}
		req.UpdatedAt = now
		return h.auditEntry(r, user, "DOMAIN_VALIDATION_OVERRIDE", req.RequestID, map[string]string{
			"domain":   domain,
			"operator": user.Username,
			"comment":  comment,
		}), nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errDomainNotInRequest):
			h.httpError(w, r, http.StatusBadRequest, "server.operator.domain_not_in_request", domain)
		case h.requestUpdateStatus(w, r, err):
		default:
			logInternalError("overriding the validation of a domain", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
		}
		return
	}

	lang := h.lang(r)
	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s?lang=%s", req.RequestID, lang), http.StatusSeeOther)
}

var errDomainNotInRequest = errors.New("the domain is not in the request")

// HandleOperatorRequestDomainsEdit serves POST /operator/requests/{id}/domains
func (h *UIHandler) HandleOperatorRequestDomainsEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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
	_ = r.ParseMultipartForm(2 << 20)
	if FormHasNUL(r) {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.comment_invalid_characters")
		return
	}
	if !FormIsUTF8(r) {
		h.httpError(w, r, http.StatusBadRequest, "server.error.invalid_encoding")
		return
	}
	serviceID := strings.TrimSpace(r.FormValue("service_id"))
	comment := strings.TrimSpace(r.FormValue("comment"))
	if key := commentRefusal(comment); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}
	rawDNS, ok := dnsNamesOfForm(r)
	if !ok {
		h.httpError(w, r, http.StatusBadRequest, "server.error.dns_missing")
		return
	}

	validatedDNS, err := validator.ValidateServiceDNSNames(rawDNS)
	if err != nil {
		h.httpError(w, r, http.StatusBadRequest, "server.error.dns_invalid", err.Error())
		return
	}

	seen, err := h.repo.GetRequest(reqID)
	if err != nil || seen == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}
	existingWRP, _ := h.repo.GetWRP(seen.Proposed.Identifier)

	req, err := h.updateRequest(r.Context(), reqID, true, requestInReview, func(req *model.Request) (*model.AuditEntry, error) {
		// Find the service in the proposed record
		srvFound := false
		var oldDomains []string
		for i := range req.Proposed.Services {
			s := &req.Proposed.Services[i]
			if s.ServiceIdentifier == serviceID || (serviceID == "" && len(req.Proposed.Services) == 1) {
				oldDomains = s.DNSNames
				s.DNSNames = validatedDNS
				srvFound = true
				break
			}
		}
		if !srvFound {
			return nil, errServiceNotInRequest
		}

		now := time.Now().UTC()
		req.OperatorModified = true
		req.InitDomainValidationsWithExisting(existingWRP)

		// The declarant reads this entry: it names the registrar, never the account of the operator
		// (the audit row and the author of the entry keep it).
		historyComment := fmt.Sprintf("The registrar changed the domain names of the service: [%s]", strings.Join(validatedDNS, ", "))
		if comment != "" {
			historyComment += fmt.Sprintf(" (reason: %s)", comment)
		}
		req.History = append(req.History, model.RequestHistoryEntry{
			At:      now,
			By:      user.Username,
			From:    req.Status,
			To:      req.Status,
			Comment: historyComment,
		})
		req.UpdatedAt = now
		return h.auditEntry(r, user, "DNS_NAMES_CHANGED", req.RequestID, map[string]string{
			"operator":    user.Username,
			"service_id":  serviceID,
			"old_domains": strings.Join(oldDomains, ","),
			"new_domains": strings.Join(validatedDNS, ","),
			"comment":     comment,
		}), nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errServiceNotInRequest):
			h.httpError(w, r, http.StatusBadRequest, "server.operator.service_not_in_request")
		case isProcessed(err):
			h.httpError(w, r, http.StatusConflict, "server.operator.domains_locked")
		case h.requestUpdateStatus(w, r, err):
		default:
			logInternalError("editing the domains of a request", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
		}
		return
	}

	lang := h.lang(r)
	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s?lang=%s", req.RequestID, lang), http.StatusSeeOther)
}

var errServiceNotInRequest = errors.New("the service is not in the request")

// HandleOperatorWRPDomainsEdit serves POST /operator/wrp/{id}/domains
func (h *UIHandler) HandleOperatorWRPDomainsEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	wrpID := r.PathValue("id")
	if wrpID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "wrp" && i+1 < len(parts) {
				wrpID = parts[i+1]
				break
			}
		}
	}
	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.wrp_not_found")
		return
	}

	_ = r.ParseMultipartForm(2 << 20)
	if FormHasNUL(r) {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.comment_invalid_characters")
		return
	}
	if !FormIsUTF8(r) {
		h.httpError(w, r, http.StatusBadRequest, "server.error.invalid_encoding")
		return
	}
	serviceID := strings.TrimSpace(r.FormValue("service_id"))
	comment := strings.TrimSpace(r.FormValue("comment"))
	rawDNS, ok := dnsNamesOfForm(r)
	if !ok {
		h.httpError(w, r, http.StatusBadRequest, "server.error.dns_missing")
		return
	}

	validatedDNS, err := validator.ValidateServiceDNSNames(rawDNS)
	if err != nil {
		h.httpError(w, r, http.StatusBadRequest, "server.error.dns_invalid", err.Error())
		return
	}

	if key := commentRefusal(comment); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}
	// No request on a suspended or cancelled organisation (as for the declarant).
	if model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusRegistered {
		h.httpError(w, r, http.StatusConflict, "server.declarant.org_inactive_domains")
		return
	}
	if serviceID == "" && len(wrp.Services) == 1 {
		serviceID = wrp.Services[0].ServiceIdentifier
	}
	known := false
	for _, svc := range wrp.Services {
		if svc.ServiceIdentifier == serviceID {
			known = true
		}
	}
	if !known {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.service_not_in_org")
		return
	}

	// The declarant reads this text in the history of the request: it names the registrar, not the
	// account of the operator.
	summary := fmt.Sprintf("The registrar proposes to change the domain names of the service: [%s]", strings.Join(validatedDNS, ", "))
	if comment != "" {
		summary += fmt.Sprintf(" (reason: %s)", comment)
	}
	// The request goes through the submission path of every other identity request, so that an
	// operator can accept, refuse or ask for a supplement.
	req, _, errD := h.fileDomainChange(user, wrp, serviceID, validatedDNS, "OPERATOR_INITIATIVE", summary)
	if errD != nil {
		h.writeUIError(w, r, errD)
		return
	}

	lang := h.lang(r)
	http.Redirect(w, r, fmt.Sprintf("/operator/requests/%s?lang=%s", req.RequestID, lang), http.StatusSeeOther)
}

// HandleOperatorMandate serves GET /operator/requests/{id}/mandate
func (h *UIHandler) HandleOperatorMandate(w http.ResponseWriter, r *http.Request) {
	user := h.requireOperator(w, r)
	if user == nil {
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

	req, err := h.repo.GetRequest(reqID)
	if err != nil || req == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
		return
	}

	if data := h.mandateDocument(req); len(data) > 0 {
		// A download of a power of attorney leaves a trace, as through the API: the document is
		// personal data. The audit row comes first, and without it the document is not sent.
		if err := repository.RecordAudit(h.repo, h.auditEntry(r, user, "REQUEST_MANDATE_DOWNLOADED", reqID, map[string]string{
			"wrp": req.WRPIdentifier,
		})); err != nil {
			logInternalError("operator mandate: recording the download", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.operator.mandate_audit_error")
			return
		}
		// The type comes from the content and is limited to PDF, PNG and JPEG. An image is shown
		// inline (the review page frames it in a sandboxed frame). A PDF is never shown by the
		// browser from this page: a browser does not run its PDF viewer in a sandboxed frame, and
		// the sandbox is what keeps the file from being a page of this origin. It is served as an
		// attachment, which the operator opens in their own viewer. The name is chosen here, never
		// taken from the upload (it would go into a header).
		contentType := model.AttachmentContentType(data)
		disposition, name := "attachment", "mandate-"+reqID
		switch contentType {
		case "image/png":
			disposition, name = "inline", name+".png"
		case "image/jpeg":
			disposition, name = "inline", name+".jpg"
		case "application/pdf":
			name += ".pdf"
		default:
			name += ".bin"
		}
		// The file comes from a declarant: whatever it is, it is never a page of
		// this origin (the same protection as the API route of the mandate).
		w.Header().Set("Content-Security-Policy", mandateFileCSP)
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if cd := mime.FormatMediaType(disposition, map[string]string{"filename": name}); cd != "" {
			w.Header().Set("Content-Disposition", cd)
		} else {
			w.Header().Set("Content-Disposition", disposition)
		}
		_, _ = w.Write(data)
		return
	}

	// Render fallback electronic mandate statement (catalogue texts)
	lang := h.lang(r)
	esc := template.HTMLEscapeString
	// The statement is generated here (no script, inline style only).
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	repName := i18n.T(lang, "server.mandate.rep_not_specified")
	repRole := i18n.T(lang, "server.mandate.rep_role_default")
	if req.Proposed.LegalRepresentative != nil {
		if req.Proposed.LegalRepresentative.Name != "" {
			repName = req.Proposed.LegalRepresentative.Name
		}
		if req.Proposed.LegalRepresentative.Role != "" {
			repRole = req.Proposed.LegalRepresentative.Role
		}
	}
	submittedAt := i18n.FormatDate(lang, req.CreatedAt, i18n.StyleDateTimeSec) + " UTC"
	// The reference is what the declarant typed; the registrar checked nothing about it.
	mandateRef := "-"
	for _, ev := range req.Evidence {
		if ev.Kind == "power_of_attorney" && ev.Ref != "" {
			mandateRef = ev.Ref
			break
		}
	}

	htmlContent := fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s">
<head>
  <meta charset="utf-8">
  <title>%s</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; margin: 0; line-height: 1.5; }
    .box { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1.5rem; max-width: 600px; margin: 0 auto; }
    h2 { color: #38bdf8; margin-top: 0; }
    .field { margin-bottom: 0.8rem; font-size: 0.95rem; }
    .label { color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; font-weight: 600; }
    .note { background: rgba(148, 163, 184, 0.1); border: 1px solid #475569; color: #cbd5e1; padding: 0.75rem; border-radius: 6px; font-size: 0.85rem; margin-top: 1rem; }
  </style>
</head>
<body>
  <div class="box">
    <h2>%s</h2>
    <div class="field">
      <div class="label">%s</div>
      <div><strong>%s</strong> (%s)</div>
    </div>
    <div class="field">
      <div class="label">%s</div>
      <div>%s (%s)</div>
    </div>
    <div class="field">
      <div class="label">%s</div>
      <div>%s</div>
    </div>
    <div class="field">
      <div class="label">%s</div>
      <div>%s</div>
    </div>
    <div class="note">
      %s
    </div>
  </div>
</body>
</html>`,
		esc(lang),
		esc(i18n.T(lang, "server.mandate.page_title")),
		esc(i18n.T(lang, "server.mandate.heading")),
		esc(i18n.T(lang, "server.mandate.org_label")),
		esc(req.Proposed.LegalName),
		esc(req.Proposed.Identifier),
		esc(i18n.T(lang, "server.mandate.rep_label")),
		esc(repName),
		esc(repRole),
		esc(i18n.T(lang, "server.mandate.submitted_label")),
		esc(i18n.T(lang, "server.mandate.submitted_value", req.SubmittedBy, submittedAt)),
		esc(i18n.T(lang, "server.mandate.reference_label")),
		esc(mandateRef),
		esc(i18n.T(lang, "server.mandate.no_document")),
	)
	h.writeHTMLPage(w, r, http.StatusOK, []byte(htmlContent))
}

// HandleOperatorWRP serves GET /operator/wrp/{id}
func (h *UIHandler) HandleOperatorWRP(w http.ResponseWriter, r *http.Request) {
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}

	wrpID := r.PathValue("id")
	if wrpID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "wrp" && i+1 < len(parts) {
				wrpID = parts[i+1]
				break
			}
		}
	}

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.wrp_not_found")
		return
	}

	lang := h.lang(r)

	activeWRPACs, activeWRPRCs := 0, 0
	for _, c := range wrp.Certificates {
		if c.Status == "VALID" {
			if c.Type == "WRPAC" {
				activeWRPACs++
			} else {
				activeWRPRCs++
			}
		}
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	heldRequests, unreadable := h.heldRequestsOf(lang, wrp.Identifier)
	data := OperatorWRPViewData{
		Lang:                          lang,
		CurrentNav:                    "operator",
		LangSwitchQuery:               buildLangSwitchQuery(r),
		PageTitle:                     i18n.T(lang, "server.title.operator_wrp", wrp.Identifier),
		User:                          user,
		WRP:                           wrp,
		ActiveWRPACs:                  activeWRPACs,
		ActiveWRPRCs:                  activeWRPRCs,
		HeldRequests:                  heldRequests,
		LiftViews:                     h.liftViewsOf(wrp),
		RenewalsHeld:                  h.renewalsHeldOf(lang, wrp),
		AccessCertificateBeyondRecord: h.accessCertificateBeyondRecord(wrp),
		RenewalBlockedReason:          h.renewalBlockedReason(lang, wrp),
		EditableDomains:               model.CanonicalWRPStatus(wrp.Status) == model.WRPStatusRegistered,
		CSRFToken:                     csrfToken,
		SuccessMsg:                    h.adminFlash(r, lang, r.URL.Query(), "success"),
		ErrorMsg:                      unreadableRequestsNotice(lang, unreadable),
		DebugEnabled:                  h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "operator_wrp.html", data)
}

// reasonedRevoker is implemented by the issuance service: it revokes one certificate with a reason
// code and a reason text.
type reasonedRevoker interface {
	RevokeCertificateWithReasonAs(wrpID, certID, reasonCode, reasonText, actor, role string) error
}

// HandleOperatorRevokeCert serves POST /operator/wrp/{id}/revoke-cert
func (h *UIHandler) HandleOperatorRevokeCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}

	wrpID := r.PathValue("id")
	if wrpID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "wrp" && i+1 < len(parts) {
				wrpID = parts[i+1]
				break
			}
		}
	}

	certID := strings.TrimSpace(r.FormValue("cert_id"))
	if certID == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.cert_id_required")
		return
	}
	// The reason has a code from a short list and a text kept with the measure: neither has a default.
	reasonCode := strings.TrimSpace(r.FormValue("reason_code"))
	reasonText := strings.TrimSpace(r.FormValue("reason_text"))
	if !slices.Contains(issuance.RevocationReasonCodes, reasonCode) || reasonText == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.revoke_reason_required")
		return
	}
	if utf8.RuneCountInString(reasonText) > maxHoldReasonLength {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.comment_too_long")
		return
	}
	if key := singleLineRefusal(reasonText); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}

	revoker, ok := h.issuanceSvc.(reasonedRevoker)
	if !ok {
		h.httpError(w, r, http.StatusServiceUnavailable, "server.operator.hold_unavailable")
		return
	}
	if err := revoker.RevokeCertificateWithReasonAs(wrpID, certID, reasonCode, reasonText, user.Username, user.Role); err != nil {
		if errors.Is(err, issuance.ErrPublicationPending) {
			// The measure is committed and audited; the periodic job publishes the lists again at its
			// next check, whose interval the banner says.
			logInternalError("certificate revocation: publication", err)
			http.Redirect(w, r, h.adminFlashURL(r, "/operator/wrp/"+wrpID, "success", "server.operator.cert_revoked_publication_pending", publicationRetryMinutes(err)), http.StatusSeeOther)
			return
		}
		if errors.Is(err, issuance.ErrRevocationReasonRequired) {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.revoke_reason_required")
			return
		}
		if errors.Is(err, repository.ErrNotFound) {
			h.httpError(w, r, http.StatusNotFound, "server.operator.revoke_cert_not_found")
			return
		}
		if errors.Is(err, repository.ErrConflict) {
			h.httpError(w, r, http.StatusConflict, "server.operator.revoke_cert_already_revoked")
			return
		}
		logInternalError("certificate revocation", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.revoke_error")
		return
	}

	http.Redirect(w, r, h.adminFlashURL(r, "/operator/wrp/"+wrpID, "success", "server.operator.cert_revoked"), http.StatusSeeOther)
}

// notifyWhenOrganisationAsked decides whether a suspension or a cancellation that the
// organisation asked for itself (origin WRP_SELF, Article 9(3)) also queues the notices
// of Article 9(5). It is on: the registrar notifies the organisation and both certificate
// providers whatever the origin, which is the safe default (an organisation that is
// notified of its own request loses nothing, a provider that is not notified keeps
// trusting a revoked certificate). Whether the regulation requires the notice in that
// case is a question for the maintainers; turning this off is the only change needed.
const notifyWhenOrganisationAsked = true

// lifecycleNoticeParams gathers what the Article 9(5) notices of a status change need:
// the contact addresses of the organisation (without duplicates), and the certificates
// of the WRP as they are once the change is applied.
func (h *UIHandler) lifecycleNoticeParams(wrp *model.WalletRelyingParty, prevStatus, origin, reason string, historyIndex int) notify.LegalStatusChangeParams {
	var wrpRecipients []string
	addRecipient := func(email string) {
		email = strings.TrimSpace(email)
		if email == "" {
			return
		}
		for _, r := range wrpRecipients {
			if strings.EqualFold(r, email) {
				return
			}
		}
		wrpRecipients = append(wrpRecipients, email)
	}
	if wrp.Contact != nil {
		addRecipient(wrp.Contact.Email)
	}
	if wrp.LegalRepresentative != nil {
		addRecipient(wrp.LegalRepresentative.Email)
	}
	for _, s := range wrp.Services {
		if s.Contact != nil {
			addRecipient(s.Contact.Email)
		}
	}

	var revokedCerts, wrpacSerials, wrprcIDs []string
	for _, c := range wrp.Certificates {
		revokedCerts = append(revokedCerts, fmt.Sprintf("%s (hex serial no.: %s, status: %s)", c.Type, c.SerialHex, c.Status))
		if strings.EqualFold(string(c.Type), "WRPAC") {
			wrpacSerials = append(wrpacSerials, c.SerialHex)
		} else if strings.EqualFold(string(c.Type), "WRPRC") {
			wrprcIDs = append(wrprcIDs, c.SerialHex)
		}
	}

	return notify.LegalStatusChangeParams{
		WRP:           wrp,
		PrevStatus:    prevStatus,
		NewStatus:     wrp.Status,
		Origin:        origin,
		Reason:        reason,
		Appeals:       h.getAppealText(h.notificationLang()),
		HistoryIndex:  historyIndex,
		RevokedCerts:  revokedCerts,
		WRPACSerials:  wrpacSerials,
		WRPRCIDs:      wrprcIDs,
		WRPRecipients: wrpRecipients,
	}
}

// lifecycleStepTimeout bounds the last step of a lifecycle action (history entry and notices).
const lifecycleStepTimeout = 30 * time.Second

// The three lifecycle actions.
const (
	lifecycleSuspend = "SUSPEND"
	lifecycleResume  = "RESUME"
	lifecycleCancel  = "CANCEL"
)

// The origins of a lifecycle decision that an operator may record, and the bounds of its free text.
const (
	originControlBody       = "CONTROL_BODY"
	originOrganisation      = "WRP_SELF"
	originOperatorInitiated = "OPERATOR_INITIATIVE"

	maxControlRefLength  = 256  // reference of the supervisory body, as long as the page allows
	maxHoldReasonLength  = 1000 // reason to revoke a certificate or to lift a measure, as long as the page allows
	maxLifecycleTextSize = maxCommentLength
)

var (
	// errUnknownLifecycleAction is returned for an action that is not SUSPEND, RESUME or CANCEL.
	errUnknownLifecycleAction = errors.New("unknown lifecycle action")
	// errLifecycleTransition is returned when the action does not apply to the current status.
	errLifecycleTransition = errors.New("the action does not apply to the current status")
)

// checkLifecycleTransition applies the rules of docs/WORKFLOW.md section 6 to one action:
// a suspension applies to a registered organisation, a lifting of the suspension to a suspended
// one, a cancellation to a registered or a suspended one. A cancelled registration is final.
func checkLifecycleTransition(status, action string) error {
	var allowed bool
	switch action {
	case lifecycleSuspend:
		allowed = model.WRPStatusAllowsSelfSuspension(status)
	case lifecycleResume:
		allowed = model.CanonicalWRPStatus(status) == model.WRPStatusSuspended
	case lifecycleCancel:
		allowed = model.WRPStatusAllowsSelfCancellation(status)
	default:
		return fmt.Errorf("%w: %q", errUnknownLifecycleAction, action)
	}
	if !allowed {
		return fmt.Errorf("%w: %s from %s", errLifecycleTransition, action, status)
	}
	return nil
}

// lifecycleAuditAction is the audit action of a lifecycle action.
func lifecycleAuditAction(action string) string {
	switch action {
	case lifecycleSuspend:
		return "WRP_SUSPENDED"
	case lifecycleResume:
		return "WRP_RESUMED"
	default:
		return "WRP_CANCELLED"
	}
}

// lifecycleRequest is one suspension, lifting of a suspension or cancellation.
type lifecycleRequest struct {
	Action     string // lifecycleSuspend, lifecycleResume or lifecycleCancel
	Reason     string
	Origin     string
	ControlRef string // reference given by the supervisory body, for origin CONTROL_BODY
	// RequestRef is the reference of the organisation's own request that an operator records
	// (origin WRP_SELF on the operator's route); empty on the organisation's own route.
	RequestRef string
	Actor      *model.User
	Prop       *model.ProportionalityAssessment
	// revokedFirst is set when the status is saved inside the critical section of the issuance
	// service that has just revoked every certificate: the stored organisation must hold none that is
	// valid, which another replica could have changed (issuance.ErrCertificatesIssuedMeanwhile).
	revokedFirst bool
	// noticesQueued, when set, receives whether the Article 9(5) notices were queued with the
	// change, so that the page can say what happened.
	noticesQueued *bool
}

// auditLifecycleFailure writes the audit row of a lifecycle action that did not complete. The row says
// which step failed and what state the organisation was left in.
func (h *UIHandler) auditLifecycleFailure(req lifecycleRequest, wrpID, fromStatus, step string, cause error, left string) {
	details := map[string]string{
		"from_status": fromStatus,
		"origin":      req.Origin,
		"reason":      req.Reason,
		"step":        step,
		"error":       cause.Error(),
		"state":       left,
	}
	if req.ControlRef != "" {
		details["control_ref"] = req.ControlRef
	}
	repository.TryAudit(h.repo, &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Actor:      req.Actor.Username,
		Role:       req.Actor.Role,
		Action:     lifecycleAuditAction(req.Action),
		TargetType: "WRP",
		TargetID:   wrpID,
		Result:     "FAILURE",
		Details:    details,
	})
}

// lifecycleRevoker is the issuance service as the lifecycle uses it for a suspension or a cancellation:
// the revocation and the change of status in one critical section.
type lifecycleRevoker interface {
	RevokeAllForWRPThen(wrpID, reason, actor string, record func() error) error
}

// applyLifecycleAction executes a lifecycle transition (SUSPEND, RESUME, CANCEL): it checks the
// transition against the current status, revokes or issues the certificates through the issuance
// service, then records the new status, the history entry, the audit row and the notices.
//
// Every origin goes through it (operator, the organisation itself, administration), so the
// transition rule, the audit row and the notices of Article 9(5) are the same whatever the route.
//
// The order is what makes a failure recoverable. The certificates are handled first and the status
// is saved last, in one transaction with the history entry, the audit row and the notices, which
// therefore exist if and only if the status changed; the delivery is the outbox worker's, never
// waited for here.
//   - When the revocation fails, nothing else was written: the status is unchanged and the same
//     request can be made again.
//   - When the last step fails after a suspension or a cancellation, the certificates are revoked
//     and the status is unchanged: the same request revokes what is left (nothing) and completes.
//   - A resumption cannot be undone as easily, because the issuance service saves the new status
//     together with the new certificates. When the last step fails, the certificates just issued are
//     revoked again and the organisation goes back to SUSPENDED, so that it can be resumed again.
//
// Each failure writes an audit row with the step that failed.
func (h *UIHandler) applyLifecycleAction(wrp *model.WalletRelyingParty, req lifecycleRequest) error {
	// The caller's copy may be older than the stored record: the transition is checked on the
	// record as stored now, and again when the status is saved.
	if current, err := h.repo.GetWRP(wrp.Identifier); err == nil && current != nil {
		*wrp = *current
	}
	if err := checkLifecycleTransition(wrp.Status, req.Action); err != nil {
		return err
	}
	if req.Actor == nil {
		return errors.New("a lifecycle action needs the account that applies it")
	}
	now := time.Now().UTC()
	wrpID := wrp.Identifier
	prevStatus := model.CanonicalWRPStatus(wrp.Status)

	var newStatus string
	switch req.Action {
	case lifecycleSuspend:
		newStatus = model.WRPStatusSuspended
	case lifecycleResume:
		newStatus = model.WRPStatusRegistered
		// An access certificate that an operator revoked on its own is not replaced by a resumption:
		// the measure is lifted first. Checked before anything is changed.
		for _, held := range issuance.OperatorHolds(wrp) {
			if held.Type == "WRPAC" {
				return issuance.ErrCertificateOnHold
			}
		}
	case lifecycleCancel:
		newStatus = model.WRPStatusCancelled
	}

	// A suspension or a cancellation revokes the certificates and saves the status in one critical
	// section of the issuance service, so that no change is applied in between and leaves the
	// organisation with a valid certificate.
	if locker, ok := h.issuanceSvc.(lifecycleRevoker); ok && req.Action != lifecycleResume {
		var recordErr error
		err := locker.RevokeAllForWRPThen(wrpID, req.Reason, req.Actor.Username, func() error {
			inSection := req
			inSection.revokedFirst = true
			recordErr = h.recordLifecycleChange(wrp, inSection, prevStatus, newStatus, now)
			return recordErr
		})
		switch {
		case err == nil:
			return nil
		case recordErr == nil && errors.Is(err, issuance.ErrPublicationPending):
			// The certificates are revoked and the status is recorded: only the publication of the
			// lists is pending, and the caller tells the operator.
			return err
		case recordErr != nil && errors.Is(err, recordErr):
			h.auditLifecycleFailure(req, wrpID, prevStatus, "status", err, "certificates revoked, status unchanged")
			return err
		default:
			err = fmt.Errorf("certificates of %s: %w", wrpID, err)
			h.auditLifecycleFailure(req, wrpID, prevStatus, "certificates", err, "status unchanged")
			return err
		}
	}

	// 1. The certificates. A publication that is pending is not a failure: the certificates are
	// revoked (or issued) and audited, the periodic job publishes the lists, and the change goes on.
	var pending error
	if h.issuanceSvc != nil {
		var err error
		if req.Action == lifecycleResume {
			err = h.issuanceSvc.ResumeWRPAndIssueNewCertificates(wrpID, req.Actor.Username)
		} else {
			err = h.issuanceSvc.RevokeAllForWRP(wrpID, req.Reason, req.Actor.Username)
		}
		if errors.Is(err, issuance.ErrPublicationPending) {
			pending, err = err, nil
		}
		if err != nil {
			err = fmt.Errorf("certificates of %s: %w", wrpID, err)
			h.auditLifecycleFailure(req, wrpID, prevStatus, "certificates", err, "status unchanged")
			if errors.Is(err, issuance.ErrWRPNotSuspended) {
				// Another request changed the status between the check and the resumption.
				return fmt.Errorf("%w: %v", errLifecycleTransition, err)
			}
			return err
		}
	}

	// A suspension or a cancellation that was prepared on a suspended record may have run next to a
	// resumption that completed after the certificates were revoked: what is valid now is revoked
	// again, so that the organisation is never left suspended or cancelled with valid certificates.
	if req.Action != lifecycleResume && h.issuanceSvc != nil {
		if current, err := h.repo.GetWRP(wrpID); err == nil && current != nil && hasValidCertificate(current) {
			err := h.issuanceSvc.RevokeAllForWRP(wrpID, req.Reason, req.Actor.Username)
			if errors.Is(err, issuance.ErrPublicationPending) {
				pending, err = err, nil
			}
			if err != nil {
				err = fmt.Errorf("certificates of %s: %w", wrpID, err)
				h.auditLifecycleFailure(req, wrpID, prevStatus, "certificates", err, "status unchanged")
				return err
			}
		}
	}

	// 2. The status, with its history entry, its audit row and its notices.
	err := h.recordLifecycleChange(wrp, req, prevStatus, newStatus, now)
	if err == nil {
		return pending
	}
	left := "certificates revoked, status unchanged"
	if req.Action == lifecycleResume {
		left = h.undoResumption(wrpID, req)
	}
	h.auditLifecycleFailure(req, wrpID, prevStatus, "status", err, left)
	return err
}

// hasValidCertificate reports whether the stored record holds a certificate that is not revoked.
func hasValidCertificate(wrp *model.WalletRelyingParty) bool {
	for _, c := range wrp.Certificates {
		if c.Status == "VALID" {
			return true
		}
	}
	return false
}

// recordLifecycleChange saves the new status of the organisation with its history entry, its audit
// row and the notices of Article 9(5), in one transaction. On success wrp is the stored record.
func (h *UIHandler) recordLifecycleChange(wrp *model.WalletRelyingParty, req lifecycleRequest, prevStatus, newStatus string, now time.Time) error {
	// The certificates were handled by a separate write: work on the stored record.
	current, err := h.repo.GetWRP(wrp.Identifier)
	if err != nil {
		return fmt.Errorf("reading the organisation after its certificates changed: %w", err)
	}
	if current == nil {
		return errors.New("reading the organisation after its certificates changed: not found")
	}
	if req.Action != lifecycleResume {
		// Another request may have changed the status in the meantime: the history entry says what
		// the stored record was, not what this request read earlier.
		if err := checkLifecycleTransition(current.Status, req.Action); err != nil {
			return err
		}
		// Another replica may have applied a change after the certificates were revoked: the
		// status is not saved over a valid certificate, the issuance service revokes again.
		if req.revokedFirst && hasValidCertificate(current) {
			return issuance.ErrCertificatesIssuedMeanwhile
		}
		prevStatus = model.CanonicalWRPStatus(current.Status)
	} else {
		// The resumption was accepted by the issuance service only for a stored record that was
		// suspended, and it has saved the new status since.
		prevStatus = model.WRPStatusSuspended
	}
	// A deep copy: the status written into each service must not reach the stored record.
	*wrp = *current.Clone()
	wrp.Status = newStatus
	for i := range wrp.Services {
		wrp.Services[i].Status = newStatus
	}
	wrp.StatusHistory = append(wrp.StatusHistory, model.StatusHistoryEntry{
		Timestamp:                 now,
		FromStatus:                prevStatus,
		ToStatus:                  wrp.Status,
		Origin:                    req.Origin,
		Reason:                    req.Reason,
		ControlRef:                req.ControlRef,
		RequestRef:                req.RequestRef,
		Actor:                     req.Actor.Username,
		Appeals:                   h.getAppealText(h.notificationLang()),
		ProportionalityAssessment: req.Prop,
		NotifiedWRPAt:             nil, // Updated only once the SMTP delivery is confirmed
		NotifiedProvidersAt:       nil, // Updated only once the SMTP delivery is confirmed
	})
	historyIndex := len(wrp.StatusHistory) - 1
	origin, reason := req.Origin, req.Reason

	// The context does not follow the request: a browser that disconnects must not leave a
	// change without its notices.
	ctx, cancel := context.WithTimeout(context.Background(), lifecycleStepTimeout)
	defer cancel()
	queue := h.notifier != nil && (origin != "WRP_SELF" || notifyWhenOrganisationAsked)
	var params notify.LegalStatusChangeParams
	if queue {
		params = h.lifecycleNoticeParams(wrp, prevStatus, origin, reason, historyIndex)
	}
	details := map[string]string{
		"from_status": prevStatus,
		"to_status":   newStatus,
		"origin":      origin,
		"reason":      reason,
	}
	if req.ControlRef != "" {
		details["control_ref"] = req.ControlRef
	}
	if req.RequestRef != "" {
		details["organisation_request_ref"] = req.RequestRef
	}
	saveErr := h.repo.WithTx(ctx, func(tx repository.Repository) error {
		if err := tx.SaveWRP(wrp); err != nil {
			return fmt.Errorf("saving the status and its history: %w", err)
		}
		if err := repository.RecordAudit(tx, &model.AuditEntry{
			Timestamp:  now,
			Actor:      req.Actor.Username,
			Role:       req.Actor.Role,
			Action:     lifecycleAuditAction(req.Action),
			TargetType: "WRP",
			TargetID:   wrp.Identifier,
			Result:     "SUCCESS",
			Details:    details,
		}); err != nil {
			return err
		}
		if queue {
			if err := h.notifier.QueueWRPStatusChange(ctx, tx, params); err != nil {
				return fmt.Errorf("queuing the Article 9(5) notices: %w", err)
			}
		}
		return nil
	})
	if saveErr != nil {
		return saveErr
	}
	if queue {
		h.notifier.WakeOutbox()
	}
	if req.noticesQueued != nil {
		*req.noticesQueued = queue
	}
	return nil
}

// undoResumption puts an organisation back to SUSPENDED when its resumption could not be recorded:
// the certificates issued for it are revoked, so that the organisation never is registered with
// certificates that nothing explains. It returns the state left, for the audit row.
func (h *UIHandler) undoResumption(wrpID string, req lifecycleRequest) string {
	if h.issuanceSvc == nil {
		return "status unchanged"
	}
	// A publication that is pending leaves the certificates revoked: the periodic job publishes the
	// lists, and the organisation goes back to SUSPENDED all the same.
	if err := h.issuanceSvc.RevokeAllForWRP(wrpID, "Resumption not recorded", req.Actor.Username); err != nil && !errors.Is(err, issuance.ErrPublicationPending) {
		logInternalError("undoing a resumption: revoking the new certificates", err)
		return "registered, new certificates valid, resumption not recorded"
	}
	current, err := h.repo.GetWRP(wrpID)
	if err != nil || current == nil {
		logInternalError("undoing a resumption: reading the organisation", err)
		return "registered, new certificates revoked, resumption not recorded"
	}
	current.Status = model.WRPStatusSuspended
	if err := h.repo.SaveWRP(current); err != nil {
		logInternalError("undoing a resumption: saving the status", err)
		return "registered, new certificates revoked, resumption not recorded"
	}
	return "suspended, new certificates revoked"
}

// HandleOperatorLifecycle serves POST /operator/wrp/{id}/lifecycle
func (h *UIHandler) HandleOperatorLifecycle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}

	wrpID := r.PathValue("id")
	if wrpID == "" {
		parts := strings.Split(r.URL.Path, "/")
		for i, p := range parts {
			if p == "wrp" && i+1 < len(parts) {
				wrpID = parts[i+1]
				break
			}
		}
	}

	wrp, err := h.repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.wrp_not_found")
		return
	}

	action := strings.ToUpper(strings.TrimSpace(r.FormValue("action")))
	// The page offers the actions that suit the status; the server decides, whatever was posted.
	if err := checkLifecycleTransition(wrp.Status, action); err != nil {
		if errors.Is(err, errUnknownLifecycleAction) {
			h.httpError(w, r, http.StatusBadRequest, "server.error.unknown_action")
		} else {
			h.httpError(w, r, http.StatusConflict, "server.operator.lifecycle_not_allowed", wrp.Status)
		}
		return
	}

	origin := strings.ToUpper(strings.TrimSpace(r.FormValue("origin")))
	switch origin {
	case "":
		h.httpError(w, r, http.StatusBadRequest, "server.operator.origin_required")
		return
	case originControlBody, originOrganisation, originOperatorInitiated:
	default:
		h.httpError(w, r, http.StatusBadRequest, "server.operator.origin_invalid")
		return
	}

	controlRef := strings.TrimSpace(r.FormValue("control_ref"))
	if origin == originControlBody {
		if controlRef == "" {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.control_ref_required")
			return
		}
		if utf8.RuneCountInString(controlRef) > maxControlRefLength {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.control_ref_too_long")
			return
		}
		if key := singleLineRefusal(controlRef); key != "" {
			h.httpError(w, r, http.StatusBadRequest, key)
			return
		}
	} else {
		// The reference belongs to the decision of a supervisory body only.
		controlRef = ""
	}

	// An operator who records that the organisation asked for the change writes down its request:
	// that origin needs neither a supervisory body nor a proportionality assessment, so it must
	// not be a way round them.
	requestRef := ""
	if origin == originOrganisation {
		requestRef = strings.TrimSpace(r.FormValue("organisation_request_ref"))
		if requestRef == "" {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.request_ref_required")
			return
		}
		if utf8.RuneCountInString(requestRef) > maxControlRefLength {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.control_ref_too_long")
			return
		}
		if key := singleLineRefusal(requestRef); key != "" {
			h.httpError(w, r, http.StatusBadRequest, key)
			return
		}
	}

	var prop *model.ProportionalityAssessment
	if origin == originOperatorInitiated {
		impact := strings.TrimSpace(r.FormValue("prop_impact"))
		severity := strings.TrimSpace(r.FormValue("prop_severity"))
		costs := strings.TrimSpace(r.FormValue("prop_costs"))
		if impact == "" || severity == "" || costs == "" {
			h.httpError(w, r, http.StatusBadRequest, "server.operator.proportionality_required")
			return
		}
		for _, text := range []string{impact, severity, costs} {
			if key := commentRefusal(text); key != "" {
				h.httpError(w, r, http.StatusBadRequest, key)
				return
			}
		}
		priorNotice := r.FormValue("prop_prior_notice") == "true" || r.FormValue("prop_prior_notice") == "on"
		prop = &model.ProportionalityAssessment{
			FundamentalRightsImpact: impact,
			DisruptionSeverity:      severity,
			Costs:                   costs,
			PriorNotice:             priorNotice,
			ConductedBy:             user.Username,
			ConductedAt:             time.Now().UTC(),
		}
	}

	reason := strings.TrimSpace(r.FormValue("lifecycle_reason"))
	if reason == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.lifecycle_reason_required")
		return
	}
	if key := commentRefusal(reason); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}

	var noticesQueued bool
	err = h.applyLifecycleAction(wrp, lifecycleRequest{
		Action: action, Reason: reason, Origin: origin, ControlRef: controlRef, RequestRef: requestRef, Actor: user, Prop: prop, noticesQueued: &noticesQueued,
	})
	pending := errors.Is(err, issuance.ErrPublicationPending)
	if err != nil && !pending {
		switch {
		case errors.Is(err, issuance.ErrCertificateOnHold):
			h.httpError(w, r, http.StatusConflict, "server.operator.certificate_on_hold")
		case errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure):
			h.httpError(w, r, http.StatusConflict, "server.operator.resume_content_changed")
		case errors.Is(err, errLifecycleTransition):
			// Another request changed the status between the check and the change.
			h.httpError(w, r, http.StatusConflict, "server.operator.lifecycle_not_allowed", wrp.Status)
		default:
			logInternalError("lifecycle action by an operator", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.error.lifecycle_error")
		}
		return
	}
	// The Article 9(5) notices were queued by applyLifecycleAction.

	banner := "server.operator.lifecycle_done"
	if !noticesQueued {
		banner = "server.operator.lifecycle_done_no_notice"
	}
	if pending {
		// The certificates are revoked and the status is recorded; the periodic job publishes the
		// lists again at its next check, whose interval the banner says.
		logInternalError("lifecycle action by an operator: publication", err)
		http.Redirect(w, r, h.adminFlashURL(r, "/operator/wrp/"+wrpID, "success", banner+"_publication_pending", publicationRetryMinutes(err)), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.adminFlashURL(r, "/operator/wrp/"+wrpID, "success", banner), http.StatusSeeOther)
}

// HandleOperatorSurveillance serves GET /operator/surveillance
func (h *UIHandler) HandleOperatorSurveillance(w http.ResponseWriter, r *http.Request) {
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}

	lang := h.lang(r)
	wrps, _, err := h.repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.wrps_read_error")
		return
	}

	var items []SurveillanceItem
	totalUses := 0
	sensitiveCount := 0

	for _, wrp := range wrps {
		for _, s := range wrp.Services {
			for _, iu := range s.IntendedUses {
				purposeStr := ""
				if len(iu.Purpose) > 0 {
					purposeStr = iu.Purpose[0].Value
					for _, ls := range iu.Purpose {
						if ls.Lang == lang {
							purposeStr = ls.Value
							break
						}
					}
				}

				if len(iu.Credentials) == 0 {
					totalUses++
					items = append(items, SurveillanceItem{
						WRPIdentifier:     wrp.Identifier,
						WRPLegalName:      wrp.LegalName,
						WRPStatus:         wrp.Status,
						ServiceIdentifier: s.ServiceIdentifier,
						ServiceTradeName:  s.ServiceTradeName,
						IntendedUseID:     iu.IntendedUseID,
						Purpose:           purposeStr,
						DeclaredAt:        wrp.RegisteredAt,
					})
					continue
				}

				for _, cred := range iu.Credentials {
					totalUses++
					var sensClaims []string
					for _, c := range cred.Claims {
						if isSens, pStr := validator.IsSensitiveClaim(c); isSens {
							sensClaims = append(sensClaims, pStr)
						}
					}
					hasSens := len(sensClaims) > 0
					if hasSens {
						sensitiveCount++
					}
					items = append(items, SurveillanceItem{
						WRPIdentifier:     wrp.Identifier,
						WRPLegalName:      wrp.LegalName,
						WRPStatus:         wrp.Status,
						ServiceIdentifier: s.ServiceIdentifier,
						ServiceTradeName:  s.ServiceTradeName,
						IntendedUseID:     iu.IntendedUseID,
						Purpose:           purposeStr,
						CredentialFormat:  cred.Format,
						CredentialType:    cred.Type,
						Claims:            cred.Claims,
						SensitiveClaims:   sensClaims,
						HasSensitive:      hasSens,
						DeclaredAt:        wrp.RegisteredAt,
					})
				}
			}
		}
	}

	csrfToken := ""
	if h.authSvc != nil {
		csrfToken = h.authSvc.GetOrSetCSRFToken(w, r)
	}

	data := OperatorSurveillanceViewData{
		Lang:            lang,
		CurrentNav:      "operator",
		LangSwitchQuery: buildLangSwitchQuery(r),
		PageTitle:       i18n.T(lang, "server.title.surveillance"),
		User:            user,
		Items:           items,
		TotalUses:       totalUses,
		SensitiveCount:  sensitiveCount,
		CSRFToken:       csrfToken,
		DebugEnabled:    h.DebugEnabled(),
	}

	h.renderTemplate(w, r, "operator_surveillance.html", data)
}

// HandleOperatorRequestSyncVersion serves POST /operator/requests/{id}/sync-version
//
// The registered content changed after the request was prepared. The button rebases the request: the
// identity changes it holds are applied to the current record and the result is classified and
// checked again (workflow.Rebase). It never copies the version number alone, which would let the
// old proposal overwrite the newer change. The request is locked and must still be under review, and
// the rebase is audited.
func (h *UIHandler) HandleOperatorRequestSyncVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	var subOpts []workflow.SubmissionOption
	if h.catalogValidator != nil {
		subOpts = append(subOpts, workflow.WithCatalogValidator(h.catalogValidator))
	}
	subOpts = append(subOpts, workflow.WithRegistry(h.repo), workflow.WithContext(r.Context()))

	err := h.repo.WithTx(r.Context(), func(tx repository.Repository) error {
		req, err := tx.LockRequestForReview(r.Context(), reqID)
		if err != nil {
			return err
		}
		current, err := tx.GetWRP(req.Proposed.Identifier)
		if err != nil {
			return err
		}
		// Nothing to do when the request is current: a rebase that changes nothing is not recorded.
		if req.BaseIsCurrent(current) && req.BaseContent != "" {
			return errRebaseNotNeeded
		}
		base, err := tx.GetWRPVersion(req.Proposed.Identifier, req.BaseVersion)
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			return err
		}
		if err != nil {
			base = nil
		}
		previous := req.BaseVersion
		if err := workflow.Rebase(base, current, req, user.Username, subOpts...); err != nil {
			return err
		}
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		return repository.RecordAudit(tx, &model.AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      user.Username,
			Role:       user.Role,
			Action:     "REQUEST_REBASED",
			TargetType: "REQUEST",
			TargetID:   req.RequestID,
			RequestID:  req.RequestID,
			Result:     "SUCCESS",
			Details: map[string]string{
				"wrp":         req.WRPIdentifier,
				"fromVersion": strconv.Itoa(previous),
				"toVersion":   strconv.Itoa(current.Version),
			},
		})
	})

	var invalid *workflow.RebaseInvalidError
	switch {
	case err == nil:
		http.Redirect(w, r, h.adminFlashURL(r, "/operator/requests/"+reqID, "success", "server.operator.rebased"), http.StatusSeeOther)
	case errors.Is(err, errRebaseNotNeeded):
		http.Redirect(w, r, "/operator/requests/"+reqID, http.StatusSeeOther)
	case errors.Is(err, repository.ErrNotFound):
		h.pageNotFound(w, r)
	case errors.Is(err, repository.ErrRequestAlreadyProcessed):
		h.httpError(w, r, http.StatusConflict, "server.operator.already_processed")
	case errors.Is(err, workflow.ErrNothingToRebase):
		h.httpError(w, r, http.StatusConflict, "server.operator.rebase_nothing")
	case errors.Is(err, workflow.ErrRebaseBaseUnavailable):
		h.httpError(w, r, http.StatusConflict, "server.operator.rebase_base_unavailable")
	case errors.Is(err, workflow.ErrRebaseConflict):
		h.httpError(w, r, http.StatusConflict, "server.operator.rebase_conflict")
	case errors.As(err, &invalid):
		h.httpError(w, r, http.StatusConflict, "server.operator.rebase_invalid", strings.Join(invalid.Failures, " ; "))
	default:
		logInternalError("operator: rebasing the request", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.apply_error")
	}
}

// errRebaseNotNeeded is returned inside the rebase transaction when the request is already current.
var errRebaseNotNeeded = errors.New("the request is current")

// HandleOperatorRequestDelete serves POST /operator/requests/{id}/delete
func (h *UIHandler) HandleOperatorRequestDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	// No physical deletion: the request is closed with the status ABANDONED and
	// kept.
	seen, err := h.repo.GetRequest(reqID)
	if err != nil || seen == nil {
		h.pageNotFound(w, r)
		return
	}
	// Closing a request is a decision about someone else's application: it
	// carries a reason, kept in the history and the audit log and sent to the
	// declarant.
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" || utf8.RuneCountInString(reason) > maxAbandonReasonLength {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.abandon_reason_required")
		return
	}
	if key := singleLineRefusal(reason); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}
	req, prevStatus, err := h.abandonRequest(r, reqID, user, (*model.Request).CanBeAbandonedByOperator, "Request closed as abandoned by the operator: "+reason, reason)
	if err != nil {
		if errors.Is(err, repository.ErrRequestAlreadyProcessed) {
			status := seen.Status
			if fresh, gerr := h.repo.GetRequest(reqID); gerr == nil && fresh != nil {
				status = fresh.Status
			}
			h.httpError(w, r, http.StatusConflict, "server.error.abandon_status", status)
			return
		}
		if errors.Is(err, repository.ErrNotFound) {
			h.pageNotFound(w, r)
			return
		}
		logInternalError("abandoning a request", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.error.abandon_error")
		return
	}
	// The banner says that the request was closed and what happened to the notice, not that it was sent.
	banner := "server.operator.closed_no_notifier"
	if h.notifier != nil {
		if declarantEmail := h.declarantNoticeAddress(req); declarantEmail == "" {
			banner = "server.operator.closed_no_address"
		} else {
			err := h.notifier.NotifyRequestStatus(r.Context(), req, prevStatus, model.ReqStatusAbandoned, reason, declarantEmail)
			h.logNoticeQueueError("request status", err)
			banner = "server.operator.closed"
			if err != nil {
				banner = "server.operator.closed_not_queued"
			}
		}
	}
	http.Redirect(w, r, h.adminFlashURL(r, "/operator/requests/"+req.RequestID, "success", banner), http.StatusSeeOther)
}

// HandleRequestDelete serves POST /declarant/requests/{id}/delete.
//
// The request is not deleted. It is closed with the status ABANDONED, kept
// with its documents, and the abandonment is written to the history of the
// request and to the audit log (REQUEST_ABANDON). The declarant who submitted
// it may abandon it from DRAFT or AUTO_REJECTED, or withdraw it while it waits
// for their answer (INFO_REQUIRED); staff close a request from the operator area.
func (h *UIHandler) HandleRequestDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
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

	// Shared declarant service.
	req, errD := h.abandonDeclarantRequest(r, user, reqID)
	if errD != nil {
		h.writeUIError(w, r, errD)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/declarant/requests/%s?lang=%s", req.RequestID, lang), http.StatusSeeOther)
}

// formBoxTicked reports whether an HTML checkbox value means "ticked".
func formBoxTicked(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true
	default:
		return false
	}
}

// declarantMayAbandon reports whether the declarant who filed the request may close it: a draft,
// a request rejected by the automatic checks, or a request waiting for their answer to a request
// for more information (the declarant can withdraw it instead of answering), or a change held for an
// operator (withdrawing it frees the organisation, which holds at most one such change).
func declarantMayAbandon(req *model.Request) bool {
	return req.CanBeAbandonedByDeclarant() || req.Status == model.ReqStatusNeedsSupplement || isHeldRequest(req)
}

// canAbandonRequest tells the request page whether to offer abandonment.
func canAbandonRequest(user *model.User, req *model.Request) bool {
	if user == nil || req == nil || !declarantMayAbandon(req) {
		return false
	}
	return !auth.IsStaff(user) && req.SubmittedBy != "" && req.SubmittedBy == user.Username
}

// abandonRequest closes the request with the status ABANDONED: status change,
// history entry and audit entry, written together, on the request as it is
// stored when its row is locked and only if allowed accepts its status at that
// moment (repository.ErrRequestAlreadyProcessed otherwise). Nothing is deleted.
// It returns the request and the status it had before.
func (h *UIHandler) abandonRequest(r *http.Request, reqID string, user *model.User, allowed func(*model.Request) bool, comment, reason string) (*model.Request, string, error) {
	prev := ""
	req, err := h.updateRequest(r.Context(), reqID, false, allowed, func(req *model.Request) (*model.AuditEntry, error) {
		now := time.Now().UTC()
		prev = req.Status
		req.Status = model.ReqStatusAbandoned
		req.UpdatedAt = now
		req.History = append(req.History, model.RequestHistoryEntry{
			At:      now,
			By:      user.Username,
			From:    prev,
			To:      model.ReqStatusAbandoned,
			Comment: comment,
		})
		return h.auditEntry(r, user, "REQUEST_ABANDON", req.RequestID, abandonAuditDetails(req, prev, reason)), nil
	})
	return req, prev, err
}

// maxAbandonReasonLength is the longest reason an operator gives to close a request.
const maxAbandonReasonLength = 1000

func abandonAuditDetails(req *model.Request, prevStatus, reason string) map[string]string {
	d := map[string]string{
		"wrp_id":      req.WRPIdentifier,
		"type":        req.Type,
		"from_status": prevStatus,
	}
	if reason != "" {
		d["reason"] = reason
	}
	return d
}

// mandateDocument returns the file of the power of attorney that the declarant uploaded with the
// request, or nil when there is none (the operator is then shown the generated statement).
func (h *UIHandler) mandateDocument(req *model.Request) []byte {
	for _, ev := range req.Evidence {
		if ev.Kind != "power_of_attorney" || ev.File == "" {
			continue
		}
		var data []byte
		fileReqID := req.AttachmentRequestID()
		if att, err := h.repo.GetAttachmentByRequest(fileReqID); err == nil && att != nil {
			data = att.Data
		}
		if len(data) == 0 && h.repo.BaseDir() != "" {
			dir := filepath.Join(h.repo.BaseDir(), "mandates", filepath.Base(fileReqID))
			data, _ = os.ReadFile(filepath.Join(dir, mandateStoredName))
			if len(data) == 0 {
				// Files stored under the declarant's file name before the stored name was generated.
				data, _ = os.ReadFile(filepath.Join(dir, filepath.Base(ev.File)))
			}
		}
		if len(data) > 0 {
			return data
		}
	}
	return nil
}

// discardMandateFile drops the uploaded file of a request that the declarant abandoned, unless
// another request that is still alive shares it (a submission split in two stores the upload once).
// The row of the attachment stays (name, type, hash, date); only the content goes. A request that an
// operator refused keeps its file: the declarant or the operator may need it for an appeal. A
// failure is logged: the abandonment stands. A request that cannot be read is skipped: whether it
// shares the file is not known, and one such row must not keep every file of the organisation.
func (h *UIHandler) discardMandateFile(req *model.Request) {
	owner := req.AttachmentRequestID()
	others, _, err := h.repo.ListRequests(repository.RequestFilter{WRPIdentifier: req.WRPIdentifier, SkipUnreadable: true})
	if err != nil {
		logInternalError("abandoning a request: looking for the requests that share its file", err)
		return
	}
	for _, o := range others {
		if o.RequestID != req.RequestID && o.Status != model.ReqStatusAbandoned && o.Status != model.ReqStatusAutoRejected && o.AttachmentRequestID() == owner {
			return
		}
	}
	if _, err := h.repo.DiscardAttachmentData(owner); err != nil {
		logInternalError("abandoning a request: discarding its file", err)
	}
	if h.repo.BaseDir() != "" {
		_ = os.Remove(filepath.Join(h.repo.BaseDir(), "mandates", filepath.Base(owner), mandateStoredName))
	}
}

// mandateViewKind decides how the review page shows a mandate (see OperatorInstructionViewData).
func mandateViewKind(data []byte) string {
	switch {
	case len(data) == 0:
		return "statement"
	case model.AttachmentContentType(data) == "image/png" || model.AttachmentContentType(data) == "image/jpeg":
		return "image"
	default:
		return "download"
	}
}

// mandateFileCSP is the policy of a file uploaded by a declarant: nothing may
// load and nothing may run, and the response is treated as a unique origin.
const mandateFileCSP = "default-src 'none'; sandbox"

// mandateStoredName is the name of the mandate file in the request's directory
// of the file storage: chosen by the server, never taken from the upload.
const mandateStoredName = "mandate.bin"

// mandateAttachment builds the stored record of a file that comes with a request.
func mandateAttachment(reqID, fileName string, data []byte) *model.Attachment {
	hsh := sha256.Sum256(data)
	return &model.Attachment{
		ID:        fmt.Sprintf("att-%s-%x", reqID, hsh[:8]),
		RequestID: reqID,
		Filename:  fileName,
		MIMEType:  model.AttachmentContentType(data),
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(hsh[:]),
		Data:      data,
		CreatedAt: time.Now().UTC(),
	}
}

// writeMandateFile writes the file of a request into the file storage's folder of the request (a
// storage without files keeps it in the database only). The declarant's file name is kept in the
// evidence entry and the attachment record; on disk the file has a name the server chose. An
// error is returned: a request must not be kept with an evidence entry that points to no file.
func writeMandateFile(repo repository.Repository, reqID string, data []byte) error {
	if repo.BaseDir() == "" {
		return nil
	}
	mandatesDir := filepath.Join(repo.BaseDir(), "mandates", reqID)
	if err := os.MkdirAll(mandatesDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(mandatesDir, mandateStoredName), data, 0600)
}

// removeMandateFile takes back what writeMandateFile wrote, for a request that was not stored.
func removeMandateFile(repo repository.Repository, reqID string) {
	if repo.BaseDir() != "" {
		_ = os.RemoveAll(filepath.Join(repo.BaseDir(), "mandates", filepath.Base(reqID)))
	}
}

// isAnnex3Entitlement returns true if an entitlement is subject to Annex III verification.
func isAnnex3Entitlement(ent string) bool { return workflow.IsAnnexIIIEntitlement(ent) }

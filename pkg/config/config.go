// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerConfig holds HTTP server parameters.
type ServerConfig struct {
	Port      int    `yaml:"port"`
	Host      string `yaml:"host"`
	PublicURL string `yaml:"publicUrl"`
	// PublicRateLimit is the number of anonymous requests per minute that one client address may
	// send to the public routes (REGISTRAR_PUBLIC_RATE_LIMIT, default 120; 0 disables the limit).
	PublicRateLimit int `yaml:"publicRateLimit"`
	// ResponseLifetimeSeconds is how long a signed response of the public API (list, records) is
	// valid after it is issued (REGISTRAR_RESPONSE_LIFETIME, default 3600). The check of an
	// intended use has its own, shorter lifetime: CheckResponseLifetimeSeconds
	// (REGISTRAR_CHECK_RESPONSE_LIFETIME, default 300). The TS5 specification fixes neither.
	ResponseLifetimeSeconds      int `yaml:"responseLifetimeSeconds"`
	CheckResponseLifetimeSeconds int `yaml:"checkResponseLifetimeSeconds"`
	// TrustedProxyHops is the number of reverse proxies in front of the registrar that each
	// append the address they saw to X-Forwarded-For (REGISTRAR_TRUSTED_PROXY_HOPS, default 1; 0
	// trusts no header and uses the address of the connection). The client is the value that
	// many places from the right of the header, read only when the connection comes from a
	// loopback or private address.
	TrustedProxyHops int `yaml:"trustedProxyHops"`
	// TrustedProxyRanges lists the networks (CIDR ranges or addresses) a reverse proxy connects
	// from (REGISTRAR_TRUSTED_PROXY_RANGES, comma-separated). X-Forwarded-For is believed only
	// from these. Empty (the default) means the loopback and private addresses; list the
	// proxy's network when it has another address (carrier-grade NAT 100.64.0.0/10, link-local).
	TrustedProxyRanges []string `yaml:"trustedProxyRanges"`
}

// MaxTrustedProxyHops bounds server.trustedProxyHops.
const MaxTrustedProxyHops = 10

// PathsConfig holds the directory paths for data and CA assets.
type PathsConfig struct {
	DataDir string `yaml:"dataDir"`
	CADir   string `yaml:"caDir"`
}

// SecurityConfig holds encryption and retention settings.
type SecurityConfig struct {
	KEKSecret        string `yaml:"-"` // Never serialized in config file, read from env
	KeyRetentionDays int    `yaml:"keyRetentionDays"`
}

// PKIConfig holds file paths to certificates and keys relative to CADir or absolute.
type PKIConfig struct {
	RegisterSignerName   string `yaml:"registerSignerName"`
	WRPACCAName          string `yaml:"wrpacCaName"`
	WRPRCSignerName      string `yaml:"wrprcSignerName"`
	StatusListSignerName string `yaml:"statusListSignerName"`
	WRPRCProviderOrg     string `yaml:"wrprcProviderOrg"`
	WRPRCPolicyID        string `yaml:"wrprcPolicyId"`
}

// PKISignerConfig defines the mode and connection parameters for the PKI signer.
type PKISignerConfig struct {
	Mode    string        `yaml:"mode"`    // "local" (default) or "remote"
	URL     string        `yaml:"url"`     // required when mode is "remote" (REGISTRAR_PKI_SIGNER_URL)
	Timeout time.Duration `yaml:"timeout"` // default 5s
}

// CRLConfig defines CRL renewal thresholds and check intervals.
type CRLConfig struct {
	CheckInterval time.Duration `yaml:"checkInterval"` // Interval for background check (REGISTRAR_CRL_CHECK_INTERVAL, default 15m)
	RefreshAfter  time.Duration `yaml:"refreshAfter"`  // Threshold before nextUpdate to renew (REGISTRAR_CRL_REFRESH_AFTER, default 12h)
}

// PolicyConfig holds SLA and legal appeals settings.
type PolicyConfig struct {
	ResponseDays int    `yaml:"responseDays"`
	AppealText   string `yaml:"appealText"`
	// MaxAppliedChangesPerAccount and MaxAppliedChangesPerOrganisation bound, over 24 hours, the
	// changes that are applied at once without review (a transparency change): by one account,
	// and on one organisation whoever files them. Zero keeps the default (100 and 50).
	MaxAppliedChangesPerAccount      int `yaml:"maxAppliedChangesPerAccount"`
	MaxAppliedChangesPerOrganisation int `yaml:"maxAppliedChangesPerOrganisation"`
}

// SMTPConfig holds email notification parameters (SMTP / Mailpit).
type SMTPConfig struct {
	Host               string `yaml:"host"`
	Port               int    `yaml:"port"`
	User               string `yaml:"user"`
	Pass               string `yaml:"pass"`
	From               string `yaml:"from"`
	Enabled            bool   `yaml:"enabled"`
	OrgName            string `yaml:"orgName"`
	WRPACProviderEmail string `yaml:"wrpacProviderEmail"`
	WRPRCProviderEmail string `yaml:"wrprcProviderEmail"`
	// HeloName is the name the registrar gives in the greeting (EHLO) of the SMTP
	// dialogue. Empty: the host of the public URL.
	HeloName string `yaml:"heloName"`

	// ProductionWording removes the demonstrator wording from the notices (the
	// [DEMO] subject tag, the "unofficial service" banner, the demonstrator footer).
	// A production environment requires it, and a name of its own for OrgName.
	ProductionWording bool `yaml:"productionWording"`
	// AllowDisabled acknowledges that a production environment runs with the SMTP
	// gateway disabled: the mandatory notices are then queued but never sent.
	// Without it a production environment refuses to start with the gateway off.
	AllowDisabled bool `yaml:"allowDisabled"`
	// OutboxRetentionDays is how long a delivered notice is kept in the queue
	// before it is deleted; 0 keeps them.
	OutboxRetentionDays int `yaml:"outboxRetentionDays"`
	// OutboxUndeliveredRetentionDays is how long a message that was refused, failed or
	// could not be sent (no valid recipient) is kept in the queue, with its text and
	// its addresses, after its last attempt; then the row is deleted (the audit rows
	// stay). A legal notice that no operator has acknowledged or sent again yet is
	// kept, with its alert, until one does. 0 keeps them all.
	OutboxUndeliveredRetentionDays int `yaml:"outboxUndeliveredRetentionDays"`
}

// DefaultNoticeOrgName is the sender organisation name of the notices when none
// is configured. It is a demonstrator name: a production environment refuses it.
const DefaultNoticeOrgName = "EUDI Registrar – Demonstrator"

// CatalogConfig holds connection settings for the Attestations Catalog service.
type CatalogConfig struct {
	BaseURL string `yaml:"base_url"`
}

// OIDCProviderConfig holds the settings for a single OpenID Connect identity provider.
type OIDCProviderConfig struct {
	Enabled        bool     `yaml:"enabled"`
	Name           string   `yaml:"name"`
	Issuer         string   `yaml:"issuer"`
	TenantID       string   `yaml:"tenantId"` // Specific to Microsoft Entra ID
	ClientID       string   `yaml:"clientId"`
	ClientSecret   string   `yaml:"-"`              // Loaded from environment variable, never serialized
	RedirectURI    string   `yaml:"redirectUri"`    // Derived from publicBaseUrl if empty
	AllowedDomains []string `yaml:"allowedDomains"` // e.g. ["example.org"]
	AllowedHd      []string `yaml:"allowedHd"`      // Google Hosted Domain whitelist
}

// OIDCConfig holds multi-provider OIDC configurations.
type OIDCConfig struct {
	Providers map[string]*OIDCProviderConfig `yaml:"providers"`
}

// SessionConfig holds session duration and timeout parameters.
type SessionConfig struct {
	TTL         int `yaml:"ttlMinutes"`         // Session max TTL in minutes (default: 480m = 8h)
	IdleTimeout int `yaml:"idleTimeoutMinutes"` // Session idle timeout in minutes (default: 30m)
}

// DebugConfig holds diagnostic and test tool settings.
type DebugConfig struct {
	ToolsEnabled bool `yaml:"toolsEnabled"`
}

// DeploymentConfig holds what distinguishes one registrar deployment from
// another in the UI and notification texts. The registrar is a generic product:
// the registry country and the authority that operates it are settings, with
// default values.
type DeploymentConfig struct {
	// CountryCode is the registry country (ISO 3166-1 alpha-2, EL for Greece),
	// named in the language of the page (REGISTRAR_COUNTRY_CODE; default FR).
	CountryCode string `yaml:"countryCode"`
	// AuthorityName is the authority operating the registry and publishing the
	// site (REGISTRAR_AUTHORITY_NAME; default "Example Registrar Authority").
	AuthorityName string `yaml:"authorityName"`
	// AuthorityRegistration is the official identifier of the operating
	// authority (REGISTRAR_AUTHORITY_REGISTRATION; default "REG-000000000").
	AuthorityRegistration string `yaml:"authorityRegistration"`
	// AuthorityAddress is the registered office of the operating authority (REGISTRAR_AUTHORITY_ADDRESS).
	AuthorityAddress string `yaml:"authorityAddress"`
	// AuthorityContact is the publisher's contact address (REGISTRAR_AUTHORITY_CONTACT).
	AuthorityContact string `yaml:"authorityContact"`
	// RightsContact is the e-mail address to which the persons concerned address their requests
	// about their personal data, shown on the personal-data page (REGISTRAR_RIGHTS_CONTACT). It
	// has no default: a production environment requires it, and the page says that the operator
	// has published none when it is empty.
	RightsContact string `yaml:"rightsContact"`
	// ReportContact is the e-mail address to which a breach of the conditions of registration
	// (for instance a request for data beyond the declared purposes) is reported, shown on the
	// access-policy page (REGISTRAR_REPORT_CONTACT). It has no default: the page says that the
	// operator has published none when it is empty.
	ReportContact string `yaml:"reportContact"`
	// PilotName is the pilot programme named in the demonstrator banner
	// (REGISTRAR_PILOT_NAME; default "national").
	PilotName string `yaml:"pilotName"`
	// NotificationLang is the language of e-mails (en, fr or el;
	// REGISTRAR_NOTIFICATION_LANG; default en, the registrar's default language).
	NotificationLang string `yaml:"notificationLang"`
	// SupervisoryAuthorityName and SupervisoryAuthorityURI are the data protection
	// supervisory authority proposed in the request form and recorded when the
	// declarant leaves the fields empty (REGISTRAR_SUPERVISORY_AUTHORITY_NAME and
	// REGISTRAR_SUPERVISORY_AUTHORITY_URI; neutral defaults: set the authority of the country).
	SupervisoryAuthorityName string `yaml:"supervisoryAuthorityName"`
	SupervisoryAuthorityURI  string `yaml:"supervisoryAuthorityUri"`
}

// Default deployment values.
const (
	DefaultCountryCode           = "FR"
	DefaultAuthorityName         = "Example Registrar Authority"
	DefaultAuthorityRegistration = "REG-000000000"
	DefaultAuthorityAddress      = "1 Example Street, 00000 Example City"
	DefaultAuthorityContact      = "contact@example.org"
	DefaultPilotName             = "national"
	DefaultNotificationLang      = "en"
	// Neutral supervisory authority: the deployer names the authority of its country.
	DefaultSupervisoryAuthorityName = "Data protection supervisory authority"
	DefaultSupervisoryAuthorityURI  = "https://supervisory-authority.example"
)

// DefaultDeployment returns the default deployment settings.
func DefaultDeployment() DeploymentConfig {
	return DeploymentConfig{
		CountryCode:           DefaultCountryCode,
		AuthorityName:         DefaultAuthorityName,
		AuthorityRegistration: DefaultAuthorityRegistration,
		AuthorityAddress:      DefaultAuthorityAddress,
		AuthorityContact:      DefaultAuthorityContact,
		PilotName:             DefaultPilotName,
		NotificationLang:      DefaultNotificationLang,

		SupervisoryAuthorityName: DefaultSupervisoryAuthorityName,
		SupervisoryAuthorityURI:  DefaultSupervisoryAuthorityURI,
	}
}

// WRPRCConfig holds WRPRC token issuance configuration.
type WRPRCConfig struct {
	StatusFormat string `yaml:"status_format"` // "flat" | "tsl" | "both", default "flat"
	// StatusListSize is the number of entries of the status list (REGISTRAR_STATUS_LIST_SIZE,
	// default 131072, between 16384 and 16777216). A list already published is never made smaller.
	StatusListSize int `yaml:"status_list_size"`
	// ReissueBudget is the number of registration certificates a declarant's own changes may issue
	// for one organisation in 24 hours (REGISTRAR_WRPRC_REISSUE_BUDGET, default 50). Beyond it a
	// change that would issue more is refused and must be submitted for operator review.
	ReissueBudget int `yaml:"reissue_budget"`
}

// Config represents the application configuration.
type Config struct {
	Env       string          `yaml:"env"`
	BrandMode string          `yaml:"brandMode"` // theme name, "idakto" by default; checked at start-up by pkg/ui
	AuthMode  string          `yaml:"authMode"`  // "oidc" or "mock"
	Server    ServerConfig    `yaml:"server"`
	Paths     PathsConfig     `yaml:"paths"`
	Security  SecurityConfig  `yaml:"security"`
	PKI       PKIConfig       `yaml:"pki"`
	PKISigner PKISignerConfig `yaml:"pkiSigner"`
	WRPRC     WRPRCConfig     `yaml:"wrprc"`
	CRL       CRLConfig       `yaml:"crl"`
	Policy    PolicyConfig    `yaml:"policy"`
	SMTP      SMTPConfig      `yaml:"smtp"`
	Catalog   CatalogConfig   `yaml:"catalog"`
	OIDC      OIDCConfig      `yaml:"oidc"`
	Session   SessionConfig   `yaml:"session"`
	Debug     DebugConfig     `yaml:"debug"`
	// Deployment holds the registry country and operating authority.
	Deployment DeploymentConfig `yaml:"deployment"`
	// TransportSecuredByPlatform declares that the platform itself protects
	// the connections towards the signer, the identity providers and the
	// catalogue (a service mesh with mutual TLS, for example), so that a
	// production registrar may use plain http:// URLs for them. Off by
	// default (REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM).
	TransportSecuredByPlatform bool `yaml:"transportSecuredByPlatform"`
}

// defaultWRPRCProviderOrg is the organisation of the generated development PKI.
const defaultWRPRCProviderOrg = "DEMO Trust Services"

// minKEKBytes is the size of the AES-256 key-encryption key.
const minKEKBytes = 32

// kekStrongEnough reports whether a key-encryption key meets the production
// rule: 32 random bytes written as hex (64 characters) or base64 (standard or
// URL alphabet, padded or not), for example `openssl rand -base64 32`. A
// passphrase, a value of another size and a value with the structure of a
// non-random one (a repeated pattern, a counter, very few distinct bytes) are
// refused. pkg/crypto also accepts shorter passphrases (stretched with scrypt);
// they are kept for development only.
// kekWarning returns the warning to show at start-up about REGISTRAR_KEK, or "". A value of exactly
// 32 characters is used as the AES-256 key as it is, without the stretching that every other
// passphrase gets (README.md): a passphrase of that length is as weak as it
// looks. Changing how it is derived would make the stored keys unreadable, so it is only reported.
// A production environment refuses such a value (kekStrongEnough).
func kekWarning(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) != 32 {
		return ""
	}
	distinct := map[rune]bool{}
	for _, r := range s {
		distinct[r] = true
	}
	msg := "REGISTRAR_KEK has exactly 32 characters: it is used as the encryption key as it is, without key stretching, so it must be 32 random bytes and not a passphrase"
	if len(distinct) < 16 {
		msg += "; this one uses only " + fmt.Sprint(len(distinct)) + " different characters and looks like a passphrase or a pattern: replace it (stored keys must be re-encrypted, see the documentation)"
	}
	return msg
}

func kekStrongEnough(secret string) bool {
	s := strings.TrimSpace(secret)
	var candidates [][]byte
	if b, err := hex.DecodeString(s); err == nil {
		candidates = append(candidates, b)
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			candidates = append(candidates, b)
		}
	}
	for _, b := range candidates {
		if len(b) == minKEKBytes && !lowEntropyKey(b) {
			return true
		}
	}
	return false
}

// lowEntropyKey reports whether a 32-byte value cannot have come from a random
// generator: fewer than 16 distinct byte values (a random key has about 28),
// a repeated block of 16 bytes or less, or a counter (constant difference).
func lowEntropyKey(b []byte) bool {
	distinct := map[byte]bool{}
	for _, v := range b {
		distinct[v] = true
	}
	if len(distinct) < 16 {
		return true
	}
	for period := 1; period <= len(b)/2; period++ {
		if len(b)%period != 0 {
			continue
		}
		repeated := true
		for i := period; i < len(b); i++ {
			if b[i] != b[i-period] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}
	step := b[1] - b[0]
	counter := true
	for i := 2; i < len(b); i++ {
		if b[i]-b[i-1] != step {
			counter = false
			break
		}
	}
	return counter
}

// DefaultConfig returns safe baseline configuration values.
func DefaultConfig() *Config {
	return &Config{
		Env:       EnvProduction, // secure by default: development relaxations need an explicit local, dev or test
		BrandMode: "idakto",
		AuthMode:  "oidc",
		Debug: DebugConfig{
			ToolsEnabled: false,
		},
		Server: ServerConfig{
			Port:      8080,
			Host:      "", // see ListenHost
			PublicURL: "http://localhost:8080",

			PublicRateLimit: 120,

			ResponseLifetimeSeconds:      3600,
			CheckResponseLifetimeSeconds: 300,
			TrustedProxyHops:             1,
		},
		Paths: PathsConfig{
			DataDir: "./data",
			CADir:   "",
		},
		Security: SecurityConfig{
			KeyRetentionDays: 7,
		},
		PKI: PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
			WRPRCProviderOrg:     defaultWRPRCProviderOrg,
			WRPRCPolicyID:        "0.4.0.19475.3.1",
		},
		PKISigner: PKISignerConfig{
			Mode:    "local",
			URL:     "",
			Timeout: 5 * time.Second,
		},
		WRPRC: WRPRCConfig{
			StatusFormat:   "flat",
			StatusListSize: 131072,
			ReissueBudget:  50,
		},
		CRL: CRLConfig{
			CheckInterval: 15 * time.Minute,
			RefreshAfter:  12 * time.Hour,
		},
		Policy: PolicyConfig{
			ResponseDays: 10,
			AppealText:   "Under Article 4(3)(f) of Implementing Regulation (EU) 2025/848, any decision to refuse, suspend or cancel may be challenged through an administrative or judicial appeal before the competent authority (demo text).",
		},
		SMTP: SMTPConfig{
			Host:                "", // none: outside production the mail goes to localhost, a production environment must name its relay
			Port:                1025,
			From:                "no-reply@example.org",
			Enabled:             false,
			OrgName:             DefaultNoticeOrgName,
			WRPACProviderEmail:  "provider-wrpac@example.org",
			WRPRCProviderEmail:  "provider-wrprc@example.org",
			OutboxRetentionDays: 30,

			OutboxUndeliveredRetentionDays: 90,
		},
		Catalog: CatalogConfig{
			BaseURL: "",
		},
		Deployment: DefaultDeployment(),
		Session: SessionConfig{
			TTL:         480, // 8h
			IdleTimeout: 30,  // 30m
		},
		OIDC: OIDCConfig{
			Providers: map[string]*OIDCProviderConfig{
				"entraid": {
					Enabled: false,
					Name:    "Microsoft Entra ID",
				},
				"keycloak": {
					Enabled:  false,
					Name:     "Keycloak",
					Issuer:   "",
					ClientID: "eudi-registrar",
				},
				"google": {
					Enabled:   false,
					Name:      "Google",
					Issuer:    "https://accounts.google.com",
					AllowedHd: []string{},
				},
			},
		},
	}
}

// IsProduction returns true unless the environment is an explicit local, dev,
// development or test one (see Environment). An empty or unknown value is production.
func (c *Config) IsProduction() bool {
	return IsProductionEnv(c.Env)
}

// ListenHost returns the address the HTTP server binds to. An explicit
// server.host (REGISTRAR_HOST) is used as given. Without one, a production
// registrar listens on every interface (0.0.0.0: it runs in a container) while
// a local, dev or test one listens on the loopback interface only, because it
// enables debug tools and demonstration keys that must not be reachable from
// the network.
func (c *Config) ListenHost() string {
	if h := strings.TrimSpace(c.Server.Host); h != "" {
		return h
	}
	if c.IsProduction() {
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

// ListenWarning returns a warning to log when a local, dev or test environment
// listens on an address that is not loopback (explicitly, since the default is
// loopback), and "" otherwise.
func (c *Config) ListenWarning() string {
	host := c.ListenHost()
	if c.IsProduction() || IsLoopbackHost(host) {
		return ""
	}
	return fmt.Sprintf("[SECURITY WARNING] The %q environment enables development relaxations (debug tools, test API, weak or ephemeral key-encryption key, demonstration keys, mock sign-in) and listens on %s, which is reachable from the network. Listen on 127.0.0.1 (leave REGISTRAR_HOST unset) or use a production environment.", Environment(c.Env), host)
}

// MaxResponseDays is the longest response delay (policy.responseDays), in days.
const MaxResponseDays = 365

// Bounds of settings that are readable and still make no sense below (or above) them: a limit of
// one request a minute locks the public pages for every client, CRL periods of milliseconds sign
// the lists again without pause, and a notice kept for longer than ten years is a typing mistake
// (0 keeps them, as documented).
const (
	MinPublicRateLimit     = 10
	MinCRLPeriod           = time.Minute
	MaxOutboxRetentionDays = 3650
)

// CRLValidity is the period between the ThisUpdate and the NextUpdate of the lists the registrar
// signs (the value that pkg/issuance gives them): the proactive renewal period is compared to it.
const CRLValidity = 24 * time.Hour

// parseIntSetting reads a numeric setting that is set: one that cannot be read stops the
// start-up with a message that names the variable, instead of falling back to the default.
func parseIntSetting(name, value string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("configuration error: %s (%q) must be a whole number", name, value)
	}
	return n, nil
}

// parseBoolSetting reads a boolean setting that is set: true, 1 (and the other spellings that
// strconv.ParseBool knows, in any case, white space around the value ignored) or false, 0. Anything
// else stops the start-up with a message that names the variable: a mistyped value is never read
// as false.
func parseBoolSetting(name, value string) (bool, error) {
	b, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(value)))
	if err != nil {
		return false, fmt.Errorf("configuration error: %s (%q) must be true or false", name, value)
	}
	return b, nil
}

// parseDurationSetting reads a duration setting that is set (for example "30s" or "2h"): a value
// that cannot be read, or that is not positive, stops the start-up with a message that names the
// variable.
func parseDurationSetting(name, value string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("configuration error: %s (%q) must be a positive duration such as \"30s\" or \"2h\"", name, value)
	}
	return d, nil
}

// LoadConfig loads configuration from a YAML file and overrides with environment variables.
func LoadConfig(configPath string) (*Config, error) {
	cfg := DefaultConfig()

	if configPath != "" {
		// A file that does not exist is not an error (the settings come from the environment);
		// a file that exists and cannot be read or parsed stops the server: a half-read
		// configuration would silently fall back to the defaults.
		data, err := os.ReadFile(configPath)
		switch {
		case err == nil:
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parsing config file %s: %w", configPath, err)
			}
		case errors.Is(err, fs.ErrNotExist):
		default:
			return nil, fmt.Errorf("reading config file %s: %w", configPath, err)
		}
	}

	// The local address that the file (or the default) gives goes with the port it names.
	filePort, localURL := cfg.Server.Port, fmt.Sprintf("http://localhost:%d", cfg.Server.Port)

	// Environment variable overrides
	if env := os.Getenv("REGISTRAR_ENV"); env != "" {
		cfg.Env = env
	} else if env := os.Getenv("ENV"); env != "" {
		cfg.Env = env
	} else if env := os.Getenv("APP_ENV"); env != "" {
		cfg.Env = env
	}
	if conflict := EnvironmentConflict(); conflict != "" {
		fmt.Fprintf(os.Stderr, "[WARN] %s\n", conflict)
	}
	if p := os.Getenv("PORT"); p != "" {
		val, err := parseIntSetting("PORT", p)
		if err != nil {
			return nil, err
		}
		cfg.Server.Port = val
	}
	if p := os.Getenv("REGISTRAR_PORT"); p != "" {
		val, err := parseIntSetting("REGISTRAR_PORT", p)
		if err != nil {
			return nil, err
		}
		cfg.Server.Port = val
	}
	if h := os.Getenv("REGISTRAR_HOST"); h != "" {
		cfg.Server.Host = h
	}
	if v := os.Getenv("REGISTRAR_PUBLIC_RATE_LIMIT"); v != "" {
		n, err := parseIntSetting("REGISTRAR_PUBLIC_RATE_LIMIT", v)
		if err != nil {
			return nil, err
		}
		cfg.Server.PublicRateLimit = n
	}
	for name, target := range map[string]*int{
		"REGISTRAR_RESPONSE_LIFETIME":       &cfg.Server.ResponseLifetimeSeconds,
		"REGISTRAR_CHECK_RESPONSE_LIFETIME": &cfg.Server.CheckResponseLifetimeSeconds,
	} {
		if v := os.Getenv(name); v != "" {
			n, err := parseIntSetting(name, v)
			if err != nil {
				return nil, err
			}
			*target = n
		}
	}
	if v := os.Getenv("REGISTRAR_TRUSTED_PROXY_HOPS"); v != "" {
		n, err := parseIntSetting("REGISTRAR_TRUSTED_PROXY_HOPS", v)
		if err != nil {
			return nil, err
		}
		cfg.Server.TrustedProxyHops = n
	}
	if v := os.Getenv("REGISTRAR_TRUSTED_PROXY_RANGES"); v != "" {
		cfg.Server.TrustedProxyRanges = strings.Split(v, ",")
	}
	if u := os.Getenv("REGISTRAR_PUBLIC_URL"); u != "" {
		cfg.Server.PublicURL = u
	} else if cfg.Server.Port != filePort && cfg.Server.PublicURL == localURL {
		// A local run on another port: the public address names the port in use, not the one of
		// the file. An address that was set for another host is left as it is.
		cfg.Server.PublicURL = fmt.Sprintf("http://localhost:%d", cfg.Server.Port)
	}
	if d := os.Getenv("REGISTRAR_DATA_DIR"); d != "" {
		cfg.Paths.DataDir = d
	}
	if ca := os.Getenv("REGISTRAR_CA_DIR"); ca != "" {
		cfg.Paths.CADir = ca
	} else if cfg.Paths.CADir != "" {
		fmt.Fprintf(os.Stderr, "[WARN] REGISTRAR_CA_DIR not set, using the default path: %s\n", cfg.Paths.CADir)
	}

	// Specific PKI environment variables
	if reg := os.Getenv("REGISTRAR_REGISTER_SIGNER"); reg != "" {
		cfg.PKI.RegisterSignerName = reg
	}
	if wrpac := os.Getenv("REGISTRAR_WRPAC_CA"); wrpac != "" {
		cfg.PKI.WRPACCAName = wrpac
	}
	if wrprc := os.Getenv("REGISTRAR_WRPRC_SIGNER"); wrprc != "" {
		cfg.PKI.WRPRCSignerName = wrprc
	}
	if sl := os.Getenv("REGISTRAR_STATUSLIST_SIGNER"); sl != "" {
		cfg.PKI.StatusListSignerName = sl
	}
	if pol := os.Getenv("REGISTRAR_WRPRC_POLICY_ID"); pol != "" {
		cfg.PKI.WRPRCPolicyID = pol
	}
	if org := os.Getenv("REGISTRAR_WRPRC_PROVIDER_ORG"); org != "" {
		cfg.PKI.WRPRCProviderOrg = org
	}
	if sf := os.Getenv("REGISTRAR_WRPRC_STATUS_FORMAT"); sf != "" {
		cfg.WRPRC.StatusFormat = strings.ToLower(strings.TrimSpace(sf))
	} else if sf := os.Getenv("REGISTRAR_STATUS_FORMAT"); sf != "" {
		cfg.WRPRC.StatusFormat = strings.ToLower(strings.TrimSpace(sf))
	}
	if v := os.Getenv("REGISTRAR_STATUS_LIST_SIZE"); v != "" {
		n, err := parseIntSetting("REGISTRAR_STATUS_LIST_SIZE", v)
		if err != nil {
			return nil, err
		}
		cfg.WRPRC.StatusListSize = n
	}
	if v := os.Getenv("REGISTRAR_WRPRC_REISSUE_BUDGET"); v != "" {
		n, err := parseIntSetting("REGISTRAR_WRPRC_REISSUE_BUDGET", v)
		if err != nil {
			return nil, err
		}
		cfg.WRPRC.ReissueBudget = n
	}

	// PKI signer mode and remote signer parameters
	if m := os.Getenv("REGISTRAR_PKI_SIGNER_MODE"); m != "" {
		cfg.PKISigner.Mode = m
	} else if m := os.Getenv("PKI_SIGNER_MODE"); m != "" {
		cfg.PKISigner.Mode = m
	}
	if u := os.Getenv("REGISTRAR_PKI_SIGNER_URL"); u != "" {
		cfg.PKISigner.URL = u
	} else if u := os.Getenv("PKI_SIGNER_URL"); u != "" {
		cfg.PKISigner.URL = u
	}
	if t := os.Getenv("REGISTRAR_PKI_SIGNER_TIMEOUT"); t != "" {
		d, err := parseDurationSetting("REGISTRAR_PKI_SIGNER_TIMEOUT", t)
		if err != nil {
			return nil, err
		}
		cfg.PKISigner.Timeout = d
	} else if t := os.Getenv("PKI_SIGNER_TIMEOUT"); t != "" {
		d, err := parseDurationSetting("PKI_SIGNER_TIMEOUT", t)
		if err != nil {
			return nil, err
		}
		cfg.PKISigner.Timeout = d
	}

	// CRL periodic refresh & renewal parameters
	if ci := os.Getenv("REGISTRAR_CRL_CHECK_INTERVAL"); ci != "" {
		d, err := parseDurationSetting("REGISTRAR_CRL_CHECK_INTERVAL", ci)
		if err != nil {
			return nil, err
		}
		cfg.CRL.CheckInterval = d
	}
	if ra := os.Getenv("REGISTRAR_CRL_REFRESH_AFTER"); ra != "" {
		d, err := parseDurationSetting("REGISTRAR_CRL_REFRESH_AFTER", ra)
		if err != nil {
			return nil, err
		}
		cfg.CRL.RefreshAfter = d
	}

	// Policy settings
	if rd := os.Getenv("REGISTRAR_RESPONSE_DAYS"); rd != "" {
		val, err := parseIntSetting("REGISTRAR_RESPONSE_DAYS", rd)
		if err != nil {
			return nil, err
		}
		cfg.Policy.ResponseDays = val
	}
	for name, target := range map[string]*int{
		"REGISTRAR_MAX_APPLIED_CHANGES_PER_ACCOUNT":      &cfg.Policy.MaxAppliedChangesPerAccount,
		"REGISTRAR_MAX_APPLIED_CHANGES_PER_ORGANISATION": &cfg.Policy.MaxAppliedChangesPerOrganisation,
	} {
		if v := os.Getenv(name); v != "" {
			n, err := parseIntSetting(name, v)
			if err != nil {
				return nil, err
			}
			if n < 1 {
				return nil, fmt.Errorf("configuration error: %s (%q) must be 1 or more (unset it to keep the default)", name, v)
			}
			*target = n
		}
	}
	if rt := os.Getenv("REGISTRAR_APPEAL_TEXT"); rt != "" {
		cfg.Policy.AppealText = rt
	}

	// Deployment: registry country and operating authority.
	for env, dst := range map[string]*string{
		"REGISTRAR_COUNTRY_CODE":               &cfg.Deployment.CountryCode,
		"REGISTRAR_AUTHORITY_NAME":             &cfg.Deployment.AuthorityName,
		"REGISTRAR_AUTHORITY_REGISTRATION":     &cfg.Deployment.AuthorityRegistration,
		"REGISTRAR_AUTHORITY_ADDRESS":          &cfg.Deployment.AuthorityAddress,
		"REGISTRAR_AUTHORITY_CONTACT":          &cfg.Deployment.AuthorityContact,
		"REGISTRAR_RIGHTS_CONTACT":             &cfg.Deployment.RightsContact,
		"REGISTRAR_REPORT_CONTACT":             &cfg.Deployment.ReportContact,
		"REGISTRAR_PILOT_NAME":                 &cfg.Deployment.PilotName,
		"REGISTRAR_NOTIFICATION_LANG":          &cfg.Deployment.NotificationLang,
		"REGISTRAR_SUPERVISORY_AUTHORITY_NAME": &cfg.Deployment.SupervisoryAuthorityName,
		"REGISTRAR_SUPERVISORY_AUTHORITY_URI":  &cfg.Deployment.SupervisoryAuthorityURI,
	} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			*dst = v
		}
	}
	cfg.Deployment.CountryCode = strings.ToUpper(strings.TrimSpace(cfg.Deployment.CountryCode))
	cfg.Deployment.NotificationLang = strings.ToLower(strings.TrimSpace(cfg.Deployment.NotificationLang))

	// KEK secret: support REGISTRAR_KEK (preferred 32b base64) with fallback to REGISTRAR_KEK_SECRET
	if k := os.Getenv("REGISTRAR_KEK"); k != "" {
		cfg.Security.KEKSecret = k
	} else if k := os.Getenv("REGISTRAR_KEK_SECRET"); k != "" {
		cfg.Security.KEKSecret = k
	}
	// No built-in key: Validate refuses an empty KEK outside a local environment.
	if sh := os.Getenv("REGISTRAR_SMTP_HOST"); sh != "" {
		cfg.SMTP.Host = sh
		cfg.SMTP.Enabled = true
	} else if sh := os.Getenv("SMTP_HOST"); sh != "" {
		cfg.SMTP.Host = sh
		cfg.SMTP.Enabled = true
	}
	if sp := os.Getenv("REGISTRAR_SMTP_PORT"); sp != "" {
		val, err := parseIntSetting("REGISTRAR_SMTP_PORT", sp)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.Port = val
	} else if sp := os.Getenv("SMTP_PORT"); sp != "" {
		val, err := parseIntSetting("SMTP_PORT", sp)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.Port = val
	}
	if su := os.Getenv("REGISTRAR_SMTP_USER"); su != "" {
		cfg.SMTP.User = su
	} else if su := os.Getenv("SMTP_USER"); su != "" {
		cfg.SMTP.User = su
	}
	if spw := os.Getenv("REGISTRAR_SMTP_PASS"); spw != "" {
		cfg.SMTP.Pass = spw
	} else if spw := os.Getenv("SMTP_PASS"); spw != "" {
		cfg.SMTP.Pass = spw
	}
	if sf := os.Getenv("REGISTRAR_SMTP_FROM"); sf != "" {
		cfg.SMTP.From = sf
	} else if sf := os.Getenv("SMTP_FROM"); sf != "" {
		cfg.SMTP.From = sf
	}
	// AuthMode: REGISTRAR_AUTH_MODE takes precedence, AUTH_MODE as documented fallback.
	// Authorized values: "oidc", "mock". Empty or unknown value -> default "oidc".
	if ram := os.Getenv("REGISTRAR_AUTH_MODE"); ram != "" {
		cfg.AuthMode = strings.ToLower(strings.TrimSpace(ram))
	} else if am := os.Getenv("AUTH_MODE"); am != "" {
		cfg.AuthMode = strings.ToLower(strings.TrimSpace(am))
	}
	if cfg.AuthMode != "mock" {
		cfg.AuthMode = "oidc"
	}
	if bm := os.Getenv("REGISTRAR_BRAND_MODE"); bm != "" {
		cfg.BrandMode = strings.ToLower(bm)
	}
	cfg.BrandMode = strings.TrimSpace(cfg.BrandMode)
	if cfg.BrandMode == "" {
		cfg.BrandMode = "idakto"
	}
	if org := os.Getenv("REGISTRAR_ORG_NAME"); org != "" {
		cfg.SMTP.OrgName = org
	}
	if catURL := os.Getenv("CATALOG_BASE_URL"); catURL != "" {
		cfg.Catalog.BaseURL = catURL
	}
	if wpe := os.Getenv("REGISTRAR_WRPAC_PROVIDER_EMAIL"); wpe != "" {
		cfg.SMTP.WRPACProviderEmail = wpe
	}
	if rpe := os.Getenv("REGISTRAR_WRPRC_PROVIDER_EMAIL"); rpe != "" {
		cfg.SMTP.WRPRCProviderEmail = rpe
	}
	if v := os.Getenv("REGISTRAR_NOTIFICATION_PRODUCTION_WORDING"); v != "" {
		b, err := parseBoolSetting("REGISTRAR_NOTIFICATION_PRODUCTION_WORDING", v)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.ProductionWording = b
	}
	if v := strings.TrimSpace(os.Getenv("REGISTRAR_SMTP_HELO_NAME")); v != "" {
		cfg.SMTP.HeloName = v
	}
	if v := os.Getenv("REGISTRAR_SMTP_ALLOW_DISABLED"); v != "" {
		b, err := parseBoolSetting("REGISTRAR_SMTP_ALLOW_DISABLED", v)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.AllowDisabled = b
	}
	if v := os.Getenv("REGISTRAR_OUTBOX_RETENTION_DAYS"); v != "" {
		days, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || days < 0 {
			return nil, fmt.Errorf("configuration error: REGISTRAR_OUTBOX_RETENTION_DAYS (%q) must be a number of days, 0 or more", v)
		}
		cfg.SMTP.OutboxRetentionDays = days
	}
	if v := os.Getenv("REGISTRAR_OUTBOX_UNDELIVERED_RETENTION_DAYS"); v != "" {
		days, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || days < 0 {
			return nil, fmt.Errorf("configuration error: REGISTRAR_OUTBOX_UNDELIVERED_RETENTION_DAYS (%q) must be a number of days, 0 or more", v)
		}
		cfg.SMTP.OutboxUndeliveredRetentionDays = days
	}
	if se := os.Getenv("REGISTRAR_SMTP_ENABLED"); se != "" {
		b, err := parseBoolSetting("REGISTRAR_SMTP_ENABLED", se)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.Enabled = b
	} else if se := os.Getenv("SMTP_ENABLED"); se != "" {
		b, err := parseBoolSetting("SMTP_ENABLED", se)
		if err != nil {
			return nil, err
		}
		cfg.SMTP.Enabled = b
	}

	if v := os.Getenv("REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM"); v != "" {
		b, err := parseBoolSetting("REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM", v)
		if err != nil {
			return nil, err
		}
		cfg.TransportSecuredByPlatform = b
	}

	// OIDC Environment variable overrides
	if cfg.OIDC.Providers == nil {
		cfg.OIDC.Providers = make(map[string]*OIDCProviderConfig)
	}

	// Entra ID overrides
	if p, ok := cfg.OIDC.Providers["entraid"]; ok {
		if sec := os.Getenv("REGISTRAR_OIDC_PROVIDERS_ENTRAID_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("REGISTRAR_OIDC_ENTRAID_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("OIDC_ENTRAID_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		}
		if tid := os.Getenv("REGISTRAR_OIDC_ENTRAID_TENANT_ID"); tid != "" {
			p.TenantID = tid
			p.Issuer = "https://login.microsoftonline.com/" + tid + "/v2.0"
		}
		if cid := os.Getenv("REGISTRAR_OIDC_ENTRAID_CLIENT_ID"); cid != "" {
			p.ClientID = cid
		}
		if en := os.Getenv("REGISTRAR_OIDC_ENTRAID_ENABLED"); en != "" {
			b, err := parseBoolSetting("REGISTRAR_OIDC_ENTRAID_ENABLED", en)
			if err != nil {
				return nil, err
			}
			p.Enabled = b
		}
	}

	// Keycloak overrides
	if p, ok := cfg.OIDC.Providers["keycloak"]; ok {
		if sec := os.Getenv("REGISTRAR_OIDC_PROVIDERS_KEYCLOAK_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("REGISTRAR_OIDC_KEYCLOAK_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("OIDC_KEYCLOAK_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		}
		if iss := os.Getenv("REGISTRAR_OIDC_KEYCLOAK_ISSUER"); iss != "" {
			p.Issuer = iss
		}
		if cid := os.Getenv("REGISTRAR_OIDC_KEYCLOAK_CLIENT_ID"); cid != "" {
			p.ClientID = cid
		}
		if en := os.Getenv("REGISTRAR_OIDC_KEYCLOAK_ENABLED"); en != "" {
			b, err := parseBoolSetting("REGISTRAR_OIDC_KEYCLOAK_ENABLED", en)
			if err != nil {
				return nil, err
			}
			p.Enabled = b
		}
	}

	// Google overrides
	if p, ok := cfg.OIDC.Providers["google"]; ok {
		if sec := os.Getenv("REGISTRAR_OIDC_PROVIDERS_GOOGLE_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("REGISTRAR_OIDC_GOOGLE_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		} else if sec := os.Getenv("OIDC_GOOGLE_CLIENT_SECRET"); sec != "" {
			p.ClientSecret = sec
		}
		if cid := os.Getenv("REGISTRAR_OIDC_PROVIDERS_GOOGLE_CLIENT_ID"); cid != "" {
			p.ClientID = cid
		} else if cid := os.Getenv("REGISTRAR_OIDC_GOOGLE_CLIENT_ID"); cid != "" {
			p.ClientID = cid
		}
		if en := os.Getenv("REGISTRAR_OIDC_PROVIDERS_GOOGLE_ENABLED"); en != "" {
			b, err := parseBoolSetting("REGISTRAR_OIDC_PROVIDERS_GOOGLE_ENABLED", en)
			if err != nil {
				return nil, err
			}
			p.Enabled = b
		} else if en := os.Getenv("REGISTRAR_OIDC_GOOGLE_ENABLED"); en != "" {
			b, err := parseBoolSetting("REGISTRAR_OIDC_GOOGLE_ENABLED", en)
			if err != nil {
				return nil, err
			}
			p.Enabled = b
		}
		if hd := os.Getenv("REGISTRAR_OIDC_GOOGLE_ALLOWED_HD"); hd != "" {
			if hd == "none" || hd == "[]" || hd == "empty" {
				p.AllowedHd = []string{}
			} else {
				parts := strings.Split(hd, ",")
				var cleaned []string
				for _, part := range parts {
					if t := strings.TrimSpace(part); t != "" {
						cleaned = append(cleaned, t)
					}
				}
				p.AllowedHd = cleaned
			}
		}
	}

	// Derive missing redirect URIs strictly from publicBaseUrl (never from HTTP headers)
	publicBase := strings.TrimRight(cfg.Server.PublicURL, "/")
	for id, provider := range cfg.OIDC.Providers {
		if provider.RedirectURI == "" && publicBase != "" {
			provider.RedirectURI = fmt.Sprintf("%s/oidc/%s/callback", publicBase, id)
		}
	}

	// Debug tools override
	if dt := os.Getenv("REGISTRAR_DEBUG_TOOLS"); dt != "" {
		b, err := parseBoolSetting("REGISTRAR_DEBUG_TOOLS", dt)
		if err != nil {
			return nil, err
		}
		cfg.Debug.ToolsEnabled = b
	}

	return cfg, nil
}

// ResolveCAPath resolves a relative path against CADir if not already absolute.
func (c *Config) ResolveCAPath(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(c.Paths.CADir, path)
}

// Validate checks required configuration properties.
// The catalog base URL, CA directory, and (in remote mode) PKI signer URL are mandatory; the server refuses to start without them.
func (c *Config) Validate() error {
	if c.Policy.MaxAppliedChangesPerAccount < 0 || c.Policy.MaxAppliedChangesPerOrganisation < 0 {
		return errors.New("configuration error: policy.maxAppliedChangesPerAccount and policy.maxAppliedChangesPerOrganisation must not be negative (0 keeps the default)")
	}
	if c.Server.PublicRateLimit < 0 {
		return fmt.Errorf("configuration error: invalid server.publicRateLimit %d (must not be negative; 0 disables the limit)", c.Server.PublicRateLimit)
	}
	if c.Server.PublicRateLimit == 0 && c.IsProduction() {
		return errors.New("security: server.publicRateLimit (REGISTRAR_PUBLIC_RATE_LIMIT) is 0, which turns the limit on the public routes off: a production environment needs a limit (set a high number if a gateway in front does the limiting)")
	}
	if c.Server.PublicRateLimit > 0 && c.Server.PublicRateLimit < MinPublicRateLimit {
		return fmt.Errorf("configuration error: invalid server.publicRateLimit %d (REGISTRAR_PUBLIC_RATE_LIMIT): a limit below %d requests a minute locks the public pages for every client; use 0 to turn it off outside production", c.Server.PublicRateLimit, MinPublicRateLimit)
	}
	if c.SMTP.OutboxRetentionDays > MaxOutboxRetentionDays {
		return fmt.Errorf("configuration error: invalid smtp.outboxRetentionDays %d (REGISTRAR_OUTBOX_RETENTION_DAYS): at most %d days; 0 keeps the delivered notices", c.SMTP.OutboxRetentionDays, MaxOutboxRetentionDays)
	}
	if c.CRL.CheckInterval > 0 && c.CRL.CheckInterval < MinCRLPeriod {
		return fmt.Errorf("configuration error: invalid crl.checkInterval (REGISTRAR_CRL_CHECK_INTERVAL, %s): at least %s, or the lists are signed again without pause", c.CRL.CheckInterval, MinCRLPeriod)
	}
	if c.CRL.RefreshAfter > 0 && c.CRL.RefreshAfter < MinCRLPeriod {
		return fmt.Errorf("configuration error: invalid crl.refreshAfter (REGISTRAR_CRL_REFRESH_AFTER, %s): at least %s, or the lists are signed again without pause", c.CRL.RefreshAfter, MinCRLPeriod)
	}
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("configuration error: invalid server.port %d (must be between 1 and 65535)", c.Server.Port)
	}
	if c.SMTP.Port < 1 || c.SMTP.Port > 65535 {
		return fmt.Errorf("configuration error: invalid smtp.port %d (must be between 1 and 65535)", c.SMTP.Port)
	}
	if c.Policy.ResponseDays < 0 || c.Policy.ResponseDays > MaxResponseDays {
		return fmt.Errorf("configuration error: invalid policy.responseDays %d (must be between 1 and %d days; 0 keeps the default)", c.Policy.ResponseDays, MaxResponseDays)
	}
	if c.CRL.CheckInterval > 0 && c.CRL.RefreshAfter > 0 {
		if c.CRL.CheckInterval >= c.CRL.RefreshAfter {
			return fmt.Errorf("configuration error: crl.checkInterval (REGISTRAR_CRL_CHECK_INTERVAL, %s) must be shorter than crl.refreshAfter (REGISTRAR_CRL_REFRESH_AFTER, %s): the list could expire between two checks", c.CRL.CheckInterval, c.CRL.RefreshAfter)
		}
		if c.CRL.RefreshAfter >= CRLValidity {
			return fmt.Errorf("configuration error: crl.refreshAfter (REGISTRAR_CRL_REFRESH_AFTER, %s) must be shorter than the validity of the list (%s): the list and the status list would be signed again at every check", c.CRL.RefreshAfter, CRLValidity)
		}
	}
	for name, n := range map[string]int{
		"server.responseLifetimeSeconds":      c.Server.ResponseLifetimeSeconds,
		"server.checkResponseLifetimeSeconds": c.Server.CheckResponseLifetimeSeconds,
	} {
		if n < 0 || n > 86400 {
			return fmt.Errorf("configuration error: invalid %s %d (must be between 1 and 86400 seconds; 0 keeps the default)", name, n)
		}
	}
	if c.Server.TrustedProxyHops < 0 || c.Server.TrustedProxyHops > MaxTrustedProxyHops {
		return fmt.Errorf("configuration error: invalid server.trustedProxyHops %d (must be between 0 and %d)", c.Server.TrustedProxyHops, MaxTrustedProxyHops)
	}
	for _, item := range c.Server.TrustedProxyRanges {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "%") {
			return fmt.Errorf("configuration error: invalid server.trustedProxyRanges entry %q (an address with a zone is not accepted)", item)
		}
		if _, err := netip.ParsePrefix(item); err != nil {
			if _, err := netip.ParseAddr(item); err != nil {
				return fmt.Errorf("configuration error: invalid server.trustedProxyRanges entry %q (an address or a CIDR range is expected)", item)
			}
		}
	}
	if strings.TrimSpace(c.Paths.CADir) == "" {
		return errors.New("configuration error: paths.caDir (REGISTRAR_CA_DIR) is required")
	}

	if strings.EqualFold(c.PKISigner.Mode, "remote") && strings.TrimSpace(c.PKISigner.URL) == "" {
		return errors.New("configuration error: pkiSigner.url (REGISTRAR_PKI_SIGNER_URL) is required")
	}

	if strings.TrimSpace(c.Catalog.BaseURL) == "" {
		return errors.New("configuration error: catalog.base_url is required (set in config or via CATALOG_BASE_URL env var)")
	}

	publicURL := strings.TrimSpace(c.Server.PublicURL)
	if publicURL == "" {
		return errors.New("configuration error: server.publicUrl (REGISTRAR_PUBLIC_URL) is required")
	}

	isLocal := IsLoopbackURL(publicURL)
	if !isLocal && !strings.HasPrefix(publicURL, "https://") {
		return fmt.Errorf("security: the public URL (%s) must use HTTPS unless it is localhost", publicURL)
	}
	// Everything that is not an explicit local, dev, development or test
	// environment is production (empty and unknown values included).
	env := Environment(c.Env)
	production := c.IsProduction()

	// Security: Debug tools must NEVER be enabled in production environments
	if c.Debug.ToolsEnabled && production {
		return fmt.Errorf("security: REGISTRAR_DEBUG_TOOLS cannot be enabled in a production environment (env=%q; set ENV to local, dev or test for a workstation)", env)
	}

	// Security: the development PKI organisation is the default one; a production
	// registrar must name its own trust service provider.
	if production && strings.TrimSpace(c.PKI.WRPRCProviderOrg) == defaultWRPRCProviderOrg {
		return fmt.Errorf("security: pki.wrprcProviderOrg (REGISTRAR_WRPRC_PROVIDER_ORG) is still the development default %q; set the organisation of the WRPRC provider", defaultWRPRCProviderOrg)
	}

	if c.AuthMode == "mock" {
		if production || !isLocal {
			return fmt.Errorf("security: mock authentication mode is strictly refused unless ENV is local, dev or test and the public URL is localhost (env=%q, publicURL=%q)", env, publicURL)
		}
	}

	// Links in e-mails and in certificates are built from the public URL: a
	// production registrar needs its real HTTPS address, never localhost.
	// "Local" is read broadly here (localhost., *.localhost, 127.1, 0.0.0.0, [::]...): a
	// spelling of the machine itself is never the public address, whatever the resolver does.
	if production && (isLocal || IsLocalOnlyURL(publicURL) || !strings.HasPrefix(publicURL, "https://")) {
		return fmt.Errorf("security: in a production environment the public URL (REGISTRAR_PUBLIC_URL, now %q) must be the HTTPS address of the registrar, not localhost or plain HTTP", publicURL)
	}

	// AuthMode validation: authorized values are oidc, mock.
	if c.AuthMode != "oidc" && c.AuthMode != "mock" {
		return fmt.Errorf("configuration error: invalid authMode %q (allowed values: oidc, mock)", c.AuthMode)
	}

	// WRPRC status_format validation: authorized values are flat, tsl, both.
	if c.WRPRC.StatusFormat != "flat" && c.WRPRC.StatusFormat != "tsl" && c.WRPRC.StatusFormat != "both" {
		return fmt.Errorf("configuration error: invalid wrprc.status_format %q (allowed values: flat, tsl, both)", c.WRPRC.StatusFormat)
	}

	// Status list size: 16384 entries (the size of the lists published so far) to 16777216.
	if c.WRPRC.StatusListSize != 0 && (c.WRPRC.StatusListSize < 16384 || c.WRPRC.StatusListSize > 1<<24) {
		return fmt.Errorf("configuration error: invalid wrprc.status_list_size %d (allowed: 16384 to 16777216 entries)", c.WRPRC.StatusListSize)
	}
	if c.WRPRC.ReissueBudget < 0 {
		return fmt.Errorf("configuration error: invalid wrprc.reissue_budget %d (must not be negative)", c.WRPRC.ReissueBudget)
	}

	// Security: in production the connections towards the signer, the identity
	// providers and the catalogue use HTTPS, unless the platform declares that it
	// protects them (REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM).
	if production && !c.TransportSecuredByPlatform {
		if strings.EqualFold(c.PKISigner.Mode, "remote") && !isHTTPSURL(c.PKISigner.URL) {
			return fmt.Errorf("security: the remote signer URL (REGISTRAR_PKI_SIGNER_URL) must use HTTPS in a production environment; set REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true only if the platform encrypts and authenticates the connection (service mesh with mutual TLS)")
		}
		if !isHTTPSURL(c.Catalog.BaseURL) {
			return fmt.Errorf("security: the catalogue URL (CATALOG_BASE_URL) must use HTTPS in a production environment; set REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true only if the platform encrypts and authenticates the connection (service mesh with mutual TLS)")
		}
		if c.AuthMode == "oidc" {
			for id, p := range c.OIDC.Providers {
				if p.Enabled && !isHTTPSURL(p.Issuer) {
					return fmt.Errorf("security: the issuer of the OIDC provider %s (%s) must use HTTPS in a production environment; set REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true only if the platform encrypts and authenticates the connection (service mesh with mutual TLS)", id, p.Issuer)
				}
			}
		}
	}

	// Security: the mandatory notices (Article 9(5)) go to the two certificate
	// providers: a production registrar needs their real addresses.
	if production {
		for name, addr := range map[string]string{
			"REGISTRAR_WRPAC_PROVIDER_EMAIL": c.SMTP.WRPACProviderEmail,
			"REGISTRAR_WRPRC_PROVIDER_EMAIL": c.SMTP.WRPRCProviderEmail,
		} {
			if err := ValidateMailbox(strings.TrimSpace(addr)); err != nil {
				return fmt.Errorf("configuration error: %s (%q) is not a valid e-mail address: %v", name, addr, err)
			}
			if IsPlaceholderMailDomain(strings.TrimSpace(addr)) {
				return fmt.Errorf("security: %s (%q) is a placeholder address: mandatory notices need the real address of the provider in a production environment", name, addr)
			}
		}
		// The notices are those of a real service, and they are sent.
		if !c.SMTP.ProductionWording {
			return fmt.Errorf("security: the notices carry the demonstrator wording ([DEMO] subject tag, \"unofficial service\" banner): set REGISTRAR_NOTIFICATION_PRODUCTION_WORDING=true in a production environment")
		}
		if strings.TrimSpace(c.SMTP.OrgName) == "" || c.SMTP.OrgName == DefaultNoticeOrgName {
			return fmt.Errorf("security: the notices are sent under the demonstrator organisation name: set REGISTRAR_ORG_NAME in a production environment")
		}
		if !c.SMTP.Enabled && !c.SMTP.AllowDisabled {
			return fmt.Errorf("security: the SMTP gateway is disabled, so the mandatory notices (Article 9(5)) would never be sent: set REGISTRAR_SMTP_HOST (or REGISTRAR_SMTP_ENABLED=true), or acknowledge it explicitly with REGISTRAR_SMTP_ALLOW_DISABLED=true")
		}
		if c.SMTP.Enabled {
			from := strings.TrimSpace(c.SMTP.From)
			if err := ValidateMailbox(from); err != nil {
				return fmt.Errorf("configuration error: REGISTRAR_SMTP_FROM (%q) is not a valid e-mail address: %v", c.SMTP.From, err)
			}
			if IsPlaceholderMailDomain(from) {
				return fmt.Errorf("security: REGISTRAR_SMTP_FROM (%q) is a placeholder address: set the sender address of the registrar in a production environment", c.SMTP.From)
			}
		}

		// The supervisory authority of a registration is shown on the public page as a link: the
		// placeholder of the demonstrator must not be published by a production registrar.
		name := strings.TrimSpace(c.Deployment.SupervisoryAuthorityName)
		if name == "" || strings.EqualFold(strings.Join(strings.Fields(name), " "), DefaultSupervisoryAuthorityName) ||
			strings.EqualFold(strings.Join(strings.Fields(strings.TrimRight(name, ". ")), " "), DefaultSupervisoryAuthorityName) {
			return fmt.Errorf("configuration error: the data protection supervisory authority name (REGISTRAR_SUPERVISORY_AUTHORITY_NAME) is empty or still the placeholder %q; set the real authority", DefaultSupervisoryAuthorityName)
		}
		if err := checkSupervisoryAuthorityURI(c.Deployment.SupervisoryAuthorityURI); err != nil {
			return err
		}

		// The personal-data page tells the persons concerned where to exercise their rights: a
		// production registrar names a real address, and the page never shows a placeholder.
		rights := c.Deployment.RightsContact
		if strings.TrimSpace(rights) == "" {
			return errors.New("configuration error: REGISTRAR_RIGHTS_CONTACT is empty: a production environment names the address to which the persons concerned address their requests about their personal data")
		}
		if IsPlaceholderMailDomain(rights) {
			return fmt.Errorf("configuration error: REGISTRAR_RIGHTS_CONTACT (%q) is a placeholder address: set the real address in a production environment", rights)
		}
	}
	for name, addr := range map[string]string{
		"REGISTRAR_RIGHTS_CONTACT": c.Deployment.RightsContact,
		"REGISTRAR_REPORT_CONTACT": c.Deployment.ReportContact,
	} {
		if addr == "" {
			continue
		}
		if err := ValidateMailbox(addr); err != nil {
			return fmt.Errorf("configuration error: %s (%q) is not a single valid e-mail address: %v", name, addr, err)
		}
		if production && IsPlaceholderMailDomain(addr) {
			return fmt.Errorf("configuration error: %s (%q) is a placeholder address: set the real address in a production environment", name, addr)
		}
	}

	if strings.ToLower(c.AuthMode) == "oidc" {
		publicBase := strings.TrimRight(c.Server.PublicURL, "/")
		enabledCount := 0
		for id, p := range c.OIDC.Providers {
			if !p.Enabled {
				continue
			}
			enabledCount++

			if strings.TrimSpace(p.ClientID) == "" {
				return fmt.Errorf("configuration error: oidc.providers.%s.clientId is required", id)
			}
			if strings.TrimSpace(p.Issuer) == "" {
				return fmt.Errorf("configuration error: oidc.providers.%s.issuer is required", id)
			}

			// Validate Entra ID single-tenant strictness
			if id == "entraid" {
				tid := strings.TrimSpace(p.TenantID)
				if tid == "" || tid == "common" || tid == "organizations" || tid == "consumers" {
					return fmt.Errorf("security: the entraid provider requires a dedicated single-tenant tenantId (forbidden: %q)", tid)
				}
				expectedIssuer := "https://login.microsoftonline.com/" + tid + "/v2.0"
				if strings.TrimRight(p.Issuer, "/") != strings.TrimRight(expectedIssuer, "/") {
					return fmt.Errorf("security: the entraid issuer (%s) must be exactly %s", p.Issuer, expectedIssuer)
				}
			}

			// Derive RedirectURI if empty
			if strings.TrimSpace(p.RedirectURI) == "" && publicBase != "" {
				p.RedirectURI = fmt.Sprintf("%s/oidc/%s/callback", publicBase, id)
			}

			// Validate RedirectURI
			redir := strings.TrimSpace(p.RedirectURI)
			if redir == "" {
				return fmt.Errorf("configuration error: oidc.providers.%s.redirectUri could not be determined", id)
			}
			redirLocal := IsLoopbackURL(redir)
			if !redirLocal && !strings.HasPrefix(redir, "https://") {
				return fmt.Errorf("security: the OIDC redirect URI for %s (%s) must use HTTPS unless it is localhost", id, redir)
			}
		}

		if enabledCount == 0 {
			return errors.New("configuration error: AUTH_MODE=oidc requires at least one enabled provider")
		}
	}

	// Security: the key that encrypts the private keys kept by the registrar is
	// never built in. It is mandatory (REGISTRAR_KEK); only a local environment
	// gets a random key, valid for this run.
	if strings.TrimSpace(c.Security.KEKSecret) != "" && production && !kekStrongEnough(c.Security.KEKSecret) {
		return fmt.Errorf("security: REGISTRAR_KEK is not acceptable in a production environment: it must be %d random bytes written in base64 or hex (for example `openssl rand -base64 32`); a passphrase, another size or a value with a visible pattern is refused", minKEKBytes)
	}
	if w := kekWarning(c.Security.KEKSecret); w != "" {
		fmt.Fprintln(os.Stderr, "[WARN] "+w)
	}
	if strings.TrimSpace(c.Security.KEKSecret) == "" {
		if production || !isLocal {
			return errors.New("security: REGISTRAR_KEK is required (encryption key for the private keys kept by the registrar); there is no default key")
		}
		kek := make([]byte, 32)
		if _, err := rand.Read(kek); err != nil {
			return fmt.Errorf("generating the ephemeral encryption key: %w", err)
		}
		c.Security.KEKSecret = base64.StdEncoding.EncodeToString(kek)
		fmt.Fprintln(os.Stderr, "[WARN] REGISTRAR_KEK not set: ephemeral encryption key generated for this run (local environment). Stored private keys will be unreadable after a restart.")
	}

	return nil
}

// StartupWarnings returns the warnings to log at start-up about settings that are accepted and
// weaken a protection: a public rate limit of 0 (the limit is off) and a trusted proxy range that
// covers every address (anyone could then claim any client address with X-Forwarded-For).
func (c *Config) StartupWarnings() []string {
	var out []string
	if c.Server.PublicRateLimit == 0 {
		out = append(out, "[WARNING] REGISTRAR_PUBLIC_RATE_LIMIT is 0: the rate limit on the public routes is off.")
	}
	for _, item := range c.Server.TrustedProxyRanges {
		item = strings.TrimSpace(item)
		prefix, err := netip.ParsePrefix(item)
		if err == nil && prefix.Bits() == 0 {
			out = append(out, fmt.Sprintf("[WARNING] REGISTRAR_TRUSTED_PROXY_RANGES holds %q, which covers every address: any client could then choose the address the registrar sees (X-Forwarded-For) and escape the limits. List the addresses of the proxies only.", item))
		}
	}
	return out
}

// reservedHostSuffixes are the names that never designate a public site (RFC 2606, RFC 6761).
var reservedHostSuffixes = []string{"example", "test", "invalid", "localhost"}

// checkSupervisoryAuthorityURI refuses, in production, an address for the supervisory authority
// that is empty, is not an https:// address with a host, is a host under a reserved name
// (.example, .test, .invalid, .localhost) or is the placeholder host (with or without "www.").
func checkSupervisoryAuthorityURI(raw string) error {
	raw = strings.TrimSpace(raw)
	const setIt = "set the real authority (REGISTRAR_SUPERVISORY_AUTHORITY_URI)"
	if raw == "" {
		return fmt.Errorf("configuration error: the data protection supervisory authority address is empty; %s", setIt)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("configuration error: the data protection supervisory authority address (%q) must be an https:// address; %s", raw, setIt)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if placeholder, perr := url.Parse(DefaultSupervisoryAuthorityURI); perr == nil {
		ph := placeholder.Hostname()
		if host == ph || host == "www."+ph {
			return fmt.Errorf("configuration error: the data protection supervisory authority address (%q) is still the placeholder %q; %s", raw, DefaultSupervisoryAuthorityURI, setIt)
		}
	}
	for _, reserved := range reservedHostSuffixes {
		if host == reserved || strings.HasSuffix(host, "."+reserved) {
			return fmt.Errorf("configuration error: the data protection supervisory authority address (%q) is under the reserved name .%s, which never designates a real site; %s", raw, reserved, setIt)
		}
	}
	return nil
}

// isHTTPSURL reports whether rawURL is an https:// URL with a host.
func isHTTPSURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// ErrWRPNotActive is returned when a request is applied to a WRP that is
// suspended or cancelled: applying a request never lifts a suspension nor leaves
// the terminal CANCELLED status. The suspension is lifted by
// the operator only (ResumeWRPAndIssueNewCertificates).
var ErrWRPNotActive = errors.New("the WRP is suspended or cancelled: no request can be applied to it")

// ErrWRPNotSuspended is returned when a resumption is asked for an organisation whose stored record
// is not suspended. It is a conflict (errors.Is(err, repository.ErrConflict)).
var ErrWRPNotSuspended = fmt.Errorf("%w: the organisation is not suspended, it cannot be resumed", repository.ErrConflict)

// ErrDomainsNotValidated is returned when a request would have a DNS name
// certified in a WRPAC without proof that the applicant controls it.
var ErrDomainsNotValidated = errors.New("domain names not validated")

// StatusListRegistry stores the allocated indices for Token Status List.
type StatusListRegistry struct {
	LastIndex int                `json:"lastIndex"`
	Entries   []StatusListRecord `json:"entries"`
}

// StatusListRecord records each issued WRPRC and its assigned status bit index.
type StatusListRecord struct {
	Idx           int    `json:"idx"`
	WRPID         string `json:"wrpId"`
	ServiceID     string `json:"serviceId"`
	IntendedUseID string `json:"intendedUseId"`
	WRPRCID       string `json:"wrprcId"`
	// IntermediaryID is the registry identifier of the intermediary the certificate was issued
	// through, empty when there is none.
	IntermediaryID string     `json:"intermediaryId,omitempty"`
	IssuedAt       time.Time  `json:"issuedAt"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	Revoked        bool       `json:"revoked"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	Reason         string     `json:"reason,omitempty"`
}

// CRLRegistry tracks revoked WRPAC certificates and CRL sequence number.
type CRLRegistry struct {
	CRLNumber int64          `json:"crlNumber"`
	Revoked   []RevokedWRPAC `json:"revoked"`
}

// RevokedWRPAC records a revoked WRPAC certificate.
type RevokedWRPAC struct {
	WRPID     string    `json:"wrpId"`
	SerialHex string    `json:"serialHex"`
	RevokedAt time.Time `json:"revokedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Reason    int       `json:"reason"`
}

// Service orchestrates certificate issuance, revocation, CRL and Status List generation.
type Service struct {
	repo     repository.Repository
	caLoader *crypto.CALoader
	cfg      *config.Config
	dataDir  string
	mu       sync.Mutex
	issuer   Issuer

	statusRegistry *StatusListRegistry
	crlRegistry    *CRLRegistry
	// freeStatusIdx holds status list positions that were taken for a change that did not reach the
	// register and are used again before new ones are taken. Guarded by mu.
	freeStatusIdx []int

	// The published CRL and status list are served from memory. cacheMu guards these fields
	// only, so that reads never wait for an issuance (which holds mu across calls to the signer).
	cacheMu      sync.RWMutex
	cachedCRLDER []byte
	cachedCRLPEM []byte
	cachedSLJWT  string

	lastSLCheck  time.Time
	lastCRLCheck time.Time
	cacheTTL     time.Duration

	clock            atomic.Pointer[func() time.Time]
	crlStale         atomic.Bool
	crlCheckInterval time.Duration
	crlRefreshAfter  time.Duration
	crlCancel        context.CancelFunc
	crlWg            sync.WaitGroup
}

// Issuer returns the configured Issuer instance (local or remote).
func (s *Service) Issuer() Issuer {
	return s.issuer
}

// SetIssuer allows overriding the issuer (useful for testing).
func (s *Service) SetIssuer(issuer Issuer) {
	s.issuer = issuer
}

// SetCacheTTL configures the in-memory cache TTL for CRL and Status List (useful for testing).
func (s *Service) SetCacheTTL(ttl time.Duration) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cacheTTL = ttl
}

// cachedCRL returns the CRL in memory (DER and PEM).
func (s *Service) cachedCRL() (der, pemBytes []byte) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	return s.cachedCRLDER, s.cachedCRLPEM
}

// setCachedCRL replaces the CRL in memory; checked is the time it was read or built.
func (s *Service) setCachedCRL(der, pemBytes []byte, checked time.Time) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cachedCRLDER, s.cachedCRLPEM = der, pemBytes
	if !checked.IsZero() {
		s.lastCRLCheck = checked
	}
}

// cachedStatusList returns the status list in memory.
func (s *Service) cachedStatusList() (jwt string, checked time.Time) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	return s.cachedSLJWT, s.lastSLCheck
}

// setCachedStatusList replaces the status list in memory; checked is the time it was read or
// built.
func (s *Service) setCachedStatusList(jwt string, checked time.Time) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cachedSLJWT = jwt
	if !checked.IsZero() {
		s.lastSLCheck = checked
	}
}

func (s *Service) now() time.Time {
	if p := s.clock.Load(); p != nil && *p != nil {
		return (*p)().UTC()
	}
	return time.Now().UTC()
}

// SetClock allows injecting a mock or simulated time function (useful for tests).
func (s *Service) SetClock(fn func() time.Time) {
	if fn == nil {
		s.clock.Store(nil)
		return
	}
	s.clock.Store(&fn)
}

// IsCRLStale returns true if the served CRL has expired and cannot be renewed.
func (s *Service) IsCRLStale() bool {
	return s.crlStale.Load()
}

// SetCRLStale overrides the crlStale flag (useful for tests).
func (s *Service) SetCRLStale(stale bool) {
	s.crlStale.Store(stale)
}

// NewService instantiates and loads the Issuance Service.
func NewService(repo repository.Repository, caLoader *crypto.CALoader, cfg *config.Config, dataDir string) (*Service, error) {
	return NewServiceWithClock(repo, caLoader, cfg, dataDir, nil)
}

// NewServiceWithClock instantiates and loads the Issuance Service with an injected clock function.
func NewServiceWithClock(repo repository.Repository, caLoader *crypto.CALoader, cfg *config.Config, dataDir string, clock func() time.Time) (*Service, error) {
	if repo == nil {
		return nil, errors.New("repository is required")
	}
	if caLoader == nil {
		return nil, errors.New("caLoader is required")
	}
	if cfg == nil {
		return nil, errors.New("config is required")
	}

	var iss Issuer
	statusFormat := cfg.WRPRC.StatusFormat
	if statusFormat == "" {
		statusFormat = "flat"
	}
	if strings.EqualFold(cfg.PKISigner.Mode, "remote") {
		iss = NewRemoteIssuer(cfg.PKISigner.URL, cfg.PKISigner.Timeout, statusFormat).
			WithWRPACCA(caLoader.WRPACCA).
			WithWRPRCSigner(caLoader.WRPRCSigner).
			WithStatusListSigner(caLoader.WRPRCStatusSigner)
	} else {
		iss = NewLocalIssuer(caLoader, statusFormat)
	}

	checkInterval := cfg.CRL.CheckInterval
	if checkInterval <= 0 {
		checkInterval = 15 * time.Minute
	}
	refreshAfter := cfg.CRL.RefreshAfter
	if refreshAfter <= 0 {
		refreshAfter = 12 * time.Hour
	}

	s := &Service{
		repo:             repo,
		caLoader:         caLoader,
		cfg:              cfg,
		dataDir:          dataDir,
		issuer:           iss,
		cacheTTL:         1 * time.Second,
		crlCheckInterval: checkInterval,
		crlRefreshAfter:  refreshAfter,
	}
	if clock != nil {
		s.clock.Store(&clock)
	}

	if err := s.loadRegistries(); err != nil {
		return nil, fmt.Errorf("loading issuance registries: %w", err)
	}

	regenerate := false
	if s.repo != nil {
		if dbCRL, err := s.repo.GetCRL("WRPAC"); err == nil && dbCRL != nil && len(dbCRL.CRLBytes) > 0 {
			s.setCachedCRL(dbCRL.CRLBytes, []byte(dbCRL.CRLPEM), s.now())
		}
		if sl, err := s.repo.GetStatusList("wrprc"); err == nil && sl != nil && sl.CurrentJWT != "" {
			s.setCachedStatusList(sl.CurrentJWT, s.now())
		}
	}

	if der, _ := s.cachedCRL(); len(der) == 0 {
		regenerate = true
	}
	if jwt, _ := s.cachedStatusList(); jwt == "" {
		regenerate = true
	}
	if regenerate {
		if err := s.regenerateAllPublished(); err != nil {
			return nil, fmt.Errorf("initial CRL/StatusList regeneration: %w", err)
		}
	}

	return s, nil
}

func (s *Service) loadRegistries() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Status list registry
	slPath := filepath.Join(s.dataDir, "status", "status_list_registry.json")
	if data, err := os.ReadFile(slPath); err == nil {
		var reg StatusListRegistry
		if err := json.Unmarshal(data, &reg); err == nil {
			s.statusRegistry = &reg
		}
	}
	if s.statusRegistry == nil {
		s.statusRegistry = &StatusListRegistry{
			LastIndex: 0,
			Entries:   []StatusListRecord{},
		}
	}
	// The file above exists only with the file repository. Whatever the storage, the
	// registry is completed from the registered records, so that a restart never loses
	// track of the WRPRCs to revoke.
	if n, err := s.rebuildStatusRegistry(); err != nil {
		return fmt.Errorf("rebuilding the status registry: %w", err)
	} else if n > 0 {
		log.Printf("Status registry: %d WRPRC(s) restored from the registered records", n)
	}

	// 2. CRL registry
	crlPath := filepath.Join(s.dataDir, "crl", "crl_registry.json")
	if data, err := os.ReadFile(crlPath); err == nil {
		var reg CRLRegistry
		if err := json.Unmarshal(data, &reg); err == nil {
			s.crlRegistry = &reg
		}
	}
	if s.crlRegistry == nil {
		s.crlRegistry = &CRLRegistry{
			CRLNumber: 1,
			Revoked:   []RevokedWRPAC{},
		}
	}
	if s.repo != nil {
		if dbCRL, err := s.repo.GetCRL("WRPAC"); err == nil && dbCRL != nil {
			if dbCRL.CRLNumber >= s.crlRegistry.CRLNumber {
				s.crlRegistry.CRLNumber = dbCRL.CRLNumber
			}
		}
	}

	return nil
}

// saveRegistries writes the registries of this process to disk (file storage). It does not write the
// status list or the CRL to the repository: the cached copies of this process may be older than what
// another process published, and the list that is published next is built from the last published
// one (regenerateAllPublished), which this write would have replaced. A write that fails is an error.
func (s *Service) saveRegistries() error {
	if s.repo == nil || s.repo.BaseDir() == "" || s.dataDir == "" {
		return nil
	}
	write := func(path string, registry any) error {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		data, err := json.MarshalIndent(registry, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, data, 0644)
	}
	slErr := write(filepath.Join(s.dataDir, "status", "status_list_registry.json"), s.statusRegistry)
	crlErr := write(filepath.Join(s.dataDir, "crl", "crl_registry.json"), s.crlRegistry)
	return errors.Join(slErr, crlErr)
}

// serialKey is the form of a serial number in which two spellings of one number compare equal: the
// stored records write it with 32 digits (and a record written by an older version may have no
// leading zeros), a parsed certificate gives it without. The key is lower case, without "0x" and
// without leading zeros; a text that is not hexadecimal keeps its own characters.
func serialKey(serialHex string) string {
	key := strings.ToLower(strings.TrimSpace(serialHex))
	key = strings.TrimPrefix(key, "0x")
	if trimmed := strings.TrimLeft(key, "0"); trimmed != "" {
		return trimmed
	}
	return "0"
}

// revokedSerials is what the process and the store know about the revoked access certificates, by
// serial number, read once so that a list of any size is built without a scan or a query for each entry.
type revokedSerials struct {
	stored   []model.RevokedCertificateEntry
	byStore  map[string]model.RevokedCertificateEntry
	byMemory map[string]RevokedWRPAC
}

// readRevokedSerials reads the revoked access certificates of the store (one read, with their end of
// validity and reason) and indexes them, and the registry of this process, by serial number.
func (s *Service) readRevokedSerials(ctx context.Context) (*revokedSerials, error) {
	rs := &revokedSerials{byStore: map[string]model.RevokedCertificateEntry{}, byMemory: map[string]RevokedWRPAC{}}
	if s.repo != nil {
		stored, err := s.repo.GetRevokedCertificates(ctx, "WRPAC")
		if err != nil {
			return nil, fmt.Errorf("reading revoked certificates from repository: %w", err)
		}
		rs.stored = stored
		for _, rev := range stored {
			key := serialKey(rev.SerialHex)
			if _, dup := rs.byStore[key]; !dup {
				rs.byStore[key] = rev
			}
		}
	}
	if s.crlRegistry != nil {
		for _, rev := range s.crlRegistry.Revoked {
			key := serialKey(rev.SerialHex)
			if _, dup := rs.byMemory[key]; !dup {
				rs.byMemory[key] = rev
			}
		}
	}
	return rs, nil
}

// expiry is the end of validity of a revoked certificate, as this process or the store records it;
// ok is false when neither does.
func (rs *revokedSerials) expiry(key string) (time.Time, bool) {
	if r, found := rs.byMemory[key]; found && !r.ExpiresAt.IsZero() {
		return r.ExpiresAt, true
	}
	if r, found := rs.byStore[key]; found && !r.ExpiresAt.IsZero() {
		return r.ExpiresAt, true
	}
	return time.Time{}, false
}

// expirationFromStore asks the store for the end of validity of a certificate that neither the revoked
// rows nor the registry know (an organisation that was deleted, for instance).
func (s *Service) expirationFromStore(ctx context.Context, serialHex string) (time.Time, bool) {
	if s.repo == nil {
		return time.Time{}, false
	}
	n, ok := new(big.Int).SetString(strings.TrimPrefix(serialHex, "0x"), 16)
	if !ok {
		return time.Time{}, false
	}
	for _, form := range []string{fmt.Sprintf("%032x", n), fmt.Sprintf("%x", n)} {
		if exp, err := s.repo.GetCertificateExpiration(ctx, form); err == nil && !exp.IsZero() {
			return exp, true
		}
	}
	return time.Time{}, false
}

// buildMonotonicCRLEntries assembles all revoked certificate entries monotonically:
// (entries from last published CRL, parsed) ∪ (revoked certs in DB) ∪ (in-memory registry).
// An entry is removed only if the certificate has expired (notAfter < now).
// If the last published CRL exists but cannot be decoded/parsed, an error is returned.
// The store and the registry are read once and indexed by serial number: the work grows with the
// number of entries, not with its square.
func (s *Service) buildMonotonicCRLEntries(ctx context.Context, now time.Time, extraStaged []crypto.RevokedCertRecord) ([]crypto.RevokedCertRecord, error) {
	var crlEntries []crypto.RevokedCertRecord
	seenSerials := make(map[string]bool)

	revoked, err := s.readRevokedSerials(ctx)
	if err != nil {
		return nil, err
	}

	// 1. Monotonic: parse entries from the last published CRL
	var prevDER []byte
	if s.repo != nil {
		crlRec, err := s.repo.GetCRL("WRPAC")
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("reading last published CRL from repository: %w", err)
		}
		if err == nil && crlRec != nil && len(crlRec.CRLBytes) > 0 {
			prevDER = crlRec.CRLBytes
		}
	} else if der, _ := s.cachedCRL(); len(der) > 0 {
		prevDER = der
	}

	if len(prevDER) > 0 {
		rl, err := x509.ParseRevocationList(prevDER)
		if err != nil {
			return nil, fmt.Errorf("parsing last published CRL: %w", err)
		}
		for _, entry := range rl.RevokedCertificateEntries {
			if entry.SerialNumber == nil {
				continue
			}
			key := serialKey(entry.SerialNumber.Text(16))
			notAfter, hasNotAfter := revoked.expiry(key)
			if !hasNotAfter {
				notAfter, hasNotAfter = s.expirationFromStore(ctx, entry.SerialNumber.Text(16))
			}
			// Only remove entry if cert has expired (notAfter < now).
			// If notAfter is unknown in DB (!hasNotAfter), the entry is strictly retained.
			if hasNotAfter && !notAfter.IsZero() && now.After(notAfter) {
				continue
			}
			crlEntries = append(crlEntries, crypto.RevokedCertRecord{
				SerialNumber:   entry.SerialNumber,
				RevocationTime: entry.RevocationTime,
				ReasonCode:     entry.ReasonCode,
				ExpiresAt:      notAfter,
			})
			seenSerials[key] = true
		}
	}

	// 2. DB revoked certificates
	for _, rev := range revoked.stored {
		if !rev.ExpiresAt.IsZero() && now.After(rev.ExpiresAt) {
			continue
		}
		serial, ok := new(big.Int).SetString(strings.TrimPrefix(rev.SerialHex, "0x"), 16)
		key := serialKey(rev.SerialHex)
		if !ok || seenSerials[key] {
			continue
		}
		// The stored record carries the reason of the revocation; the registry of this process has
		// the one the revocation was made with, which is the same when it knows the serial.
		reason := rev.ReasonCode
		if r, found := revoked.byMemory[key]; found && r.Reason > 0 {
			reason = r.Reason
		}
		crlEntries = append(crlEntries, crypto.RevokedCertRecord{
			SerialNumber:   serial,
			RevocationTime: rev.RevokedAt,
			ReasonCode:     reason,
			ExpiresAt:      rev.ExpiresAt,
		})
		seenSerials[key] = true
	}

	// 3. In-memory crlRegistry entries
	if s.crlRegistry != nil {
		for _, rev := range s.crlRegistry.Revoked {
			if !rev.ExpiresAt.IsZero() && now.After(rev.ExpiresAt) {
				continue
			}
			serial, ok := new(big.Int).SetString(strings.TrimPrefix(rev.SerialHex, "0x"), 16)
			key := serialKey(rev.SerialHex)
			if !ok || seenSerials[key] {
				continue
			}
			crlEntries = append(crlEntries, crypto.RevokedCertRecord{
				SerialNumber:   serial,
				RevocationTime: rev.RevokedAt,
				ReasonCode:     rev.Reason,
				ExpiresAt:      rev.ExpiresAt,
			})
			seenSerials[key] = true
		}
	}

	// 4. Staged extra entries
	for _, rec := range extraStaged {
		if rec.SerialNumber == nil {
			continue
		}
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			continue
		}
		key := serialKey(rec.SerialNumber.Text(16))
		if !seenSerials[key] {
			crlEntries = append(crlEntries, rec)
			seenSerials[key] = true
		}
	}

	return crlEntries, nil
}

// buildMonotonicStatusListIndices assembles all revoked status list bit indices monotonically:
// (revoked indices decoded from last published status list) ∪ (revoked in DB) ∪ (staged).
// A revoked bit NEVER transitions back to 0.
// If the last published list exists but cannot be decoded, an error is returned.
func (s *Service) buildMonotonicStatusListIndices(ctx context.Context, extraStaged []StatusListRecord) ([]int, error) {
	var revokedIndices []int
	seenIndices := make(map[int]bool)

	// 1. Monotonic: decode indices from the last published status list
	var prevJWT string
	if s.repo != nil {
		slRec, err := s.repo.GetStatusList("wrprc")
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("reading last published status list from repository: %w", err)
		}
		if err == nil && slRec != nil && slRec.CurrentJWT != "" {
			prevJWT = slRec.CurrentJWT
		}
	} else if jwt, _ := s.cachedStatusList(); jwt != "" {
		prevJWT = jwt
	}

	if prevJWT != "" {
		prevIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(prevJWT)
		if err != nil {
			return nil, fmt.Errorf("decoding last published status list: %w", err)
		}
		for _, idx := range prevIndices {
			if !seenIndices[idx] {
				revokedIndices = append(revokedIndices, idx)
				seenIndices[idx] = true
			}
		}
	}

	// 2. DB revoked indices
	if s.repo != nil {
		dbIndices, err := s.repo.GetRevokedStatusListIndices(ctx, "")
		if err != nil {
			return nil, fmt.Errorf("reading revoked status list indices from repository: %w", err)
		}
		for _, idx := range dbIndices {
			if !seenIndices[idx] {
				revokedIndices = append(revokedIndices, idx)
				seenIndices[idx] = true
			}
		}
	}

	// 3. In-memory statusRegistry entries
	if s.statusRegistry != nil {
		for _, entry := range s.statusRegistry.Entries {
			if entry.Revoked && !seenIndices[entry.Idx] {
				revokedIndices = append(revokedIndices, entry.Idx)
				seenIndices[entry.Idx] = true
			}
		}
	}

	// 4. Staged extra entries
	for _, entry := range extraStaged {
		if entry.Revoked && !seenIndices[entry.Idx] {
			revokedIndices = append(revokedIndices, entry.Idx)
			seenIndices[entry.Idx] = true
		}
	}

	return revokedIndices, nil
}

// RemoveEntityFromRegistries purges in-memory registry entries for an entity
// so that only monotonic regeneration from published artifacts ensures revoked state survives.
func (s *Service) RemoveEntityFromRegistries(entityID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.statusRegistry != nil {
		var rem []StatusListRecord
		for _, e := range s.statusRegistry.Entries {
			if e.WRPID != entityID {
				rem = append(rem, e)
			}
		}
		s.statusRegistry.Entries = rem
	}

	if s.crlRegistry != nil {
		var rem []RevokedWRPAC
		for _, r := range s.crlRegistry.Revoked {
			if r.WRPID != entityID {
				rem = append(rem, r)
			}
		}
		s.crlRegistry.Revoked = rem
	}
}

// RemoveCertificateFromRegistries purges in-memory registry entries for a certificate.
func (s *Service) RemoveCertificateFromRegistries(certType, serialOrID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.EqualFold(certType, "WRPRC") || certType == "" {
		if s.statusRegistry != nil {
			var rem []StatusListRecord
			for _, e := range s.statusRegistry.Entries {
				if e.WRPRCID != serialOrID {
					rem = append(rem, e)
				}
			}
			s.statusRegistry.Entries = rem
		}
	}

	if strings.EqualFold(certType, "WRPAC") || certType == "" {
		if s.crlRegistry != nil {
			var rem []RevokedWRPAC
			for _, r := range s.crlRegistry.Revoked {
				if !strings.EqualFold(strings.TrimPrefix(r.SerialHex, "0x"), strings.TrimPrefix(serialOrID, "0x")) {
					rem = append(rem, r)
				}
			}
			s.crlRegistry.Revoked = rem
		}
	}
}

// RegenerateAllPublished regenerates the signed CRL and signed Token Status List.
func (s *Service) RegenerateAllPublished() error {
	return s.regenerateAllPublished()
}

func (s *Service) regenerateAllPublished() error {
	now := s.now()

	// 1. Build CRL monotonically
	crlEntries, err := s.buildMonotonicCRLEntries(context.Background(), now, nil)
	if err != nil {
		return fmt.Errorf("generating CRL entries: %w", err)
	}

	targetCRLNumber := int64(1)
	if s.crlRegistry != nil && s.crlRegistry.CRLNumber > targetCRLNumber {
		targetCRLNumber = s.crlRegistry.CRLNumber
	}
	if s.repo != nil {
		if dbCRL, err := s.repo.GetCRL("WRPAC"); err == nil && dbCRL != nil {
			if dbCRL.CRLNumber >= targetCRLNumber {
				targetCRLNumber = dbCRL.CRLNumber + 1
			}
		}
	}
	if s.crlRegistry != nil {
		s.crlRegistry.CRLNumber = targetCRLNumber
	}

	// What this process serves is what is stored: the lists are put in the cache after they were saved,
	// so that a publication that fails leaves the cache, and the store, with the previous lists.
	var crlDER, crlPEM []byte
	localCRL := s.caLoader.WRPACCA != nil && s.caLoader.WRPACCA.PrivateKey != nil
	if localCRL {
		crlRes, err := crypto.GenerateWRPACCRLAt(s.caLoader.WRPACCA, crlEntries, targetCRLNumber, now)
		if err != nil {
			return fmt.Errorf("generating CRL: %w", err)
		}
		crlDER, crlPEM = crlRes.DER, crlRes.PEM
	} else {
		// Remote mode: load pre-existing/static CRL from CADir
		crlPath := filepath.Join(s.cfg.Paths.CADir, "crl", "ca-wrpac.crl")
		if data, err := os.ReadFile(crlPath); err == nil {
			crlDER, crlPEM = data, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: data})
			s.setCachedCRL(crlDER, crlPEM, now)
			if rl, parseErr := x509.ParseRevocationList(data); parseErr == nil {
				if now.After(rl.NextUpdate) || now.Equal(rl.NextUpdate) {
					s.crlStale.Store(true)
					log.Printf("[ERROR] Remote mode: initial ca-wrpac CRL is stale (nextUpdate=%s, now=%s)", rl.NextUpdate.Format(time.RFC3339), now.Format(time.RFC3339))
				} else {
					s.crlStale.Store(false)
				}
			}
		} else {
			crlDER, crlPEM = s.cachedCRL()
		}
	}

	// 2. Build Status List monotonically (an index outside the list is an error)
	slJWT, err := s.buildStatusList(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("generating Token Status List: %w", err)
	}

	// Persist to repository
	if s.repo != nil {
		if err := s.repo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: slJWT,
			UpdatedAt:  now,
		}); err != nil {
			return fmt.Errorf("saving status list: %w", err)
		}
		recThisUpdate := now.Truncate(time.Second)
		recNextUpdate := recThisUpdate.Add(24 * time.Hour)
		if err := s.repo.SaveCRL(&model.CRLRecord{
			ID:         "crl-wrpac",
			CAID:       "WRPAC",
			CRLNumber:  s.crlRegistry.CRLNumber,
			CRLBytes:   crlDER,
			CRLPEM:     string(crlPEM),
			ThisUpdate: recThisUpdate,
			NextUpdate: recNextUpdate,
			UpdatedAt:  now,
		}); err != nil {
			return fmt.Errorf("saving CRL: %w", err)
		}
	}
	s.setCachedStatusList(slJWT, now)
	s.setCachedCRL(crlDER, crlPEM, now)
	if localCRL {
		s.crlStale.Store(false)
	}

	// Save to disk only if running in legacy file-repo mode
	if s.repo != nil && s.repo.BaseDir() != "" && s.dataDir != "" {
		crlDerPath := filepath.Join(s.dataDir, "crl", "ca-wrpac.crl")
		_ = os.MkdirAll(filepath.Dir(crlDerPath), 0755)
		_ = os.WriteFile(crlDerPath, crlDER, 0644)

		slPath := filepath.Join(s.dataDir, "status", "wrprc.jwt")
		_ = os.MkdirAll(filepath.Dir(slPath), 0755)
		_ = os.WriteFile(slPath, []byte(slJWT), 0644)
	}

	return nil
}

func (s *Service) isCRLRefreshNeeded(now time.Time) bool {
	der, _ := s.cachedCRL()

	if len(der) == 0 {
		return true
	}

	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		return true
	}

	if rl.ThisUpdate.IsZero() || rl.NextUpdate.IsZero() {
		return true
	}

	// Policy: refresh if elapsed past thisUpdate + REGISTRAR_CRL_REFRESH_AFTER (12h)
	// or if remaining validity nextUpdate - now < 12h
	if now.Sub(rl.ThisUpdate) >= s.crlRefreshAfter {
		return true
	}
	if rl.NextUpdate.Sub(now) < s.crlRefreshAfter || now.After(rl.NextUpdate) {
		return true
	}

	return false
}

// CheckAndRenewCRL inspects the published ca-wrpac CRL and renews it if it has exceeded
// thisUpdate + REGISTRAR_CRL_REFRESH_AFTER (default 12h) or if nextUpdate - now < 12h.
// In a multi-replica deployment, renewal is protected by pg_advisory_xact_lock and strict
// crl_number monotonicity.
func (s *Service) CheckAndRenewCRL(ctx context.Context) error {
	// Renewal reads the registries that an issuance changes: the two never run together.
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkAndRenewCRLLocked(ctx)
}

// checkAndRenewCRLLocked is CheckAndRenewCRL for a caller that holds s.mu.
func (s *Service) checkAndRenewCRLLocked(ctx context.Context) error {
	now := s.now()

	// 1. Check if local signing key is present
	hasKey := s.caLoader != nil && s.caLoader.WRPACCA != nil && s.caLoader.WRPACCA.PrivateKey != nil
	if !hasKey {
		// Remote mode: static CRL served from CADir or cache, no signing key loaded
		der, _ := s.cachedCRL()

		if len(der) == 0 && s.cfg != nil && s.cfg.Paths.CADir != "" {
			crlPath := filepath.Join(s.cfg.Paths.CADir, "crl", "ca-wrpac.crl")
			if data, err := os.ReadFile(crlPath); err == nil {
				der = data
				s.setCachedCRL(data, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: data}), time.Time{})
			}
		}

		if len(der) > 0 {
			rl, err := x509.ParseRevocationList(der)
			if err == nil {
				if now.After(rl.NextUpdate) || now.Equal(rl.NextUpdate) {
					s.crlStale.Store(true)
					log.Printf("[ERROR] Remote mode: served ca-wrpac CRL is stale (nextUpdate=%s, now=%s) and no private key is loaded to renew it",
						rl.NextUpdate.Format(time.RFC3339), now.Format(time.RFC3339))
				} else {
					s.crlStale.Store(false)
				}
			}
		} else {
			s.crlStale.Store(true)
			log.Printf("[ERROR] Remote mode: no ca-wrpac CRL available")
		}
		return nil
	}

	if s.repo == nil {
		return nil
	}

	// 2. Local signing available: execute renewal inside transactional lock
	return s.repo.WithTx(ctx, func(txRepo repository.Repository) error {
		// (a) Acquire cluster-wide advisory lock
		if err := txRepo.AcquireCRLLock(ctx); err != nil {
			log.Printf("[ERROR] Cannot acquire CRL advisory lock: %v", err)
			return err
		}

		// (b) Under lock, re-read CRL from repository to check if another pod renewed it
		dbCRL, err := txRepo.GetCRL("WRPAC")
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			log.Printf("[ERROR] Reading CRL from database under lock: %v", err)
			return err
		}

		var lastCRLNumber int64 = 0
		var thisUpdate time.Time
		var nextUpdate time.Time

		if dbCRL != nil {
			lastCRLNumber = dbCRL.CRLNumber
			thisUpdate = dbCRL.ThisUpdate
			nextUpdate = dbCRL.NextUpdate

			// If timestamps are not populated on record, try parsing DER
			if (thisUpdate.IsZero() || nextUpdate.IsZero()) && len(dbCRL.CRLBytes) > 0 {
				if rl, pErr := x509.ParseRevocationList(dbCRL.CRLBytes); pErr == nil {
					thisUpdate = rl.ThisUpdate
					nextUpdate = rl.NextUpdate
					if rl.Number != nil && rl.Number.Int64() > lastCRLNumber {
						lastCRLNumber = rl.Number.Int64()
					}
				}
			}

			// Check freshness: if another pod already renewed it (thisUpdate is recent and nextUpdate is well in future)
			needsRenewal := false
			if thisUpdate.IsZero() || nextUpdate.IsZero() {
				needsRenewal = true
			} else if now.Sub(thisUpdate) >= s.crlRefreshAfter {
				needsRenewal = true
			} else if nextUpdate.Sub(now) < s.crlRefreshAfter || now.After(nextUpdate) {
				needsRenewal = true
			}

			if !needsRenewal {
				// A list that is young is still signed again when it lacks a revocation that the
				// stored state holds: a withdrawal whose publication failed, or that another
				// replica took. Otherwise nothing is signed.
				missing, err := s.crlMissesRevocations(ctx, now, dbCRL.CRLBytes)
				if err != nil {
					log.Printf("[ERROR] Comparing the published CRL with the stored revocations: %v", err)
					return err
				}
				if !missing {
					// CRL was already renewed by another pod or is still fresh
					s.setCachedCRL(dbCRL.CRLBytes, []byte(dbCRL.CRLPEM), now)
					if s.crlRegistry != nil && dbCRL.CRLNumber > s.crlRegistry.CRLNumber {
						s.crlRegistry.CRLNumber = dbCRL.CRLNumber
					}
					s.crlStale.Store(false)
					return nil
				}
				log.Printf("[WARN] The published CRL lacks revocations that are stored: signing it again")
			}
		}

		// (c) Prepare CRL entries monotonically
		crlEntries, err := s.buildMonotonicCRLEntries(ctx, now, nil)
		if err != nil {
			log.Printf("[ERROR] Failed to prepare CRL entries: %v", err)
			return err
		}

		if s.crlRegistry != nil && s.crlRegistry.CRLNumber > lastCRLNumber {
			lastCRLNumber = s.crlRegistry.CRLNumber
		}

		newCRLNumber := lastCRLNumber + 1
		if newCRLNumber <= 0 {
			newCRLNumber = 1
		}

		// (d) Generate new CRL using loaded ca-wrpac key and injected/current clock
		crlRes, err := crypto.GenerateWRPACCRLAt(s.caLoader.WRPACCA, crlEntries, newCRLNumber, now)
		if err != nil {
			log.Printf("[ERROR] Failed to generate ca-wrpac CRL: %v", err)
			// Retain old CRL, do not panic, retry at next tick
			return nil
		}

		recThisUpdate := now.Truncate(time.Second)
		recNextUpdate := recThisUpdate.Add(24 * time.Hour)

		crlRec := &model.CRLRecord{
			ID:         "crl-wrpac",
			CAID:       "WRPAC",
			CRLNumber:  newCRLNumber,
			CRLBytes:   crlRes.DER,
			CRLPEM:     string(crlRes.PEM),
			ThisUpdate: recThisUpdate,
			NextUpdate: recNextUpdate,
			UpdatedAt:  now,
		}

		// (e) Save CRL in DB (strictly increasing check)
		if err := txRepo.SaveCRL(crlRec); err != nil {
			log.Printf("[ERROR] Failed to write new CRL to database: %v", err)
			return err
		}

		// (f) Update memory cache and registry
		s.setCachedCRL(crlRes.DER, crlRes.PEM, now)
		if s.crlRegistry != nil {
			s.crlRegistry.CRLNumber = newCRLNumber
		}

		s.crlStale.Store(false)

		// Persist to disk if running file repo
		if s.dataDir != "" {
			crlPath := filepath.Join(s.dataDir, "crl", "crl_registry.json")
			_ = os.MkdirAll(filepath.Dir(crlPath), 0755)
			if s.crlRegistry != nil {
				if crlData, err := json.MarshalIndent(s.crlRegistry, "", "  "); err == nil {
					_ = os.WriteFile(crlPath, crlData, 0644)
				}
			}

			crlDerPath := filepath.Join(s.dataDir, "crl", "ca-wrpac.crl")
			_ = os.MkdirAll(filepath.Dir(crlDerPath), 0755)
			_ = os.WriteFile(crlDerPath, crlRes.DER, 0644)
		}

		log.Printf("[INFO] ca-wrpac CRL renewed: crlNumber=%d thisUpdate=%s nextUpdate=%s",
			newCRLNumber, recThisUpdate.Format(time.RFC3339), recNextUpdate.Format(time.RFC3339))
		return nil
	})
}

// RefreshStatusList signs the Token Status List again when the published one is older than the CRL
// refresh threshold (REGISTRAR_CRL_REFRESH_AFTER, 12 hours by default). A status list carries an
// expiry date: without a periodic signature it would expire when nothing is issued or revoked.
// The content does not change; the list is built from the same sources as for an issuance.
func (s *Service) RefreshStatusList(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	published, err := s.lastPublishedStatusListJWT()
	if err != nil {
		return err
	}
	if published != "" {
		if iat, ok := statusListIssuedAt(published); ok && now.Sub(iat) < s.crlRefreshAfter {
			// A list that is young is still signed again when it lacks a revocation that the
			// stored state holds: two replicas that revoke at the same moment can each publish a
			// list without the other's revocation.
			missing, err := s.publishedListMissesRevocations(ctx, published)
			if err != nil {
				return err
			}
			if !missing {
				return nil
			}
			log.Printf("[WARN] The published Token Status List lacks revocations that are stored: signing it again")
		}
	}

	jwt, err := s.buildStatusList(ctx, nil)
	if err != nil {
		return fmt.Errorf("signing the status list again: %w", err)
	}
	if s.repo != nil {
		if err := s.repo.SaveStatusList(&model.StatusListRecord{ID: "wrprc", CurrentJWT: jwt, UpdatedAt: now}); err != nil {
			return fmt.Errorf("saving the refreshed status list: %w", err)
		}
	}
	s.setCachedStatusList(jwt, now)
	s.saveDiskRegistries()
	log.Printf("[INFO] Token Status List signed again (previous one issued %s)", statusListIssuedAtText(published))
	return nil
}

// publishedListMissesRevocations reports whether the stored state (revoked tokens, this replica's
// registry) holds a revoked status list index that the given published list does not.
func (s *Service) publishedListMissesRevocations(ctx context.Context, publishedJWT string) (bool, error) {
	published, err := crypto.ExtractRevokedIndicesFromStatusListJWT(publishedJWT)
	if err != nil {
		return false, fmt.Errorf("decoding the published status list: %w", err)
	}
	have := make(map[int]bool, len(published))
	for _, i := range published {
		have[i] = true
	}
	stored, err := s.buildMonotonicStatusListIndices(ctx, nil)
	if err != nil {
		return false, err
	}
	for _, i := range stored {
		if !have[i] {
			return true, nil
		}
	}
	return false, nil
}

// crlMissesRevocations reports whether the stored state (revoked access certificates, this replica's
// registry) holds a revoked serial, not expired, that the given published CRL does not list. It is the
// counterpart of publishedListMissesRevocations for the revocation list. It reads the store once and
// signs nothing: a list that lacks nothing costs one read and one pass over the entries.
func (s *Service) crlMissesRevocations(ctx context.Context, now time.Time, publishedDER []byte) (bool, error) {
	published, err := x509.ParseRevocationList(publishedDER)
	if err != nil {
		return false, fmt.Errorf("parsing the published CRL: %w", err)
	}
	have := make(map[string]bool, len(published.RevokedCertificateEntries))
	for _, e := range published.RevokedCertificateEntries {
		if e.SerialNumber != nil {
			have[serialKey(e.SerialNumber.Text(16))] = true
		}
	}
	revoked, err := s.readRevokedSerials(ctx)
	if err != nil {
		return false, err
	}
	missing := func(serialHex string, expires time.Time) bool {
		if !expires.IsZero() && now.After(expires) {
			return false
		}
		if _, ok := new(big.Int).SetString(strings.TrimPrefix(serialHex, "0x"), 16); !ok {
			return false
		}
		return !have[serialKey(serialHex)]
	}
	for _, rev := range revoked.stored {
		if missing(rev.SerialHex, rev.ExpiresAt) {
			return true, nil
		}
	}
	for _, rev := range revoked.byMemory {
		if missing(rev.SerialHex, rev.ExpiresAt) {
			return true, nil
		}
	}
	return false, nil
}

// StartCRLRefresher starts a background goroutine that checks the CRL and the status list at its start
// and then every REGISTRAR_CRL_CHECK_INTERVAL.
// The same job renews the registration certificates that are about to expire, every few hours (see
// runRenewalJob).
// It terminates cleanly when ctx is cancelled or StopCRLRefresher() is called.
func (s *Service) StartCRLRefresher(ctx context.Context) {
	s.mu.Lock()
	if s.crlCancel != nil {
		s.crlCancel()
	}
	workerCtx, cancel := context.WithCancel(ctx)
	s.crlCancel = cancel
	interval := s.crlCheckInterval
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	s.mu.Unlock()

	s.crlWg.Add(1)
	go func() {
		defer s.crlWg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var lastRenewal time.Time
		var renewing atomic.Bool

		checkLists := func() {
			checkCtx, checkCancel := context.WithTimeout(workerCtx, 30*time.Second)
			defer checkCancel()
			if err := s.CheckAndRenewCRL(checkCtx); err != nil {
				log.Printf("[ERROR] Periodic ca-wrpac CRL check failed: %v", err)
			}
			if err := s.RefreshStatusList(checkCtx); err != nil {
				log.Printf("[ERROR] Periodic status list refresh failed: %v", err)
			}
		}
		// The first check runs at the start of the process, not one interval later: the delay that an
		// operator is told for a publication that is pending (one interval at most) then holds
		// across restarts, and a process restarted more often than the interval still checks.
		checkLists()

		for {
			select {
			case <-workerCtx.Done():
				return
			case <-ticker.C:
				checkLists()
				// The renewal runs in its own goroutine, at most one at a time: it can take
				// minutes, and the refresh of the CRL and of the status list never waits for it.
				// Stopping the refresher cancels it and waits for it.
				if now := s.now(); (lastRenewal.IsZero() || now.Sub(lastRenewal) >= renewalJobInterval) && renewing.CompareAndSwap(false, true) {
					lastRenewal = now
					s.crlWg.Add(1)
					go func() {
						defer s.crlWg.Done()
						defer renewing.Store(false)
						s.runRenewalJob(workerCtx)
					}()
				}
			}
		}
	}()
}

// StopCRLRefresher stops the background CRL renewal goroutine and waits for it to exit.
func (s *Service) StopCRLRefresher() {
	s.mu.Lock()
	cancel := s.crlCancel
	s.crlCancel = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.crlWg.Wait()
}

// GetCRL returns the cached DER-encoded CRL, refreshed from the repository when the cache is older
// than its TTL, and renewed when it reached the refresh threshold. It never waits for an issuance
// in progress: when one is running, the renewal is left to the periodic refresh.
func (s *Service) GetCRL() []byte {
	now := s.now()

	s.cacheMu.RLock()
	stale := s.repo != nil && (s.lastCRLCheck.IsZero() || now.Sub(s.lastCRLCheck) >= s.cacheTTL || len(s.cachedCRLDER) == 0)
	s.cacheMu.RUnlock()
	if stale {
		if crl, err := s.repo.GetCRL("WRPAC"); err == nil && crl != nil && len(crl.CRLBytes) > 0 {
			s.setCachedCRL(crl.CRLBytes, []byte(crl.CRLPEM), now)
		} else {
			der, pemBytes := s.cachedCRL()
			s.setCachedCRL(der, pemBytes, now)
		}
	}

	// Proactive renewal check if CRL reached refresh threshold
	if s.isCRLRefreshNeeded(now) && s.mu.TryLock() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := s.checkAndRenewCRLLocked(ctx); err != nil {
			log.Printf("[ERROR] CRL check/renewal failed in GetCRL: %v", err)
		}
		cancel()
		s.mu.Unlock()
	}

	der, _ := s.cachedCRL()
	return der
}

// GetStatusList returns the cached signed Token Status List JWT, refreshed from database if TTL
// expired. It never waits for an issuance in progress.
func (s *Service) GetStatusList() string {
	now := time.Now()
	s.cacheMu.RLock()
	stale := s.repo != nil && (s.lastSLCheck.IsZero() || now.Sub(s.lastSLCheck) >= s.cacheTTL)
	s.cacheMu.RUnlock()
	if stale {
		if sl, err := s.repo.GetStatusList("wrprc"); err == nil && sl != nil && sl.CurrentJWT != "" {
			s.setCachedStatusList(sl.CurrentJWT, now)
		} else {
			jwt, _ := s.cachedStatusList()
			s.setCachedStatusList(jwt, now)
		}
	}
	jwt, _ := s.cachedStatusList()
	return jwt
}

// ApplyAcceptedRequest idempotently applies an accepted request:
// 1. Archive version & update WRP in registry
// 2. Issue or update WRPAC
// 3. Issue or update WRPRC for each intended use
// 4. Update status list and CRL
// 5. Audit log
// ApplyOption tunes ApplyAcceptedRequest.
type ApplyOption func(*applyOptions)

type applyOptions struct {
	wrpacCSR             string
	skipDomainValidation bool
	// confirmedUses holds the identifiers (MeasuredUse.ID) of the uses under an operator measure
	// that an operator confirmed.
	confirmedUses map[string]bool
	// liftedService and liftedUse name a certificate whose measure an operator has just lifted: the
	// certificate issued in its place needs no further confirmation (the lift is the operator's act).
	liftedService, liftedUse string
	lifted                   bool
}

// liftedFor reports whether the use is the one whose measure was just lifted.
func (o *applyOptions) liftedFor(m MeasuredUse) bool {
	return o.lifted && m.ServiceID == o.liftedService && m.IntendedUseID == o.liftedUse
}

// ConfirmUsesUnderMeasure is the explicit confirmation by an operator that the application may
// issue a registration certificate for the uses with these identifiers (MeasuredUse.ID): while an
// operator measure is in force, every certificate that is not a pure renewal (a new one, or one
// replaced with other content) needs it. Without it such an application is refused with
// ErrNewUseUnderOperatorMeasure, whatever the route. A change applied without review is never
// confirmed: the option is ignored for it.
func ConfirmUsesUnderMeasure(ids ...string) ApplyOption {
	return func(o *applyOptions) {
		if o.confirmedUses == nil {
			o.confirmedUses = make(map[string]bool, len(ids))
		}
		for _, id := range ids {
			o.confirmedUses[id] = true
		}
	}
}

// WithoutDomainValidation lets a request be applied although its DNS names were
// not validated. It exists for the test API and for fixtures only: no code path
// reachable in production may use it.
func WithoutDomainValidation() ApplyOption {
	return func(o *applyOptions) { o.skipDomainValidation = true }
}

// WithWRPACCSR makes the new WRPAC certify the key of the given PEM CSR instead
// of a server-generated key. No private key is stored for that certificate.
func WithWRPACCSR(csrPEM string) ApplyOption {
	return func(o *applyOptions) { o.wrpacCSR = strings.TrimSpace(csrPEM) }
}

func (s *Service) ApplyAcceptedRequest(req *model.Request, actor string) error {
	return s.ApplyAcceptedRequestWithOptions(req, actor)
}

// linkSubmitterToWRP links the declarant account that filed a CREATE request to
// the organisation it registers, once the request is applied, and
// records it in the audit log (USER_ASSIGN_WRP). Operators,
// administrators, unknown accounts and accounts already linked are left as they
// are.
func linkSubmitterToWRP(repo repository.Repository, req *model.Request, wrpID string, at time.Time) error {
	if req.SubmittedBy == "" {
		return nil
	}
	u, err := repo.GetUser(req.SubmittedBy)
	if err != nil || u == nil || !strings.EqualFold(u.Role, model.RoleDeclarant) {
		return nil
	}
	for _, id := range u.WRPIdentifiers {
		if id == wrpID {
			return nil
		}
	}
	u.WRPIdentifiers = append(u.WRPIdentifiers, wrpID)
	u.UpdatedAt = at
	if err := repo.SaveUser(u); err != nil {
		return fmt.Errorf("linking the submitter to the WRP: %w", err)
	}
	repository.TryAudit(repo, &model.AuditEntry{
		Timestamp:  at,
		Actor:      "system",
		Role:       "system",
		Action:     "USER_ASSIGN_WRP",
		TargetType: "USER",
		TargetID:   u.Username,
		RequestID:  req.RequestID,
		Result:     "SUCCESS",
		Details: map[string]string{
			"wrp":       wrpID,
			"requestId": req.RequestID,
			"reason":    "CREATE request applied",
		},
	})
	return nil
}

// saveDiskRegistries persists status list and CRL files to disk if file repository mode is active.
func (s *Service) saveDiskRegistries() {
	if s.repo != nil && s.repo.BaseDir() != "" && s.dataDir != "" {
		slPath := filepath.Join(s.dataDir, "status", "status_list_registry.json")
		_ = os.MkdirAll(filepath.Dir(slPath), 0755)
		if slData, err := json.MarshalIndent(s.statusRegistry, "", "  "); err == nil {
			_ = os.WriteFile(slPath, slData, 0644)
		}

		crlPath := filepath.Join(s.dataDir, "crl", "crl_registry.json")
		_ = os.MkdirAll(filepath.Dir(crlPath), 0755)
		if crlData, err := json.MarshalIndent(s.crlRegistry, "", "  "); err == nil {
			_ = os.WriteFile(crlPath, crlData, 0644)
		}

		if der, _ := s.cachedCRL(); len(der) > 0 {
			crlDerPath := filepath.Join(s.dataDir, "crl", "ca-wrpac.crl")
			_ = os.MkdirAll(filepath.Dir(crlDerPath), 0755)
			_ = os.WriteFile(crlDerPath, der, 0644)
		}

		if jwt, _ := s.cachedStatusList(); jwt != "" {
			slPath := filepath.Join(s.dataDir, "status", "wrprc.jwt")
			_ = os.MkdirAll(filepath.Dir(slPath), 0755)
			_ = os.WriteFile(slPath, []byte(jwt), 0644)
		}
	}
}

// RevokeAllForWRP revokes all active WRPAC and WRPRC certificates of a WRP (e.g. upon suspension or cancellation).
// The stored state is written first, in one transaction; the registries in memory and the
// published CRL and status list follow only when it succeeded. A failed write is an error: it is
// never reported as a success. When the revocation is committed and only the publication of the lists
// fails, the error is a *PublicationPendingError, as for the withdrawal of one certificate.
func (s *Service) RevokeAllForWRP(wrpID, reason string, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeAllForWRPLocked(wrpID, reason, actor)
}

// ErrCertificatesIssuedMeanwhile is returned by the record function of RevokeAllForWRPThen when the
// stored organisation holds a valid certificate again: another replica applied a change after the
// certificates were revoked. RevokeAllForWRPThen then revokes again and calls record again.
var ErrCertificatesIssuedMeanwhile = errors.New("a certificate was issued after the revocation")

// revokeThenAttempts bounds the number of times RevokeAllForWRPThen revokes again.
const revokeThenAttempts = 5

// RevokeAllForWRPThen revokes every certificate of the organisation and then runs record (which
// saves the new status of the organisation) without releasing the issuance lock: no change of this
// process can be applied between the revocation and the status change. The lock is the process's:
// another replica can apply a change in between. So record reads the stored organisation again and
// returns ErrCertificatesIssuedMeanwhile when it holds a valid certificate, and so does a save of
// the status that lost against such a change (repository.ErrConflict): the certificates are then
// revoked again and record runs again. An organisation is never left suspended or cancelled with a
// valid certificate. record must not call the issuance service. When it fails otherwise, the
// certificates stay revoked and its error is returned. A revocation that is committed but whose
// lists could not be published (ErrPublicationPending) does not stop record: the periodic job
// publishes the lists, and once record has succeeded the answer is that pending error, as for the
// withdrawal of one certificate, so that the caller can tell the operator.
func (s *Service) RevokeAllForWRPThen(wrpID, reason, actor string, record func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	for attempt := 0; attempt < revokeThenAttempts; attempt++ {
		// The certificates are revoked and audited when only the publication is pending: the status
		// is recorded all the same, and the periodic job publishes the lists. The answer says it, once
		// the status is recorded.
		var pending error
		if err = s.revokeAllForWRPLocked(wrpID, reason, actor); err != nil {
			if !errors.Is(err, ErrPublicationPending) {
				return err
			}
			pending = err
			log.Printf("[WARN] %s: the certificates are revoked, their publication is pending: %v", wrpID, err)
		}
		err = record()
		if err == nil {
			return pending
		}
		if !(errors.Is(err, ErrCertificatesIssuedMeanwhile) || errors.Is(err, repository.ErrConflict)) {
			return err
		}
		log.Printf("[WARN] %s: a change was saved by another replica while the certificates were revoked: revoking again (attempt %d of %d)", wrpID, attempt+1, revokeThenAttempts)
	}
	return err
}

// revokeAllForWRPLocked is RevokeAllForWRP for a caller that holds s.mu.
func (s *Service) revokeAllForWRPLocked(wrpID, reason string, actor string) error {
	now := time.Now().UTC()
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return err
	}
	wrp.Certificates = append([]model.CertificateHistoryEntry{}, wrp.Certificates...)
	if err := s.syncOrganisationEntries(wrp); err != nil {
		return err
	}

	// 1. Active WRPACs
	var revokedWRPACs []model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		cert := &wrp.Certificates[i]
		if cert.Type == "WRPAC" && cert.Status == "VALID" {
			cert.Status = "REVOKED"
			cert.RevokedAt = &now
			revokedWRPACs = append(revokedWRPACs, *cert)
		}
	}

	// 2. Active WRPRCs
	staged := make([]StatusListRecord, len(s.statusRegistry.Entries))
	copy(staged, s.statusRegistry.Entries)
	for i := range staged {
		entry := &staged[i]
		if entry.WRPID == wrpID && !entry.Revoked {
			entry.Revoked = true
			entry.RevokedAt = &now
			entry.Reason = reason
		}
	}
	for i := range wrp.Certificates {
		cert := &wrp.Certificates[i]
		if cert.Type == "WRPRC" && cert.Status == "VALID" {
			cert.Status = "REVOKED"
			cert.RevokedAt = &now
		}
	}

	// 3. Stored state, in one transaction
	wrp.UpdatedAt = now
	err = s.repo.WithTx(context.Background(), func(txRepo repository.Repository) error {
		if err := txRepo.SaveWRP(wrp); err != nil {
			return err
		}
		if err := txRepo.RevokeCertificatesForEntity(context.Background(), wrpID, "cessationOfOperation"); err != nil {
			return fmt.Errorf("revoking the certificates of %s: %w", wrpID, err)
		}
		if err := txRepo.RevokeAllWRPRCTokensForEntity(context.Background(), wrpID, reason); err != nil {
			return fmt.Errorf("revoking the registration certificates of %s: %w", wrpID, err)
		}
		for _, c := range revokedWRPACs {
			if err := purgeRevokedKey(txRepo, wrpID, c.SerialHex, now); err != nil {
				return err
			}
		}
		return repository.RecordAudit(txRepo, &model.AuditEntry{
			Timestamp:  now,
			Actor:      actor,
			Role:       "system",
			Action:     "REVOKE_ALL_CERTIFICATES",
			TargetType: "WRP",
			TargetID:   wrpID,
			Details: map[string]string{
				"reason": reason,
			},
		})
	})
	if err != nil {
		return err
	}

	// 4. Registries in memory, then the published CRL and status list
	s.statusRegistry.Entries = staged
	for _, c := range revokedWRPACs {
		s.recordWRPACRevocation(wrpID, c.SerialHex, c.ExpiresAt, 5) // cessationOfOperation
	}
	s.crlRegistry.CRLNumber++
	// The revocations are committed: a failure from here on is a publication that is pending (the
	// periodic job publishes the lists), not a failed revocation.
	saveErr := s.saveRegistries()
	if err := s.regenerateAllPublished(); err != nil {
		log.Printf("[ERROR] %s: the certificates are revoked but the lists were not published: %v", wrpID, err)
		return s.publicationPending(err)
	}
	if saveErr != nil {
		log.Printf("[ERROR] %s: the certificates are revoked, the registries could not be written: %v", wrpID, saveErr)
		return s.publicationPending(saveErr)
	}

	return nil
}

// RevocationReasonCodes are the reasons an operator can give when they revoke one certificate. Each
// one is an RFC 5280 reason (the code on the CRL for an access certificate); the status list of
// registration certificates carries no reason, only the bit.
var RevocationReasonCodes = []string{"keyCompromise", "cessationOfOperation", "privilegeWithdrawn", "affiliationChanged", "superseded"}

var crlReasonOfCode = model.CRLReasonCodes

// ErrPublicationPending is wrapped by the error of a withdrawal that is committed (and audited) but
// whose lists, the revocation list and the status list, could not be published afterwards. The
// periodic job publishes them again at its next check (CheckInterval); the certificate is withdrawn.
var ErrPublicationPending = errors.New("the certificate is withdrawn but the published lists are not up to date yet")

// PublicationPendingError is the error of a withdrawal whose publication is pending. It is
// ErrPublicationPending (errors.Is), wraps the failure, and says within what time the periodic job
// tries again: one check interval at most.
type PublicationPendingError struct {
	Err         error
	RetryWithin time.Duration
}

func (e *PublicationPendingError) Error() string {
	return fmt.Sprintf("%s: %v", ErrPublicationPending.Error(), e.Err)
}
func (e *PublicationPendingError) Unwrap() error        { return e.Err }
func (e *PublicationPendingError) Is(target error) bool { return target == ErrPublicationPending }

// publicationPending wraps the failure of a publication that follows a withdrawal.
func (s *Service) publicationPending(err error) error {
	return &PublicationPendingError{Err: err, RetryWithin: s.CheckInterval()}
}

// CheckInterval is the interval of the periodic job that checks the revocation list and the status
// list (REGISTRAR_CRL_CHECK_INTERVAL).
func (s *Service) CheckInterval() time.Duration {
	if s.crlCheckInterval <= 0 {
		return 15 * time.Minute
	}
	return s.crlCheckInterval
}

// ErrRevocationReasonRequired is returned when an operator revokes a certificate without a reason
// code from RevocationReasonCodes, or without the free text that goes with it.
var ErrRevocationReasonRequired = errors.New("a revocation needs a reason code and a reason text")

// maxRevocationReasonLength bounds the reason text, in characters.
const maxRevocationReasonLength = 1000

// RevokeSingleCertificate revokes an individual certificate on behalf of the administration tool
// and of code that has only a reason: a reason that is one of RevocationReasonCodes is the code (and
// its own text); any other text is kept as the text with the code cessationOfOperation. The portal
// asks the operator for both and calls RevokeCertificateWithReason.
func (s *Service) RevokeSingleCertificate(wrpID, certID, reason string, actor string) error {
	reason = strings.TrimSpace(reason)
	if _, ok := crlReasonOfCode[reason]; ok {
		return s.RevokeCertificateWithReason(wrpID, certID, reason, reason, actor)
	}
	return s.RevokeCertificateWithReason(wrpID, certID, "cessationOfOperation", reason, actor)
}

// RevokeCertificateWithReason revokes an individual WRPAC (added to CRL) or WRPRC (marked revoked in Status List).
// As for RevokeAllForWRP, the stored state is written first and a failed write is an error.
//
// It is a measure taken by an operator (the routes that call it require that role). The
// certificate is recorded as held: no later change of the organisation issues a certificate in its
// place until LiftCertificateHold is called (docs/WORKFLOW.md, "Revocation by an operator"). The
// code and the text are kept with the measure and shown to the operator who later confirms a change
// of the use; the code is the reason on the CRL for an access certificate. Neither has a default: a
// call without them is refused (ErrRevocationReasonRequired).
//
// The audit row of the withdrawal is written in the same transaction as the measure, so that a
// measure never exists without it. When the measure is committed but the lists could not be published
// afterwards (the signer is down, a list number was lost against another replica), the error is a
// *PublicationPendingError (ErrPublicationPending): the certificate is withdrawn, and the periodic job
// publishes the lists again at its next check, whether it is this replica's or another's: the job
// signs the revocation list again when the store holds a revocation that the published list lacks.
func (s *Service) RevokeCertificateWithReason(wrpID, certID, reasonCode, reasonText, actor string) error {
	return s.RevokeCertificateWithReasonAs(wrpID, certID, reasonCode, reasonText, actor, model.RoleOperator)
}

// RevokeCertificateWithReasonAs is RevokeCertificateWithReason for an actor whose role is recorded in
// the audit row (an administrator withdraws a certificate too).
func (s *Service) RevokeCertificateWithReasonAs(wrpID, certID, reasonCode, reasonText, actor, role string) error {
	reasonCode, reasonText = strings.TrimSpace(reasonCode), strings.TrimSpace(reasonText)
	crlReason, known := crlReasonOfCode[reasonCode]
	if !known || reasonText == "" || len([]rune(reasonText)) > maxRevocationReasonLength {
		return ErrRevocationReasonRequired
	}
	reason := reasonCode
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return err
	}
	wrp.Certificates = append([]model.CertificateHistoryEntry{}, wrp.Certificates...)
	if err := s.syncOrganisationEntries(wrp); err != nil {
		return err
	}

	var revoked *model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		cert := &wrp.Certificates[i]
		if cert.ID == certID || cert.SerialHex == certID {
			if cert.Status == "REVOKED" {
				return fmt.Errorf("certificate %s is already revoked: %w", certID, repository.ErrConflict)
			}
			cert.Status = "REVOKED"
			cert.RevokedAt = &now
			cert.OperatorHold = true
			cert.RevokedBy = actor
			cert.RevocationReason = reasonText
			cert.RevocationReasonCode = reasonCode
			if cert.Type == "WRPRC" && cert.IntermediaryID == "" {
				for _, e := range s.statusRegistry.Entries {
					if e.WRPID == wrpID && e.WRPRCID == cert.ID {
						cert.IntermediaryID = e.IntermediaryID
					}
				}
			}
			c := *cert
			revoked = &c
			break
		}
	}
	if revoked == nil {
		return fmt.Errorf("certificate %s not found for WRP %s: %w", certID, wrpID, repository.ErrNotFound)
	}

	wrp.UpdatedAt = now
	err = s.repo.WithTx(context.Background(), func(txRepo repository.Repository) error {
		if err := txRepo.SaveWRP(wrp); err != nil {
			return err
		}
		switch revoked.Type {
		case "WRPAC":
			if err := txRepo.RevokeSingleCertificate(context.Background(), revoked.SerialHex, reason); err != nil {
				return fmt.Errorf("revoking WRPAC %s: %w", revoked.SerialHex, err)
			}
			if err := purgeRevokedKey(txRepo, wrpID, revoked.SerialHex, now); err != nil {
				return err
			}
		case "WRPRC":
			if err := txRepo.RevokeWRPRCToken(context.Background(), revoked.ID, reason); err != nil {
				return fmt.Errorf("revoking WRPRC %s: %w", revoked.ID, err)
			}
		}
		return repository.RecordAudit(txRepo, &model.AuditEntry{
			Timestamp:  now,
			Actor:      actor,
			Role:       role,
			Action:     "REVOKE_SINGLE_CERTIFICATE",
			TargetType: "CERTIFICATE",
			TargetID:   certID,
			Details: map[string]string{
				"wrpId":      wrpID,
				"reason":     reasonCode,
				"reasonText": reasonText,
			},
		})
	})
	if err != nil {
		return err
	}

	switch revoked.Type {
	case "WRPAC":
		s.recordWRPACRevocation(wrpID, revoked.SerialHex, revoked.ExpiresAt, crlReason)
	case "WRPRC":
		for j := range s.statusRegistry.Entries {
			entry := &s.statusRegistry.Entries[j]
			// Only this WRPRC of this WRP. Intended-use identifiers are chosen by declarants and
			// are empty for provider certificates, so they never select entries across
			// organisations.
			if entry.WRPID == wrpID && entry.WRPRCID == revoked.ID {
				entry.Revoked = true
				entry.RevokedAt = &now
				entry.Reason = reason
			}
		}
	}

	// The lists are published even when the local copy of the registries could not be written.
	saveErr := s.saveRegistries()
	if err := s.regenerateAllPublished(); err != nil {
		log.Printf("[ERROR] %s: certificate %s is withdrawn but the lists were not published: %v", wrpID, certID, err)
		return s.publicationPending(err)
	}
	if saveErr != nil {
		log.Printf("[ERROR] %s: certificate %s is withdrawn, the registries could not be written: %v", wrpID, certID, saveErr)
		return s.publicationPending(saveErr)
	}
	return nil
}

// ResumeWRPAndIssueNewCertificates lifts a suspension by issuing BRAND NEW certificates without reactivating old revoked ones.
// Status list indices come from the repository's allocator, and the published list is built from
// the stored state and the staged entries.
func (s *Service) ResumeWRPAndIssueNewCertificates(wrpID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	publicURL := s.cfg.Server.PublicURL
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return err
	}
	// The stored record, read under the lock, decides: a resumption lifts a suspension and nothing
	// else. Whoever calls, a registered or a cancelled organisation is not resumed (a cancellation
	// is final).
	if model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusSuspended {
		return fmt.Errorf("%w (status %s)", ErrWRPNotSuspended, model.CanonicalWRPStatus(wrp.Status))
	}

	// An access certificate that an operator revoked on its own is replaced only after the operator
	// has lifted that measure: a resumption does not do it implicitly.
	if hasOperatorHold(wrp, "WRPAC", certKey{}) {
		return ErrCertificateOnHold
	}

	if err := s.syncOrganisationEntries(wrp); err != nil {
		return err
	}

	// Phase (a) 2 is planned before anything is issued, so that a refusal issues nothing.
	targets, err := s.wrprcTargets(wrp)
	if err != nil {
		return fmt.Errorf("listing the registration certificates on resume: %w", err)
	}
	var wanted []wrprcTarget
	for _, t := range targets {
		if !hasOperatorHold(wrp, "WRPRC", t.key) {
			wanted = append(wanted, t)
		}
	}
	// The same rule as every application: while an operator measure is in force, a resumption
	// issues only certificates with the content of the ones it replaces.
	if measured := measuredIssuances(wrp, wanted, s.resumedWithSameContent(wrp, wanted)); len(measured) > 0 {
		return fmt.Errorf("%w: %s", ErrNewUseUnderOperatorMeasure, describeMeasures(measured))
	}

	// Phase (a) 1: Issue fresh WRPAC in memory
	wrp.RegistryURI = fmt.Sprintf("%s/wrp/%s", publicURL, wrp.Identifier)
	wrpacRes, err := s.issuer.IssueWRPAC(context.Background(), wrp, publicURL, 365)
	if err != nil {
		return fmt.Errorf("issuing new WRPAC on resume: %w", err)
	}

	encKey, err := crypto.EncryptKeyAESGCM(wrpacRes.PrivateKey, s.cfg.Security.KEKSecret, wrp.Identifier, wrpacRes.SerialHex)
	if err != nil {
		return fmt.Errorf("encrypting new WRPAC key on resume: %w", err)
	}

	primarySrvID := ""
	if len(wrp.Services) > 0 {
		primarySrvID = wrp.Services[0].ServiceIdentifier
	}

	updatedCertificates := append([]model.CertificateHistoryEntry{}, wrp.Certificates...)
	updatedCertificates = append(updatedCertificates, model.CertificateHistoryEntry{
		ID:        fmt.Sprintf("wrpac-%s", wrpacRes.SerialHex),
		Type:      "WRPAC",
		ServiceID: primarySrvID,
		SerialHex: wrpacRes.SerialHex,
		IssuedAt:  now,
		ExpiresAt: wrpacRes.Certificate.NotAfter, // the certificate's own end, bounded by its issuer
		Status:    "VALID",
	})
	wrp.Certificates = updatedCertificates

	// Phase (a) 2: Issue fresh WRPRCs in memory. A registration certificate still active is
	// superseded by the new ones.
	listSize, err := s.statusListSize()
	if err != nil {
		return err
	}

	stagedStatusEntries := make([]StatusListRecord, len(s.statusRegistry.Entries))
	copy(stagedStatusEntries, s.statusRegistry.Entries)
	var supersededTokens []StatusListRecord
	for i := range stagedStatusEntries {
		e := &stagedStatusEntries[i]
		if e.WRPID == wrp.Identifier && !e.Revoked {
			e.Revoked = true
			e.RevokedAt = &now
			e.Reason = "Replaced on resume"
			markWRPRCRevokedInHistory(wrp, e.WRPRCID, now)
			supersededTokens = append(supersededTokens, *e)
		}
	}

	type stagedToken struct {
		wrprcID string
		token   string
	}
	var stagedTokens []stagedToken
	nextIdx := s.statusRegistry.LastIndex

	var allocated []int
	committed, bodyOK := false, false
	// The registration certificates signed here are orphans when the resumption does not reach the
	// register: they are revoked, as for an application of a request, and their positions are not
	// given back.
	signedHere := &applyInput{issued: &issuedInApplication{}}
	defer s.settleOrphans(signedHere, wrp.Identifier)
	defer func() {
		if committed || bodyOK {
			// Written, or the commit failed and its outcome is unknown: the positions are kept, as an
			// application of a request keeps them. They are given back only when nothing was stored.
			return
		}
		s.releaseStatusIndices(allocated)
	}()
	for _, t := range targets {
		// A registration certificate that an operator revoked on its own stays withdrawn.
		if hasOperatorHold(wrp, "WRPRC", t.key) {
			continue
		}
		idx, err := s.allocateStatusIndex(context.Background(), listSize)
		if err != nil {
			return err
		}
		allocated = append(allocated, idx)
		if idx >= nextIdx {
			nextIdx = idx + 1
		}
		wrprcID := crypto.GenerateUUIDv4()

		jwtToken, err := s.issuer.SignWRPRC(context.Background(), wrp, &t.service, t.use, idx, publicURL, wrpacRes.Certificate, t.intermediary, wrprcID)
		if err != nil {
			if !nothingSigned(err) {
				// The signer may have signed: the position is not given back, the token is
				// revoked as an orphan.
				allocated = allocated[:len(allocated)-1]
				signedHere.issued.wrprcs = append(signedHere.issued.wrprcs, &issuedWRPRC{key: t.key, id: wrprcID, idx: idx, signed: true})
			}
			return fmt.Errorf("issuing new WRPRC for %s on resume: %w", t.key.describe(), err)
		}
		// The position belongs to a signed token now: it is not given back whatever happens later.
		allocated = allocated[:len(allocated)-1]
		signedHere.issued.wrprcs = append(signedHere.issued.wrprcs, &issuedWRPRC{key: t.key, id: wrprcID, idx: idx, signed: true})

		stagedTokens = append(stagedTokens, stagedToken{wrprcID: wrprcID, token: jwtToken})
		stagedStatusEntries = append(stagedStatusEntries, StatusListRecord{
			Idx:            idx,
			WRPID:          wrp.Identifier,
			ServiceID:      t.key.ServiceID,
			IntendedUseID:  t.key.IntendedUseID,
			IntermediaryID: t.key.IntermediaryID,
			WRPRCID:        wrprcID,
			IssuedAt:       now,
			ExpiresAt:      now.AddDate(1, 0, 0),
			Revoked:        false,
		})
		wrp.Certificates = append(wrp.Certificates, model.CertificateHistoryEntry{
			ID:             wrprcID,
			Type:           "WRPRC",
			ServiceID:      t.key.ServiceID,
			IUseID:         t.key.IntendedUseID,
			IntermediaryID: t.key.IntermediaryID,
			IssuedAt:       now,
			ExpiresAt:      now.AddDate(1, 0, 0),
			Status:         "VALID",
			ContentDigest:  contentDigestOf(wrp, t),

			ContentDigestVersion: crypto.WRPRCContentDigestVersion,
		})
	}

	// Phase (a) 3: Generate the Token Status List from the stored state and the staged entries
	slJWT, err := s.buildStatusList(context.Background(), stagedStatusEntries)
	if err != nil {
		return fmt.Errorf("generating Token Status List on resume: %w", err)
	}

	wrp.Status = model.WRPStatusRegistered
	wrp.UpdatedAt = now

	// Phase (b): Atomic transaction. The repository increments the version.
	err = s.repo.WithTx(context.Background(), func(txRepo repository.Repository) error {
		if err := txRepo.SaveWRP(wrp); err != nil {
			return fmt.Errorf("saving resumed WRP: %w", err)
		}

		if err := txRepo.SaveWRPACCert(wrp.Identifier, wrpacRes.SerialHex, wrpacRes.CertPEM, wrpacRes.ChainPEM); err != nil {
			return fmt.Errorf("saving new WRPAC cert on resume: %w", err)
		}

		if err := txRepo.SaveWRPACKeyEnc(wrp.Identifier, wrpacRes.SerialHex, encKey); err != nil {
			return fmt.Errorf("saving encrypted new WRPAC key on resume: %w", err)
		}

		for _, tok := range stagedTokens {
			if err := txRepo.SaveWRPRCJWS(wrp.Identifier, tok.wrprcID, []byte(tok.token)); err != nil {
				return fmt.Errorf("saving new WRPRC token on resume: %w", err)
			}
		}
		for _, old := range supersededTokens {
			if err := txRepo.RevokeWRPRCToken(context.Background(), old.WRPRCID, old.Reason); err != nil {
				return fmt.Errorf("revoking WRPRC %s on resume: %w", old.WRPRCID, err)
			}
		}

		if err := txRepo.SaveStatusList(&model.StatusListRecord{
			ID:         "wrprc",
			CurrentJWT: slJWT,
			UpdatedAt:  now,
		}); err != nil {
			return fmt.Errorf("saving status list on resume: %w", err)
		}

		if err := repository.RecordAudit(txRepo, &model.AuditEntry{
			Timestamp:  now,
			Actor:      actor,
			Role:       model.RoleOperator,
			Action:     "RESUME_WRP_NEW_CERTIFICATES",
			TargetType: "WRP",
			TargetID:   wrpID,
			Details: map[string]string{
				"newWRPACSerial": wrpacRes.SerialHex,
			},
		}); err != nil {

			return err

		}
		bodyOK = true
		return nil
	})
	if err != nil {
		if bodyOK {
			// The commit failed and may have succeeded: what was signed is not revoked.
			signedHere.issued.outcomeUnknown = true
		}
		return err
	}

	committed = true
	signedHere.issued.committed = true
	signedHere.issued.recordedWRPRCs = make(map[string]bool, len(stagedTokens))
	for _, tok := range stagedTokens {
		signedHere.issued.recordedWRPRCs[tok.wrprcID] = true
	}

	// Post-commit: Update in-memory state
	s.setCachedStatusList(slJWT, now)
	s.statusRegistry.Entries = stagedStatusEntries
	s.statusRegistry.LastIndex = nextIdx
	s.saveDiskRegistries()

	return nil
}

func (s *Service) getActiveWRPACSerial(wrp model.WalletRelyingParty) string {
	now := time.Now()
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" && c.ExpiresAt.After(now) {
			return c.SerialHex
		}
	}
	return ""
}

func (s *Service) recordWRPACRevocation(wrpID, serialHex string, expiresAt time.Time, reason int) {
	for _, r := range s.crlRegistry.Revoked {
		if r.SerialHex == serialHex {
			return
		}
	}
	s.crlRegistry.Revoked = append(s.crlRegistry.Revoked, RevokedWRPAC{
		WRPID:     wrpID,
		SerialHex: serialHex,
		RevokedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,
		Reason:    reason,
	})
	s.crlRegistry.CRLNumber++
}

func (s *Service) markWRPACRevokedInHistory(wrp *model.WalletRelyingParty, serialHex string, now time.Time) {
	for i := range wrp.Certificates {
		if wrp.Certificates[i].SerialHex == serialHex {
			wrp.Certificates[i].Status = "REVOKED"
			wrp.Certificates[i].RevokedAt = &now
		}
	}
}

func (s *Service) findActiveStatusRecord(wrpID, iUseID string) *StatusListRecord {
	for i := range s.statusRegistry.Entries {
		e := &s.statusRegistry.Entries[i]
		if e.WRPID == wrpID && e.IntendedUseID == iUseID && !e.Revoked {
			return e
		}
	}
	return nil
}

func sanitize(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "-", "_"), " ", "_")
}

func findService(wrp *model.WalletRelyingParty, srvID string) *model.WalletRelyingPartyService {
	if wrp == nil {
		return nil
	}
	for i := range wrp.Services {
		if wrp.Services[i].ServiceIdentifier == srvID {
			return &wrp.Services[i]
		}
	}
	return nil
}

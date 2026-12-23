// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// FileRepository implements Repository backed by the filesystem in data/.
type FileRepository struct {
	baseDir string
	mu      sync.RWMutex
	txMu    sync.Mutex

	// In-memory indexes for fast querying
	wrpIndex     map[string]*model.WalletRelyingParty
	requestIndex map[string]*model.Request
	userIndex    map[string]*model.User
	attachments  map[string]*model.Attachment
	statusLists  map[string]*model.StatusListRecord
	crls         map[string]*model.CRLRecord
	outbox       map[string]*model.OutboxMessage
	sessions     map[string]*model.Session
	apiKeys      map[string]*model.APIKey
	identities   map[string]*model.UserIdentity
	slNextIndex  int

	wrprcTokens          map[string]*model.WRPRCTokenRecord
	indexMu              sync.Mutex
	tokenIndex           map[string]int // status position of a stored token, by identifier
	revokedStatusIndices []int
	revokedCerts         []model.RevokedCertificateEntry
}

// NewFileRepository creates and initializes a FileRepository at baseDir.
func NewFileRepository(baseDir string) (*FileRepository, error) {
	repo := &FileRepository{
		baseDir:              baseDir,
		wrpIndex:             make(map[string]*model.WalletRelyingParty),
		requestIndex:         make(map[string]*model.Request),
		userIndex:            make(map[string]*model.User),
		attachments:          make(map[string]*model.Attachment),
		statusLists:          make(map[string]*model.StatusListRecord),
		crls:                 make(map[string]*model.CRLRecord),
		outbox:               make(map[string]*model.OutboxMessage),
		sessions:             make(map[string]*model.Session),
		apiKeys:              make(map[string]*model.APIKey),
		identities:           make(map[string]*model.UserIdentity),
		slNextIndex:          0,
		wrprcTokens:          make(map[string]*model.WRPRCTokenRecord),
		revokedStatusIndices: make([]int, 0),
		revokedCerts:         make([]model.RevokedCertificateEntry, 0),
	}

	// Ensure directory structure
	dirs := []string{
		filepath.Join(baseDir, "wrp"),
		filepath.Join(baseDir, "requests"),
		filepath.Join(baseDir, "certs"),
		filepath.Join(baseDir, "status"),
		filepath.Join(baseDir, "crl"),
		filepath.Join(baseDir, "audit"),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return nil, fmt.Errorf("creating directory %s: %w", d, err)
		}
	}

	if err := repo.Reload(); err != nil {
		return nil, fmt.Errorf("initial index load: %w", err)
	}

	return repo, nil
}

// BaseDir returns the root data directory of the repository.
func (r *FileRepository) BaseDir() string {
	return r.baseDir
}

// Ping checks that the base data directory exists and is accessible.
func (r *FileRepository) Ping(ctx context.Context) error {
	if _, err := os.Stat(r.baseDir); err != nil {
		return err
	}
	return nil
}

// Reload rebuilds the in-memory indexes from files on disk.
func (r *FileRepository) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	// 1. Load WRPs
	wrpDir := filepath.Join(r.baseDir, "wrp")
	wrpFiles, err := os.ReadDir(wrpDir)
	if err == nil {
		r.wrpIndex = make(map[string]*model.WalletRelyingParty)
		for _, f := range wrpFiles {
			if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
				p := filepath.Join(wrpDir, f.Name())
				data, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				wrp := new(model.WalletRelyingParty)
				if err := json.Unmarshal(data, wrp); err == nil {
					r.adoptLegacyNames(strings.TrimSuffix(f.Name(), ".json"), wrp.Identifier, "wrp", "certs")
					r.wrpIndex[wrp.Identifier] = wrp
				}
			}
		}
	}

	// 2. Load Requests
	reqDir := filepath.Join(r.baseDir, "requests")
	reqFiles, err := os.ReadDir(reqDir)
	if err == nil {
		r.requestIndex = make(map[string]*model.Request)
		for _, f := range reqFiles {
			if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
				p := filepath.Join(reqDir, f.Name())
				data, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				req := new(model.Request)
				if err := json.Unmarshal(data, req); err == nil {
					r.adoptLegacyNames(strings.TrimSuffix(f.Name(), ".json"), req.RequestID, "requests", "mandates")
					r.requestIndex[req.RequestID] = req
				}
			}
		}
	}

	// 3. Load Users
	usersFile := filepath.Join(r.baseDir, "users.json")
	if data, err := os.ReadFile(usersFile); err == nil {
		r.userIndex = make(map[string]*model.User)
		var users []*model.User
		if err := json.Unmarshal(data, &users); err == nil {
			for _, u := range users {
				r.userIndex[u.Username] = u
			}
		}
	}

	r.restoreStatusIndexCounter()

	return r.loadRevokedCerts()
}

// ============================================================================
// WRP Operations
// ============================================================================

func (r *FileRepository) GetWRP(identifier string) (*model.WalletRelyingParty, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	wrp, ok := r.wrpIndex[identifier]
	if !ok {
		return nil, ErrNotFound
	}
	// A deep copy: the caller may write into the arrays of the record (a service status, an intended
	// use), which must not change the index before the record is saved.
	return wrp.Clone(), nil
}

func (r *FileRepository) SaveWRP(wrp *model.WalletRelyingParty) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("organisation identifier", wrp.Identifier)
	if err != nil {
		return err
	}
	if err := checkNoNUL(wrp); err != nil {
		return err
	}
	wrpDir := filepath.Join(r.baseDir, "wrp")
	if err := os.MkdirAll(wrpDir, 0755); err != nil {
		return err
	}
	filePath := filepath.Join(wrpDir, idName+".json")

	// Two identifiers that differ only by case would share one file on a file system that ignores
	// case (macOS, Windows): the second would overwrite the first.
	for id := range r.wrpIndex {
		if id != wrp.Identifier && strings.EqualFold(id, wrp.Identifier) {
			return fmt.Errorf("%w: %s differs from %s only by case, which would share a file on some file systems", ErrDuplicateOrganisation, wrp.Identifier, id)
		}
	}

	// An organisation identifier belongs to one record (the same rule as the unique column of the
	// database).
	if sub := wrpSub(wrp); sub != "" {
		for id, other := range r.wrpIndex {
			if id != wrp.Identifier && model.FoldIdentifier(wrpSub(other)) == model.FoldIdentifier(sub) {
				return fmt.Errorf("%w: %s", ErrDuplicateOrganisation, wrp.Identifier)
			}
		}
	}

	// The identifier and the organisation identifier of two records never cross (the database
	// checks the same). A record already stored keeps being saved; only a new record or a change of
	// the organisation identifier is checked.
	if prev, stored := r.wrpIndex[wrp.Identifier]; !stored || wrpSub(prev) != wrpSub(wrp) {
		sub := wrpSub(wrp)
		for id, other := range r.wrpIndex {
			if id != wrp.Identifier && (model.FoldIdentifier(id) == model.FoldIdentifier(sub) || model.FoldIdentifier(wrpSub(other)) == model.FoldIdentifier(wrp.Identifier)) {
				return fmt.Errorf("%w: %s collides with the identifier or the organisation identifier of another organisation", ErrDuplicateOrganisation, wrp.Identifier)
			}
		}
	}

	// Article 10 (10-year retention): Archive existing version before writing the new one
	if existing, ok := r.wrpIndex[wrp.Identifier]; ok {
		// Optimistic lock: the caller read version N and writes N (or N+1); a higher stored
		// version means another change was saved in between.
		if wrp.Version > 0 && wrp.Version < existing.Version {
			return fmt.Errorf("%w: wrp %s is at version %d, the caller read version %d", ErrConflict, wrp.Identifier, existing.Version, wrp.Version)
		}
		versionsDir := filepath.Join(wrpDir, idName, "versions")
		if err := os.MkdirAll(versionsDir, 0755); err != nil {
			return fmt.Errorf("creating versions dir: %w", err)
		}
		archiveData, err := json.MarshalIndent(existing, "", "  ")
		if err == nil {
			archivePath := filepath.Join(versionsDir, fmt.Sprintf("%d.json", existing.Version))
			_ = atomicWriteFile(archivePath, archiveData, 0644)
		}
		if wrp.Version <= existing.Version {
			wrp.Version = existing.Version + 1
		}
	} else if wrp.Version == 0 {
		wrp.Version = 1
	}

	data, err := json.MarshalIndent(wrp, "", "  ")
	if err != nil {
		return fmt.Errorf("marshalling WRP %s: %w", wrp.Identifier, err)
	}

	if err := atomicWriteFile(filePath, data, 0644); err != nil {
		return fmt.Errorf("writing WRP file %s: %w", filePath, err)
	}

	r.wrpIndex[wrp.Identifier] = wrp.Clone()
	return nil
}

func (r *FileRepository) GetWRPVersion(identifier string, version int) (*model.WalletRelyingParty, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if current, ok := r.wrpIndex[identifier]; ok && current.Version == version {
		return current.Clone(), nil
	}

	idName, err := pathName("organisation identifier", identifier)
	if err != nil {
		return nil, ErrNotFound // nothing can be stored under such an identifier
	}
	versionFile := filepath.Join(r.baseDir, "wrp", idName, "versions", fmt.Sprintf("%d.json", version))
	data, err := os.ReadFile(versionFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var wrp model.WalletRelyingParty
	if err := json.Unmarshal(data, &wrp); err != nil {
		return nil, fmt.Errorf("parsing version file: %w", err)
	}
	return &wrp, nil
}

func (r *FileRepository) ArchiveWRPVersion(identifier string, version int, wrp *model.WalletRelyingParty) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("organisation identifier", identifier)
	if err != nil {
		return err
	}
	versionsDir := filepath.Join(r.baseDir, "wrp", idName, "versions")
	if err := os.MkdirAll(versionsDir, 0755); err != nil {
		return fmt.Errorf("creating versions dir: %w", err)
	}
	archiveData, err := json.MarshalIndent(wrp, "", "  ")
	if err != nil {
		return err
	}
	archivePath := filepath.Join(versionsDir, fmt.Sprintf("%d.json", version))
	return atomicWriteFile(archivePath, archiveData, 0644)
}

func (r *FileRepository) ListWRPVersions(identifier string) ([]int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var versions []int
	idName, nameErr := pathName("organisation identifier", identifier)
	versionsDir := filepath.Join(r.baseDir, "wrp", idName, "versions")
	entries, err := os.ReadDir(versionsDir)
	if err == nil && nameErr == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				var v int
				if _, err := fmt.Sscanf(e.Name(), "%d.json", &v); err == nil {
					versions = append(versions, v)
				}
			}
		}
	}
	if current, ok := r.wrpIndex[identifier]; ok {
		versions = append(versions, current.Version)
	}
	sort.Ints(versions)
	return versions, nil
}

// ListWRPs returns the organisations that match the filter, in byte order of their identifier.
// A filter with no Limit returns every matching organisation; with a Limit the next cursor is
// set when more follow, and a call with that cursor resumes after the last identifier returned.
func (r *FileRepository) ListWRPs(f WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	after, err := decodeWRPCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matches []*model.WalletRelyingParty
	for _, wrp := range r.wrpIndex {
		if after != "" && wrp.Identifier <= after {
			continue
		}
		if f.Country != "" && !strings.EqualFold(wrp.Country, f.Country) {
			continue
		}
		if f.Status != "" {
			if strings.EqualFold(f.Status, "ACTIVE") {
				if wrp.Status != model.WRPStatusRegistered && wrp.Status != "ACTIVE" {
					continue
				}
			} else if !strings.EqualFold(wrp.Status, f.Status) {
				continue
			}
		}
		if f.IsIntermediary != nil && wrp.IsIntermediary != *f.IsIntermediary {
			continue
		}
		if !f.matchesContent(wrp) {
			continue
		}
		matches = append(matches, wrp.Clone())
	}

	sort.Slice(matches, func(i, j int) bool {
		return matches[i].Identifier < matches[j].Identifier
	})

	nextCursor := ""
	if f.Limit > 0 && len(matches) > f.Limit {
		matches = matches[:f.Limit]
		nextCursor = encodeWRPCursor(matches[len(matches)-1].Identifier)
	}
	return matches, nextCursor, nil
}

// ============================================================================
// Request Operations
// ============================================================================

func (r *FileRepository) GetRequest(requestID string) (*model.Request, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	req, ok := r.requestIndex[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *req
	return &cp, nil
}

func (r *FileRepository) LockRequestForReview(ctx context.Context, requestID string) (*model.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	req, ok := r.requestIndex[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if req.Status != model.ReqStatusUnderReview {
		return nil, ErrRequestAlreadyProcessed
	}
	cp := *req
	return &cp, nil
}

func (r *FileRepository) SaveRequest(req *model.Request) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("request identifier", req.RequestID)
	if err != nil {
		return err
	}
	if err := checkNoNUL(req); err != nil {
		return err
	}
	reqDir := filepath.Join(r.baseDir, "requests")
	filePath := filepath.Join(reqDir, idName+".json")

	data, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		// The indenter has the decoder's depth limit: a record that fails here is one that
		// could not be read back either.
		return fmt.Errorf("%w: marshalling request %s: %v", ErrUnreadableRecord, req.RequestID, err)
	}
	if err := checkReadsBack(data, &model.Request{}); err != nil {
		return fmt.Errorf("request %s: %w", req.RequestID, err)
	}

	if err := atomicWriteFile(filePath, data, 0644); err != nil {
		return fmt.Errorf("writing request file %s: %w", filePath, err)
	}

	cp := *req
	r.requestIndex[req.RequestID] = &cp
	return nil
}

func (r *FileRepository) DeleteRequest(requestID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("request identifier", requestID)
	if err != nil {
		return err
	}
	reqDir := filepath.Join(r.baseDir, "requests")
	filePath := filepath.Join(reqDir, idName+".json")
	_ = os.Remove(filePath)

	mandatesDir := filepath.Join(r.baseDir, "mandates", idName)
	_ = os.RemoveAll(mandatesDir)

	delete(r.requestIndex, requestID)
	return nil
}

func (r *FileRepository) ListRequests(f RequestFilter) ([]*model.Request, int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matches []*model.Request

	for _, req := range r.requestIndex {
		if f.Type != "" && req.Type != f.Type {
			continue
		}
		if f.Status != "" && req.Status != f.Status {
			continue
		}
		if f.WRPIdentifier != "" && req.WRPIdentifier != f.WRPIdentifier {
			continue
		}
		if f.SubmittedBy != "" && req.SubmittedBy != f.SubmittedBy {
			continue
		}
		if f.AssignedTo != "" && req.AssignedTo != f.AssignedTo {
			continue
		}
		if f.OpenIdentity && !req.IsOpenIdentityRequest() {
			continue
		}
		if !f.CreatedSince.IsZero() && req.CreatedAt.Before(f.CreatedSince) {
			continue
		}
		cp := *req
		matches = append(matches, &cp)
	}

	// Sort newest first
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].CreatedAt.After(matches[j].CreatedAt)
	})

	total := len(matches)
	start := f.Offset
	if start > total {
		start = total
	}
	end := start + f.Limit
	if f.Limit <= 0 || end > total {
		end = total
	}

	return matches[start:end], total, nil
}

// ============================================================================
// User Operations
// ============================================================================

func (r *FileRepository) GetUser(idOrUsername string) (*model.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if u, ok := r.userIndex[idOrUsername]; ok {
		cp := *u
		return &cp, nil
	}
	for _, u := range r.userIndex {
		if u.ID == idOrUsername {
			cp := *u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *FileRepository) SaveUser(user *model.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saveUserLocked(user)
}

// isActiveAdmin reports whether the account is an administrator allowed to sign in (an account
// without a status counts as active, as in CountActiveAdmins).
func isActiveAdmin(u *model.User) bool {
	return u != nil && strings.EqualFold(u.Role, model.RoleAdmin) && (u.Status == "" || strings.EqualFold(u.Status, model.UserStatusActive))
}

// SaveUserProtectingLastAdmin saves the account and refuses, atomically, a change that would
// leave no active administrator.
func (r *FileRepository) SaveUserProtectingLastAdmin(user *model.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if stored := r.userIndex[user.Username]; isActiveAdmin(stored) && !isActiveAdmin(user) {
		others := 0
		for name, u := range r.userIndex {
			if name != user.Username && isActiveAdmin(u) {
				others++
			}
		}
		if others == 0 {
			return ErrLastActiveAdmin
		}
	}
	return r.saveUserLocked(user)
}

func (r *FileRepository) saveUserLocked(user *model.User) error {
	if err := checkNoNUL(user); err != nil {
		return err
	}
	// One account per normalised address.
	if email := NormalizeEmail(user.Email); email != "" {
		for name, u := range r.userIndex {
			if name != user.Username && NormalizeEmail(u.Email) == email {
				return fmt.Errorf("saving user %s: %w: the e-mail address is held by another account", user.Username, ErrConflict)
			}
		}
	}

	cp := *user
	r.userIndex[user.Username] = &cp

	var users []*model.User
	for _, u := range r.userIndex {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].Username < users[j].Username
	})

	data, err := json.MarshalIndent(users, "", "  ")
	if err != nil {
		return fmt.Errorf("marshalling users: %w", err)
	}

	usersFile := filepath.Join(r.baseDir, "users.json")
	return atomicWriteFile(usersFile, data, 0644)
}

func (r *FileRepository) ListUsers() ([]*model.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var users []*model.User
	for _, u := range r.userIndex {
		cp := *u
		users = append(users, &cp)
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i].Username < users[j].Username
	})
	return users, nil
}

// ============================================================================
// Certificate Operations (data/certs/{wrpId}/...)
// ============================================================================

// certFilePath is the path of a file kept for a certificate of an organisation: the organisation
// identifier and the serial number are both checked, so that neither can leave the directory.
func (r *FileRepository) certFilePath(wrpID, serialOrID, kind, suffix string) (string, error) {
	wrpName, err := pathName("organisation identifier", wrpID)
	if err != nil {
		return "", err
	}
	serialName, err := pathName("serial number", serialOrID)
	if err != nil {
		return "", err
	}
	return filepath.Join(r.baseDir, "certs", wrpName, kind, serialName+suffix), nil
}

func (r *FileRepository) SaveWRPACCert(wrpID, serialHex string, certPEM, chainPEM []byte) error {
	certPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".crt")
	if err != nil {
		return err
	}
	dir := filepath.Dir(certPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(certPath, certPEM, 0644); err != nil {
		return err
	}
	if len(chainPEM) > 0 {
		chainPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".chain.crt")
		if err != nil {
			return err
		}
		if err := atomicWriteFile(chainPath, chainPEM, 0644); err != nil {
			return err
		}
	}
	return nil
}

func (r *FileRepository) GetWRPACCert(wrpID, serialHex string) ([]byte, error) {
	certPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".crt")
	if err != nil {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

func (r *FileRepository) GetWRPACChain(wrpID, serialHex string) ([]byte, error) {
	chainPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".chain.crt")
	if err != nil {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(chainPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

func (r *FileRepository) SaveWRPACKeyEnc(wrpID, serialHex string, encKey []byte) error {
	keyPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".key.enc")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0755); err != nil {
		return err
	}
	return atomicWriteFile(keyPath, encKey, 0600) // Restricted permission
}

func (r *FileRepository) GetWRPACKeyEnc(wrpID, serialHex string) ([]byte, error) {
	keyPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".key.enc")
	if err != nil {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

func (r *FileRepository) DeleteWRPACKeyEnc(wrpID, serialHex string) error {
	keyPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".key.enc")
	if err != nil {
		return err
	}
	err = os.Remove(keyPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// TakeWRPACKeyEnc moves the key file aside before reading it: the rename is atomic, so a
// second caller finds no file.
func (r *FileRepository) TakeWRPACKeyEnc(wrpID, serialHex string) ([]byte, error) {
	keyPath, err := r.certFilePath(wrpID, serialHex, "wrpac", ".key.enc")
	if err != nil {
		return nil, ErrNotFound
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	takenPath := fmt.Sprintf("%s.taken-%s", keyPath, hex.EncodeToString(suffix))
	if err := os.Rename(keyPath, takenPath); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	// When the file cannot be read or removed, the key is put back under its name, so that an
	// error means "still stored" and the caller may try again. Only when that fails too is the
	// key reported as lost.
	restore := func(cause error) error {
		if rnErr := os.Rename(takenPath, keyPath); rnErr != nil {
			return fmt.Errorf("%w: %v (put back: %v)", ErrKeyTakenNotRestored, cause, rnErr)
		}
		return cause
	}
	data, err := os.ReadFile(takenPath)
	if err != nil {
		return nil, restore(err)
	}
	if err := os.Remove(takenPath); err != nil {
		return nil, restore(err)
	}
	return data, nil
}

func (r *FileRepository) SaveWRPRCJWS(wrpID, wrprcID string, jwsToken []byte) error {
	tokenPath, err := r.certFilePath(wrpID, wrprcID, "wrprc", ".jwt")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(tokenPath, jwsToken, 0644); err != nil {
		return err
	}

	idx, hasIdx := statusIndexOfToken(jwsToken)

	r.mu.Lock()
	r.wrprcTokens[wrprcID] = &model.WRPRCTokenRecord{
		ID:            wrprcID,
		EntityID:      wrpID,
		StatusListIdx: idx,
		JWT:           string(jwsToken),
	}
	// An index written into a token is in use, whoever chose it.
	if hasIdx && idx >= r.slNextIndex {
		r.slNextIndex = idx + 1
	}
	r.mu.Unlock()

	return nil
}

// statusIndexOfToken reads the status list index from the payload of a signed WRPRC.
func statusIndexOfToken(jwsToken []byte) (int, bool) {
	parts := strings.Split(strings.TrimSpace(string(jwsToken)), ".")
	if len(parts) < 2 {
		return 0, false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payloadBytes, err = base64.URLEncoding.DecodeString(parts[1])
	}
	if err != nil {
		return 0, false
	}
	var pl struct {
		Status any `json:"status"`
	}
	if err := json.Unmarshal(payloadBytes, &pl); err != nil {
		return 0, false
	}
	idx, _, err := crypto.ParseWRPRCStatus(pl.Status)
	if err != nil {
		return 0, false
	}
	return idx, true
}

// restoreStatusIndexCounter makes the allocator continue after the highest status list index
// written into a stored WRPRC. The counter lives in memory only: without this, a restart would
// hand out indices that are already in use.
func (r *FileRepository) restoreStatusIndexCounter() {
	files, err := filepath.Glob(filepath.Join(r.baseDir, "certs", "*", "wrprc", "*.jwt"))
	if err != nil {
		return
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if idx, ok := statusIndexOfToken(data); ok && idx >= r.slNextIndex {
			r.slNextIndex = idx + 1
		}
	}
}

func (r *FileRepository) GetWRPRCJWS(wrpID, wrprcID string) ([]byte, error) {
	tokenPath, err := r.certFilePath(wrpID, wrprcID, "wrprc", ".jwt")
	if err != nil {
		return nil, ErrNotFound
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

// ============================================================================
// Audit Operations
// ============================================================================

func (r *FileRepository) LogAudit(entry *model.AuditEntry) error {
	sanitizeAuditEntry(entry)
	r.mu.Lock()
	defer r.mu.Unlock()

	auditDir := filepath.Join(r.baseDir, "audit")
	dateStr := entry.Timestamp.Format("2006-01-02")
	filePath := filepath.Join(auditDir, fmt.Sprintf("audit-%s.jsonl", dateStr))

	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return nil
}

func (r *FileRepository) ListAudit(f AuditFilter) ([]*model.AuditEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	auditDir := filepath.Join(r.baseDir, "audit")
	files, err := os.ReadDir(auditDir)
	if err != nil {
		return nil, err
	}

	var results []*model.AuditEntry

	// Read files in reverse chronological order
	for i := len(files) - 1; i >= 0; i-- {
		file := files[i]
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		p := filepath.Join(auditDir, file.Name())
		fOpen, err := os.Open(p)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(fOpen)
		var fileEntries []*model.AuditEntry
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var e model.AuditEntry
			if err := json.Unmarshal(line, &e); err == nil {
				fileEntries = append(fileEntries, &e)
			}
		}
		fOpen.Close()

		// Traverse reverse within day
		for j := len(fileEntries) - 1; j >= 0; j-- {
			e := fileEntries[j]
			if f.Actor != "" && e.Actor != f.Actor {
				continue
			}
			if f.Action != "" && e.Action != f.Action {
				continue
			}
			if f.TargetType != "" && e.TargetType != f.TargetType {
				continue
			}
			if f.TargetID != "" && e.TargetID != f.TargetID {
				continue
			}
			if f.Result != "" && e.Result != f.Result {
				continue
			}
			results = append(results, e)
			if f.Limit > 0 && len(results) >= f.Limit {
				return results, nil
			}
		}
	}

	return results, nil
}

// atomicWriteFile safely writes data to a temporary file then atomically renames it.
func atomicWriteFile(filePath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(filePath)
	tmpFile, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}
	tmpName := tmpFile.Name()

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	if err := os.Rename(tmpName, filePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ErrInvalidIdentifier is returned by the file storage for an identifier, a serial number or a
// request identifier that cannot be used safely as a file name: empty, holding a path separator,
// ".." or a control character. PostgreSQL storage has no such limit; the file storage is for
// development only.
var ErrInvalidIdentifier = errors.New("invalid identifier for file storage")

// checkPathPart refuses what must never reach a file path.
func checkPathPart(kind, id string) error {
	if id == "" || id == "." || strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return fmt.Errorf("%w: %s %q holds an empty value, a path separator or \"..\"", ErrInvalidIdentifier, kind, id)
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %s holds a control character", ErrInvalidIdentifier, kind)
		}
	}
	return nil
}

// pathName returns the file name an identifier is stored under, or ErrInvalidIdentifier. The
// mapping is injective: two different identifiers never share a name, because the characters
// that need a replacement (":", space and the escape character "%" itself) are written as "%3A",
// "%20" and "%25", never as a character that is also valid in an identifier. An identifier made
// of letters, digits, ".", "_" and "-" is its own file name, so the seed data stays readable.
func pathName(kind, id string) (string, error) {
	if err := checkPathPart(kind, id); err != nil {
		return "", err
	}
	if !strings.ContainsAny(id, ": %") {
		return id, nil
	}
	return strings.NewReplacer("%", "%25", ":", "%3A", " ", "%20").Replace(id), nil
}

// storedPathName is pathName for a value read back from an index. Such a value passed the check
// when it was written; one that does not (a file edited by hand) gets a name that no file can
// have, so that the operation touches nothing.
func storedPathName(kind, id string) string {
	name, err := pathName(kind, id)
	if err != nil {
		return "\x00"
	}
	return name
}

// legacyPathName is how identifiers were turned into file names before pathName: every ":",
// space and separator became "_", so that "A:1" and "A_1" shared one file.
func legacyPathName(id string) string {
	return strings.NewReplacer("/", "_", "\\", "_", ":", "_", " ", "_").Replace(id)
}

// adoptLegacyNames renames the files that an earlier version stored under the old name of an
// identifier (document in dir "<stem>.json" and, when present, the directory "<stem>" next to
// it and in dir2) to the name pathName gives it, so that data kept from that version stays
// readable. Nothing is renamed when the file does not carry the legacy name of this identifier
// or when the target exists.
func (r *FileRepository) adoptLegacyNames(stem, id, dir, dir2 string) {
	want, err := pathName("identifier", id)
	if err != nil || stem == want || stem != legacyPathName(id) {
		return
	}
	for _, move := range []struct{ dir, from, to string }{
		{dir, stem + ".json", want + ".json"},
		{dir, stem, want},
		{dir2, stem, want},
	} {
		from := filepath.Join(r.baseDir, move.dir, move.from)
		to := filepath.Join(r.baseDir, move.dir, move.to)
		if _, err := os.Stat(from); err != nil {
			continue
		}
		if _, err := os.Stat(to); err == nil {
			continue
		}
		_ = os.Rename(from, to)
	}
}

// GetUserByEmail looks an account up by e-mail address only, case-insensitively.
func (r *FileRepository) GetUserByEmail(email string) (*model.User, error) {
	normalized := NormalizeEmail(email)
	if normalized == "" {
		return nil, ErrNotFound
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.userIndex {
		if NormalizeEmail(u.Email) == normalized {
			cp := *u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *FileRepository) ListUsersFiltered(f UserFilter) ([]*model.User, int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var matches []*model.User
	for _, u := range r.userIndex {
		if f.Role != "" && !strings.EqualFold(u.Role, f.Role) {
			continue
		}
		if f.Status != "" && !strings.EqualFold(u.Status, f.Status) {
			continue
		}
		cp := *u
		matches = append(matches, &cp)
	}
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].Username < matches[j].Username
	})
	total := len(matches)
	start := f.Offset
	if start > total {
		start = total
	}
	end := start + f.Limit
	if f.Limit <= 0 || end > total {
		end = total
	}
	return matches[start:end], total, nil
}

func (r *FileRepository) CountActiveAdmins() (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	count := 0
	for _, u := range r.userIndex {
		if strings.EqualFold(u.Role, model.RoleAdmin) && (u.Status == "" || strings.EqualFold(u.Status, model.UserStatusActive)) {
			count++
		}
	}
	return count, nil
}

func (r *FileRepository) LinkIdentity(identity *model.UserIdentity) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("%s:%s:%s", identity.Provider, identity.Iss, identity.Sub)
	r.identities[key] = identity
	return nil
}

func (r *FileRepository) UnlinkIdentity(userID, provider string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, id := range r.identities {
		if id.UserID == userID && strings.EqualFold(id.Provider, provider) {
			delete(r.identities, k)
		}
	}
	return nil
}

func (r *FileRepository) GetUserByIdentity(provider, iss, sub string) (*model.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key := fmt.Sprintf("%s:%s:%s", provider, iss, sub)
	id, ok := r.identities[key]
	if !ok {
		return nil, ErrNotFound
	}
	for _, u := range r.userIndex {
		if u.ID == id.UserID || u.Username == id.UserID {
			cp := *u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *FileRepository) SaveAttachment(att *model.Attachment) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *att
	r.attachments[att.ID] = &cp
	return nil
}

func (r *FileRepository) GetAttachment(id string) (*model.Attachment, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	att, ok := r.attachments[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *att
	return &cp, nil
}

func (r *FileRepository) DiscardAttachmentData(requestID string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, att := range r.attachments {
		if att.RequestID == requestID && len(att.Data) > 0 {
			att.Data, att.SizeBytes = nil, 0
			n++
		}
	}
	return n, nil
}

func (r *FileRepository) GetAttachmentByRequest(requestID string) (*model.Attachment, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, att := range r.attachments {
		if att.RequestID == requestID {
			cp := *att
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *FileRepository) SaveStatusList(sl *model.StatusListRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *sl
	r.statusLists[sl.ID] = &cp
	return nil
}

func (r *FileRepository) GetStatusList(id string) (*model.StatusListRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	sl, ok := r.statusLists[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *sl
	return &cp, nil
}

func (r *FileRepository) AllocateStatusListIndex(ctx context.Context, listID string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := r.slNextIndex
	r.slNextIndex++
	return idx, nil
}

func (r *FileRepository) SaveCRL(crl *model.CRLRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.crls[crl.CAID]; ok && existing != nil {
		if crl.CRLNumber <= existing.CRLNumber {
			return fmt.Errorf("%w: crl_number %d is not greater than existing crl_number %d", ErrConflict, crl.CRLNumber, existing.CRLNumber)
		}
	}

	cp := *crl
	r.crls[crl.CAID] = &cp
	return nil
}

// AcquireCRLLock acquires a process-level mutual exclusion lock for CRL renewal.
// Under FileRepository.WithTx, the transaction mutex is already held.
func (r *FileRepository) AcquireCRLLock(ctx context.Context) error {
	return nil
}

func (r *FileRepository) GetCRL(caID string) (*model.CRLRecord, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	crl, ok := r.crls[caID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *crl
	return &cp, nil
}

// GetRevokedStatusListIndices lists the status list positions of the revoked registration
// certificates: the tokens this process knows to be revoked, and the certificates that the stored
// history of an organisation records as revoked (written in the same transaction as the revocation,
// so it is the truth when another instance, or an earlier run, revoked a token that this process
// did not save).
func (r *FileRepository) GetRevokedStatusListIndices(ctx context.Context, uri string) ([]int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := make(map[int]bool)
	var res []int
	add := func(idx int) {
		if !seen[idx] {
			seen[idx] = true
			res = append(res, idx)
		}
	}
	for _, tok := range r.wrprcTokens {
		if tok.Revoked {
			add(tok.StatusListIdx)
		}
	}
	for _, idx := range r.revokedStatusIndices {
		add(idx)
	}
	for _, wrp := range r.wrpIndex {
		for _, c := range wrp.Certificates {
			if c.Type != "WRPRC" || c.ID == "" || !(c.Status == "REVOKED" || c.RevokedAt != nil) {
				continue
			}
			if idx, ok := r.storedStatusIndex(wrp.Identifier, c.ID); ok {
				add(idx)
			}
		}
	}
	return res, nil
}

// storedStatusIndex reads the status list position of a stored registration certificate. A token is
// never rewritten, so the position of a token that was read is kept.
func (r *FileRepository) storedStatusIndex(wrpID, wrprcID string) (int, bool) {
	if tok, ok := r.wrprcTokens[wrprcID]; ok && tok.JWT != "" {
		return tok.StatusListIdx, true
	}
	r.indexMu.Lock()
	defer r.indexMu.Unlock()
	if idx, ok := r.tokenIndex[wrprcID]; ok {
		return idx, true
	}
	data, err := r.GetWRPRCJWS(wrpID, wrprcID)
	if err != nil {
		return 0, false
	}
	idx, ok := statusIndexOfToken(data)
	if ok {
		if r.tokenIndex == nil {
			r.tokenIndex = make(map[string]int)
		}
		r.tokenIndex[wrprcID] = idx
	}
	return idx, ok
}

func (r *FileRepository) RevokeWRPRCToken(ctx context.Context, tokenID, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	tok, ok := r.wrprcTokens[tokenID]
	if !ok {
		// A token that this process did not save (another instance, or an earlier run): it is
		// found by the organisation whose history lists it, and read from its file.
		for _, wrp := range r.wrpIndex {
			for _, c := range wrp.Certificates {
				if c.Type == "WRPRC" && c.ID == tokenID {
					if idx, found := r.storedStatusIndex(wrp.Identifier, tokenID); found {
						tok = &model.WRPRCTokenRecord{ID: tokenID, EntityID: wrp.Identifier, StatusListIdx: idx}
						r.wrprcTokens[tokenID] = tok
						ok = true
					}
				}
			}
		}
	}
	if ok {
		tok.Revoked = true
		tok.RevokedAt = &now
		r.revokedStatusIndices = append(r.revokedStatusIndices, tok.StatusListIdx)
	}
	return nil
}

func (r *FileRepository) RevokeAllWRPRCTokensForEntity(ctx context.Context, entityID, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	for _, tok := range r.wrprcTokens {
		if tok.EntityID == entityID && !tok.Revoked {
			tok.Revoked = true
			tok.RevokedAt = &now
			r.revokedStatusIndices = append(r.revokedStatusIndices, tok.StatusListIdx)
		}
	}
	return nil
}

func (r *FileRepository) GetRevokedCertificates(ctx context.Context, role string) ([]model.RevokedCertificateEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	res := make([]model.RevokedCertificateEntry, len(r.revokedCerts))
	copy(res, r.revokedCerts)
	return res, nil
}

// revokedCertsFile is the file that keeps the revoked access certificates: a process that starts over
// the same directory lists them again, with their reason, so that the periodic job can publish a
// withdrawal whose publication failed.
func (r *FileRepository) revokedCertsFile() string {
	return filepath.Join(r.baseDir, "crl", "revoked_certificates.json")
}

// persistRevokedCerts writes the revoked access certificates to disk. The caller holds r.mu.
func (r *FileRepository) persistRevokedCerts() error {
	data, err := json.MarshalIndent(r.revokedCerts, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(r.revokedCertsFile()), 0755); err != nil {
		return err
	}
	return atomicWriteFile(r.revokedCertsFile(), data, 0644)
}

// loadRevokedCerts reads the file of revoked access certificates. A missing file is an empty list.
// The caller holds r.mu.
func (r *FileRepository) loadRevokedCerts() error {
	data, err := os.ReadFile(r.revokedCertsFile())
	if errors.Is(err, os.ErrNotExist) {
		r.revokedCerts = make([]model.RevokedCertificateEntry, 0)
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the revoked certificates: %w", err)
	}
	var entries []model.RevokedCertificateEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("decoding the revoked certificates: %w", err)
	}
	r.revokedCerts = entries
	return nil
}

// addRevokedCert records a revoked access certificate once: a second revocation of the same serial
// number keeps the first entry (a certificate is revoked once, and the list never loses an entry).
// The caller holds r.mu.
func (r *FileRepository) addRevokedCert(entry model.RevokedCertificateEntry) {
	for _, rc := range r.revokedCerts {
		if strings.EqualFold(rc.SerialHex, entry.SerialHex) {
			return
		}
	}
	r.revokedCerts = append(r.revokedCerts, entry)
}

func (r *FileRepository) RevokeCertificatesForEntity(ctx context.Context, entityID, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	if wrp, ok := r.wrpIndex[entityID]; ok {
		for i := range wrp.Certificates {
			c := &wrp.Certificates[i]
			if c.Type == "WRPAC" {
				c.Status = "REVOKED"
				c.RevokedAt = &now
				r.addRevokedCert(model.RevokedCertificateEntry{
					SerialHex:  c.SerialHex,
					EntityID:   entityID,
					RevokedAt:  now,
					ExpiresAt:  c.ExpiresAt,
					ReasonCode: model.CRLReasonCode(reason),
				})
			}
		}
	}
	return r.persistRevokedCerts()
}

func (r *FileRepository) RevokeSingleCertificate(ctx context.Context, serialHex, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	var expiresAt time.Time
	var entityID string
	for eid, wrp := range r.wrpIndex {
		for _, c := range wrp.Certificates {
			if strings.EqualFold(c.SerialHex, serialHex) || c.ID == serialHex {
				expiresAt = c.ExpiresAt
				entityID = eid
				break
			}
		}
	}
	r.addRevokedCert(model.RevokedCertificateEntry{
		SerialHex:  serialHex,
		EntityID:   entityID,
		RevokedAt:  now,
		ExpiresAt:  expiresAt,
		ReasonCode: model.CRLReasonCode(reason),
	})
	return r.persistRevokedCerts()
}

func (r *FileRepository) SaveOutbox(item *model.OutboxMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *item
	// The same defaults as the database table: a message queued with a recipient and a
	// subject only is pending and due at once.
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	if cp.Status == "" {
		cp.Status = "PENDING"
	}
	if cp.NextAttemptAt.IsZero() {
		cp.NextAttemptAt = cp.CreatedAt
	}
	if cp.MaxAttempts == 0 {
		cp.MaxAttempts = 12
	}
	if cp.RetryIn > 0 {
		cp.NextAttemptAt = time.Now().Add(cp.RetryIn)
	}
	cp.RetryIn = 0
	r.outbox[item.ID] = &cp
	return nil
}

func (r *FileRepository) FetchDueOutbox(limit int) ([]*model.OutboxMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := time.Now()
	var due []*model.OutboxMessage
	for _, m := range r.outbox {
		if m.Status == "PENDING" && !m.NextAttemptAt.After(now) {
			cp := *m
			normalizeOutboxRecipients(&cp)
			due = append(due, &cp)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].IsMandatory != due[j].IsMandatory {
			return due[i].IsMandatory
		}
		if !due[i].NextAttemptAt.Equal(due[j].NextAttemptAt) {
			return due[i].NextAttemptAt.Before(due[j].NextAttemptAt)
		}
		return due[i].CreatedAt.Before(due[j].CreatedAt)
	})
	if limit > 0 && len(due) > limit {
		due = due[:limit]
	}
	return due, nil
}

// RemoveOutbox deletes the queued messages with the given identifiers: the worker of
// the file outbox calls it once it has taken them over.
func (r *FileRepository) RemoveOutbox(ids ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		delete(r.outbox, id)
	}
	return nil
}

// PurgeSentOutbox deletes the messages sent before the given time.
func (r *FileRepository) PurgeSentOutbox(before time.Time) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	purged := 0
	for id, m := range r.outbox {
		if m.Status == "SENT" && m.SentAt != nil && m.SentAt.Before(before) {
			delete(r.outbox, id)
			purged++
		}
	}
	return purged, nil
}

// PurgeUndeliveredOutbox deletes the refused, failed and unsendable messages whose last
// attempt is before the given time, except those in keep.
func (r *FileRepository) PurgeUndeliveredOutbox(before time.Time, keep []string) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	purged := 0
	for id, m := range r.outbox {
		if !undeliveredOutboxStatus(m.Status) || !outboxLastActivity(m).Before(before) || slices.Contains(keep, id) {
			continue
		}
		delete(r.outbox, id)
		purged++
	}
	return purged, nil
}

func (r *FileRepository) ListUndeliveredMandatoryOutbox() ([]*model.OutboxMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*model.OutboxMessage
	for _, m := range r.outbox {
		if m.IsMandatory && m.Status != "SENT" {
			cp := *m
			normalizeOutboxRecipients(&cp)
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ListSentMandatoryOutbox returns the mandatory notices that were sent and are still stored.
func (r *FileRepository) ListSentMandatoryOutbox() ([]*model.OutboxMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*model.OutboxMessage
	for _, m := range r.outbox {
		if m.IsMandatory && m.Status == "SENT" {
			cp := *m
			normalizeOutboxRecipients(&cp)
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// ListMandatoryOutboxOf returns every mandatory notice of an organisation.
func (r *FileRepository) ListMandatoryOutboxOf(wrpIdentifier string) ([]*model.OutboxMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*model.OutboxMessage
	for _, m := range r.outbox {
		if m.IsMandatory && m.WRPIdentifier == wrpIdentifier {
			cp := *m
			normalizeOutboxRecipients(&cp)
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *FileRepository) ClaimOutbox(id string, expectedNext time.Time, lease time.Duration) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.outbox[id]
	if !ok || m.Status != "PENDING" || !m.NextAttemptAt.Equal(expectedNext) {
		return false, nil
	}
	m.NextAttemptAt = time.Now().Add(lease)
	return true, nil
}

func (r *FileRepository) SaveSession(sess *model.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Only the hash of the identifier is kept (see HashSessionID).
	cp := *sess
	cp.ID = HashSessionID(sess.ID)
	cp.IP = cleanAuditText(cp.IP, 45)
	cp.UserAgent = cleanAuditText(cp.UserAgent, maxAuditUserAgentLen)
	r.sessions[cp.ID] = &cp
	return nil
}

func (r *FileRepository) GetSession(sessionID string) (*model.Session, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[HashSessionID(sessionID)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *s
	cp.ID = sessionID // the caller knows the identifier, not the stored hash
	return &cp, nil
}

func (r *FileRepository) DeleteSession(sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, HashSessionID(sessionID))
	return nil
}

func (r *FileRepository) TouchSession(sessionID string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[HashSessionID(sessionID)]; ok {
		s.LastActivityAt = at
	}
	return nil
}

func (r *FileRepository) DeleteUserSessions(userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, s := range r.sessions {
		if s.UserID == userID {
			delete(r.sessions, k)
		}
	}
	return nil
}

// API keys are kept in memory only in file mode (development and tests).

func (r *FileRepository) SaveAPIKey(key *model.APIKey) error {
	if key == nil || key.ID == "" || key.TokenHash == "" {
		return fmt.Errorf("api key requires id and token hash")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.apiKeys {
		if k.TokenHash == key.TokenHash && k.ID != key.ID {
			return fmt.Errorf("api key hash already exists")
		}
	}
	cp := *key
	r.apiKeys[key.ID] = &cp
	return nil
}

func (r *FileRepository) GetAPIKeyByHash(tokenHash string) (*model.APIKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.apiKeys {
		if k.TokenHash == tokenHash {
			cp := *k
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (r *FileRepository) ListAPIKeys(userID string) ([]*model.APIKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*model.APIKey
	for _, k := range r.apiKeys {
		if userID == "" || k.UserID == userID {
			cp := *k
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *FileRepository) RevokeAPIKey(id string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.apiKeys[id]
	if !ok {
		return ErrNotFound
	}
	if k.RevokedAt == nil {
		t := at
		k.RevokedAt = &t
	}
	return nil
}

func (r *FileRepository) TouchAPIKey(id string, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.apiKeys[id]
	if !ok {
		return ErrNotFound
	}
	t := at
	k.LastUsedAt = &t
	return nil
}

// VerifyAuditChain : the file storage writes audit entries without SHA-256
// chaining (LogAudit), so there is nothing to verify; it says so instead of
// reporting the entries as verified.
func (r *FileRepository) VerifyAuditChain(ctx context.Context) (int64, error) {
	return 0, ErrAuditChainUnavailable
}

// WithTx runs fn with the other transactions excluded (txMu). It does NOT roll back: the file
// storage applies each write at once, to the files and to the in-memory indexes, so when fn
// returns an error the changes it made before that stay applied. In particular, an action
// whose audit write fails has already changed the data. A rollback would have to restore the
// indexes that exist only in memory (sessions, API keys, attachments, the notice queue) as well as
// the files, which is not done: the file storage is for development and tests only, and
// PostgreSQL storage is the one with transactions (see docs/DB.md).
func (r *FileRepository) WithTx(ctx context.Context, fn func(txRepo Repository) error) error {
	r.txMu.Lock()
	defer r.txMu.Unlock()
	return fn(r)
}

// ============================================================================
// Debug Operations (demo only, flag-gated)
// ============================================================================

func (r *FileRepository) DeleteWRP(identifier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("organisation identifier", identifier)
	if err != nil {
		return err
	}
	delete(r.wrpIndex, identifier)

	wrpDir := filepath.Join(r.baseDir, "wrp")
	filePath := filepath.Join(wrpDir, idName+".json")
	_ = os.Remove(filePath)

	versionsDir := filepath.Join(wrpDir, idName)
	_ = os.RemoveAll(versionsDir)

	return nil
}

func (r *FileRepository) DeleteCertificate(certType, serialOrID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	serialName, err := pathName("serial number", serialOrID)
	if err != nil {
		return err
	}

	// 1. Remove files across data/certs/*/wrpac or wrprc
	certsBase := filepath.Join(r.baseDir, "certs")
	if entries, err := os.ReadDir(certsBase); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			entDir := filepath.Join(certsBase, e.Name())
			if strings.EqualFold(certType, "WRPAC") || certType == "" {
				wrpacDir := filepath.Join(entDir, "wrpac")
				_ = os.Remove(filepath.Join(wrpacDir, serialName+".crt"))
				_ = os.Remove(filepath.Join(wrpacDir, serialName+".chain.crt"))
				_ = os.Remove(filepath.Join(wrpacDir, serialName+".key.enc"))
			}
			if strings.EqualFold(certType, "WRPRC") || certType == "" {
				wrprcDir := filepath.Join(entDir, "wrprc")
				_ = os.Remove(filepath.Join(wrprcDir, serialName+".jwt"))
			}
		}
	}

	// 2. Remove certificate from any in-memory and on-disk WRP
	for wrpID, wrp := range r.wrpIndex {
		modified := false
		var remaining []model.CertificateHistoryEntry
		for _, c := range wrp.Certificates {
			if c.ID == serialOrID || c.SerialHex == serialOrID {
				modified = true
			} else {
				remaining = append(remaining, c)
			}
		}
		if modified {
			wrp.Certificates = remaining
			wrpDir := filepath.Join(r.baseDir, "wrp")
			filePath := filepath.Join(wrpDir, storedPathName("organisation identifier", wrpID)+".json")
			data, err := json.MarshalIndent(wrp, "", "  ")
			if err == nil {
				_ = atomicWriteFile(filePath, data, 0644)
			}
		}
	}

	// 3. Remove from wrprcTokens and revokedCerts
	delete(r.wrprcTokens, serialOrID)
	var remCerts []model.RevokedCertificateEntry
	for _, rc := range r.revokedCerts {
		if !strings.EqualFold(rc.SerialHex, serialOrID) && rc.SerialHex != serialOrID {
			remCerts = append(remCerts, rc)
		}
	}
	r.revokedCerts = remCerts

	return r.persistRevokedCerts()
}

func (r *FileRepository) ListAllCertificates() ([]model.CertificateHistoryEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var result []model.CertificateHistoryEntry
	seen := make(map[string]bool)

	// Collect from WRPs
	for wrpID, wrp := range r.wrpIndex {
		for _, c := range wrp.Certificates {
			cp := c
			if cp.EntityID == "" {
				cp.EntityID = wrpID
			}
			key := cp.Type + ":" + cp.ID + ":" + cp.SerialHex
			if !seen[key] {
				seen[key] = true
				result = append(result, cp)
			}
		}
	}

	// Sort by IssuedAt DESC
	sort.Slice(result, func(i, j int) bool {
		return result[i].IssuedAt.After(result[j].IssuedAt)
	})

	return result, nil
}

func (r *FileRepository) PurgeEntityCascade(ctx context.Context, identifier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	idName, err := pathName("organisation identifier", identifier)
	if err != nil {
		return err
	}

	// 1. Delete WRP from memory and disk
	delete(r.wrpIndex, identifier)
	wrpDir := filepath.Join(r.baseDir, "wrp")
	_ = os.Remove(filepath.Join(wrpDir, idName+".json"))
	_ = os.RemoveAll(filepath.Join(wrpDir, idName))

	// 2. Delete certs folder for this entity
	_ = os.RemoveAll(filepath.Join(r.baseDir, "certs", idName))

	// 3. Delete matching requests from memory and disk
	var reqsToDelete []string
	for reqID, req := range r.requestIndex {
		if req.WRPIdentifier == identifier || req.Proposed.Identifier == identifier {
			reqsToDelete = append(reqsToDelete, reqID)
		}
	}
	for _, reqID := range reqsToDelete {
		delete(r.requestIndex, reqID)
		reqName := storedPathName("request identifier", reqID)
		_ = os.Remove(filepath.Join(r.baseDir, "requests", reqName+".json"))
		_ = os.RemoveAll(filepath.Join(r.baseDir, "mandates", reqName))
	}

	// 4. Delete tokens and revoked certs for this entity
	for tokID, tok := range r.wrprcTokens {
		if tok.EntityID == identifier {
			delete(r.wrprcTokens, tokID)
		}
	}
	var remCerts []model.RevokedCertificateEntry
	for _, rc := range r.revokedCerts {
		if rc.EntityID != identifier {
			remCerts = append(remCerts, rc)
		}
	}
	r.revokedCerts = remCerts
	if err := r.persistRevokedCerts(); err != nil {
		return err
	}

	// CRITICAL: NEVER touch audit_log, status_lists, crls, or outbox!
	return nil
}

func (r *FileRepository) GetEntityDeletePreview(ctx context.Context, identifier string) (*model.EntityDeletePreview, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	wrp, ok := r.wrpIndex[identifier]
	if !ok {
		return nil, ErrNotFound
	}

	preview := &model.EntityDeletePreview{
		EntityID:       identifier,
		LegalName:      wrp.LegalName,
		TableCounts:    make(map[string]int),
		RevokedIndices: make([]int, 0),
		RevokedSerials: make([]string, 0),
	}

	preview.TableCounts["wrp_entities"] = 1

	verCount := 0
	versionsDir := filepath.Join(r.baseDir, "wrp", storedPathName("organisation identifier", identifier), "versions")
	if entries, err := os.ReadDir(versionsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				verCount++
			}
		}
	}
	preview.TableCounts["wrp_versions"] = verCount

	certsCount := 0
	keysCount := 0
	toksCount := 0
	for _, c := range wrp.Certificates {
		certsCount++
		if c.Type == "WRPAC" {
			keysCount++
			preview.RevokedSerials = append(preview.RevokedSerials, c.SerialHex)
		} else if c.Type == "WRPRC" {
			toksCount++
		}
	}
	preview.TableCounts["certificates"] = certsCount
	preview.TableCounts["encrypted_keys"] = keysCount

	seenIdx := make(map[int]bool)
	for _, tok := range r.wrprcTokens {
		if tok.EntityID == identifier {
			if !seenIdx[tok.StatusListIdx] {
				seenIdx[tok.StatusListIdx] = true
				preview.RevokedIndices = append(preview.RevokedIndices, tok.StatusListIdx)
			}
		}
	}
	toksInMap := len(preview.RevokedIndices)
	if toksInMap > toksCount {
		toksCount = toksInMap
	}
	preview.TableCounts["wrprc_tokens"] = toksCount

	reqCount := 0
	attCount := 0
	reqIDs := make(map[string]bool)
	for _, req := range r.requestIndex {
		if req.WRPIdentifier == identifier || req.Proposed.Identifier == identifier {
			reqCount++
			reqIDs[req.RequestID] = true
		}
	}
	for _, att := range r.attachments {
		if reqIDs[att.RequestID] || att.EntityID == identifier {
			attCount++
		}
	}
	preview.TableCounts["registration_requests"] = reqCount
	preview.TableCounts["attachments"] = attCount

	return preview, nil
}

func (r *FileRepository) GetCertificateExpiration(ctx context.Context, serialHex string) (time.Time, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, wrp := range r.wrpIndex {
		for _, c := range wrp.Certificates {
			if strings.EqualFold(c.SerialHex, serialHex) || c.ID == serialHex {
				return c.ExpiresAt, nil
			}
		}
	}
	for _, rc := range r.revokedCerts {
		if strings.EqualFold(rc.SerialHex, serialHex) {
			return rc.ExpiresAt, nil
		}
	}
	return time.Time{}, ErrNotFound
}

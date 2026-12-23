// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Outbox item statuses.
const (
	// OutboxPending: queued, delivery retried until it succeeds.
	OutboxPending = "PENDING"
	// OutboxSent: the mail server accepted the message.
	OutboxSent = "SENT"
	// OutboxFailed: a non-mandatory message that ran out of attempts.
	OutboxFailed = "FAILED"
	// OutboxNotSent: the message cannot be delivered because it has no valid
	// recipient. It is not retried, and a mandatory one is reported as undelivered.
	OutboxNotSent = "NOT_SENT"
	// OutboxRefused: the mail server refused the message permanently (5xx answer
	// to the recipient or to the content). It is not retried. A mandatory one is
	// reported as undelivered, so the operator sees that the notice did not arrive.
	OutboxRefused = "REFUSED"
)

// Categories of the mandatory notices (Article 9(5)). Each legal recipient has
// its own message, hence its own delivery state: the organisation (one message
// per contact address), the provider of access certificates and the provider of
// registration certificates.
const (
	CategoryLegalWRP           = "legal_art9_5_wrp"
	CategoryLegalWRPACProvider = "legal_art9_5_wrpac_provider"
	CategoryLegalWRPRCProvider = "legal_art9_5_wrprc_provider"
)

// Categories of the other messages (not mandatory): each has its own, so that
// the queue says what a message is.
const (
	CategoryRequestStatus     = "request_status"
	CategoryCertificatesReady = "cert_lifecycle"
	CategoryKeyDownloaded     = "security_key"
	CategoryInvitation        = "account_invitation"
)

// Audit actions of the legal notices. The notices that were accepted by the mail
// server or finally refused are recorded in the audit log, which outlives the
// purge of the queue; the other two are written by the operator actions on an
// undelivered notice.
const (
	AuditNoticeSent    = "LEGAL_NOTICE_SENT"
	AuditNoticeRefused = "LEGAL_NOTICE_REFUSED"
	AuditNoticeNotSent = "LEGAL_NOTICE_NOT_SENT"
	AuditNoticeResent  = "LEGAL_NOTICE_RESENT"
	// AuditInvitationNotSent records an account invitation that was refused, failed or
	// had no valid recipient: the person was not told they were invited.
	AuditInvitationNotSent  = "ACCOUNT_INVITATION_NOT_SENT"
	AuditNoticeAcknowledged = "LEGAL_NOTICE_ACKNOWLEDGED"

	// AuditTargetNotice is the target type of the operator actions: the target is the
	// identifier of the queued message. The system rows have the organisation as target.
	AuditTargetNotice = "NOTICE"
)

// configFaultPrefix starts the last error of a message whose delivery failed with a
// permanent answer to the greeting, to the authentication or to MAIL FROM: that is a
// fault of the mail configuration, not of the message. The message stays pending
// (the notice may still be delivered once the configuration is corrected) and the
// alert shows it at once.
const configFaultPrefix = "mail configuration fault: "

// maxHeldAge is how long a message that is not mandatory waits for the mail server (disabled, or
// refusing the configuration) before it ends as not sent: a comfort message sent weeks late, when
// the fault is finally fixed, only misleads. Mandatory notices are never dropped this way. An
// invitation that ends so writes ACCOUNT_INVITATION_NOT_SENT, and the administrator invites the
// person again.
const maxHeldAge = 7 * 24 * time.Hour

// disabledRetryDelay is the wait before a pending item is looked at again while
// the mail server is disabled: nothing is sent, the item stays pending.
const disabledRetryDelay = 5 * time.Minute

// Time limits of the delivery. A silent mail server must never block the
// worker for ever, and the lease on an item must outlast the longest send, or a
// second replica would send the same notice again.
const (
	// sendTimeout bounds the whole exchange with the mail server for one item.
	sendTimeout = 90 * time.Second
	// claimMargin is what the lease adds to sendTimeout: time to record the result.
	claimMargin = 60 * time.Second
	// claimLease is how long a worker owns an item it picked up (shared database:
	// another instance does not send the same item meanwhile).
	claimLease = sendTimeout + claimMargin
	// stopTimeout bounds the wait for the delivery in progress at shutdown.
	stopTimeout = 15 * time.Second
	// purgeInterval is the delay between two purges of the delivered messages.
	purgeInterval = time.Hour
	// dueBatch is the number of due items read at once.
	dueBatch = 100
)

// OutboxItem represents a persisted queued notification.
type OutboxItem struct {
	ID            string       `json:"id"`
	CreatedAt     time.Time    `json:"created_at"`
	Category      string       `json:"category"`     // CategoryLegal…, or a comfort category
	IsMandatory   bool         `json:"is_mandatory"` // True for Article 9(5) mandatory notifications
	WRPIdentifier string       `json:"wrp_identifier,omitempty"`
	HistoryIndex  int          `json:"history_index"`
	Message       EmailMessage `json:"message"`
	Attempts      int          `json:"attempts"`
	MaxAttempts   int          `json:"max_attempts"`
	LastAttemptAt *time.Time   `json:"last_attempt_at,omitempty"`
	NextAttemptAt time.Time    `json:"next_attempt_at"`
	Status        string       `json:"status"` // OutboxPending, OutboxSent, OutboxFailed, OutboxNotSent, OutboxRefused
	LastError     string       `json:"last_error,omitempty"`
	SentAt        *time.Time   `json:"sent_at,omitempty"`

	// retryIn is the delay before the next attempt, set by a retry; the store turns
	// it into a time (the database does, with its own clock). Never stored.
	retryIn time.Duration
}

// ConfigFault reports whether the last error of the item is a fault of the mail
// configuration (see configFaultPrefix).
func (it *OutboxItem) ConfigFault() bool {
	return strings.HasPrefix(it.LastError, configFaultPrefix)
}

// OutboxSuccessCallback is called when an outbox item is successfully sent.
type OutboxSuccessCallback func(ctx context.Context, item *OutboxItem) error

// Sender sends an EmailMessage.
type Sender interface {
	Send(ctx context.Context, msg EmailMessage) error
}

// outboxStore persists the items of an OutboxManager.
type outboxStore interface {
	save(item *OutboxItem) error
	// due returns the pending items whose next attempt has come, the mandatory ones
	// first and then the earliest first, at most limit of them. An item that is not
	// due is never returned, whatever their number.
	due(limit int) ([]*OutboxItem, error)
	// undeliveredMandatory returns the mandatory items whose status is not SENT.
	undeliveredMandatory() ([]*OutboxItem, error)
	// mandatoryOf returns every mandatory item of an organisation, whatever its status.
	mandatoryOf(wrpIdentifier string) ([]*OutboxItem, error)
	// sentMandatory returns the mandatory items that were sent and are still stored.
	sentMandatory() ([]*OutboxItem, error)
	// all returns every item the store can list.
	all() ([]*OutboxItem, error)
	// claim reserves a pending item for this worker for the duration of the lease
	// (on the clock of the store) and reports whether it succeeded.
	claim(item *OutboxItem, lease time.Duration) (bool, error)
	// purgeSent deletes the items sent before the given time.
	purgeSent(before time.Time) (int, error)
	// purgeUndelivered deletes the refused, failed and unsendable items whose last
	// attempt is before the given time, except those in keep.
	purgeUndelivered(before time.Time, keep []string) (int, error)
}

// OutboxRepository is the part of the repository that stores the queue in the
// database (repository.Repository implements it). The audit log and the
// transaction let a final state and its audit row be written together.
type OutboxRepository interface {
	SaveOutbox(item *model.OutboxMessage) error
	FetchDueOutbox(limit int) ([]*model.OutboxMessage, error)
	ListUndeliveredMandatoryOutbox() ([]*model.OutboxMessage, error)
	ListMandatoryOutboxOf(wrpIdentifier string) ([]*model.OutboxMessage, error)
	ListSentMandatoryOutbox() ([]*model.OutboxMessage, error)
	ClaimOutbox(id string, expectedNext time.Time, lease time.Duration) (bool, error)
	PurgeSentOutbox(before time.Time) (int, error)
	PurgeUndeliveredOutbox(before time.Time, keep []string) (int, error)
	LogAudit(entry *model.AuditEntry) error
	ListAudit(filter repository.AuditFilter) ([]*model.AuditEntry, error)
	WithTx(ctx context.Context, fn func(txRepo repository.Repository) error) error
}

// AuditLog is the audit log the notices are recorded in (repository.Repository
// implements it). With database storage the queue writes through its own
// repository, in the transaction of the state change; with file storage the
// manager writes to this log after the state change.
type AuditLog interface {
	LogAudit(entry *model.AuditEntry) error
	ListAudit(filter repository.AuditFilter) ([]*model.AuditEntry, error)
}

// OutboxManager manages the persistent outbox and delivery retries.
//
// No lock is held while a message is being sent: queuing an item, listing the
// overdue ones and shutting down never wait for a mail server. Only one
// delivery pass runs at a time in a process (passMu), and the items are claimed
// in the store (a lease) so that two processes do not send the same item.
type OutboxManager struct {
	store           outboxStore
	sender          Sender
	onSuccess       OutboxSuccessCallback
	passMu          sync.Mutex
	stopCh          chan struct{}
	wakeCh          chan struct{}
	stopOnce        sync.Once
	cancel          context.CancelFunc
	workerWg        sync.WaitGroup
	baseDelay       time.Duration
	maxBackoffDelay time.Duration
	sendTimeout     time.Duration
	stopTimeout     time.Duration
	retention       time.Duration // delivered items are deleted after it; 0 keeps them
	undeliveredKeep time.Duration // refused, failed and unsendable items are deleted after it; 0 keeps them
	audit           AuditLog      // audit log of the notices (file storage; the database store has its own)
	source          QueueSource   // queue that other packages write to and that the file store takes over (file storage)
}

// QueueSource is a queue in which other packages put messages (an account invitation
// is saved through the repository, in the transaction of the account change) and that
// the delivery worker of the file store takes over: each pass moves the due messages
// into the files of the outbox, where they are sent, retried and purged like the
// notices. The file repository implements it.
type QueueSource interface {
	FetchDueOutbox(limit int) ([]*model.OutboxMessage, error)
	RemoveOutbox(ids ...string) error
}

// SetQueueSource sets the queue whose messages the file store takes over at each
// pass. It has no effect with database storage, where the worker reads the queue
// of the repository itself.
func (o *OutboxManager) SetQueueSource(q QueueSource) { o.source = q }

// takeOverQueued moves the due messages of the queue source into the file store.
// A message already stored (a crash between the copy and the removal) is not
// copied again, so a message that was sent is not sent twice.
func (o *OutboxManager) takeOverQueued() {
	fs, ok := o.store.(*fileOutboxStore)
	if !ok || o.source == nil {
		return
	}
	msgs, err := o.source.FetchDueOutbox(dueBatch)
	if err != nil {
		log.Printf("[OUTBOX-WARN] Cannot read the queued messages: %v", err)
		return
	}
	var taken []string
	for _, m := range msgs {
		if err := fs.adopt(fromOutboxMessage(m)); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot take over message %s: %v", m.ID, err)
			continue
		}
		taken = append(taken, m.ID)
	}
	if len(taken) > 0 {
		if err := o.source.RemoveOutbox(taken...); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot remove the messages taken over: %v", err)
		}
	}
}

// adopt writes the item to the store unless a file with its identifier exists.
func (f *fileOutboxStore) adopt(item *OutboxItem) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := os.Stat(filepath.Join(f.dir, item.ID+".json")); err == nil {
		return nil
	}
	return f.saveLocked(item)
}

func newOutboxManager(store outboxStore, sender Sender, onSuccess OutboxSuccessCallback) *OutboxManager {
	return &OutboxManager{
		store:           store,
		sender:          sender,
		onSuccess:       onSuccess,
		stopCh:          make(chan struct{}),
		wakeCh:          make(chan struct{}, 1),
		baseDelay:       15 * time.Second,
		maxBackoffDelay: 1 * time.Hour,
		sendTimeout:     sendTimeout,
		stopTimeout:     stopTimeout,
	}
}

// SetAuditLog sets the audit log in which the legal notices are recorded when they
// are accepted or finally refused, and in which the operator actions on an
// undelivered notice are looked up. With database storage the rows are written
// through the repository of the queue, in the transaction of the state change; the
// log is then used to read.
func (o *OutboxManager) SetAuditLog(a AuditLog) { o.audit = a }

// SetRetention sets how long a delivered item is kept before the worker deletes
// it. Zero (the default) keeps them.
func (o *OutboxManager) SetRetention(d time.Duration) { o.retention = d }

// SetUndeliveredRetention sets how long an item that was refused, failed or could not be
// sent is kept before the worker deletes it (with its text and its addresses). A legal
// notice that no operator has acknowledged or sent again is kept. Zero keeps them all.
func (o *OutboxManager) SetUndeliveredRetention(d time.Duration) { o.undeliveredKeep = d }

// NewOutboxManager initializes an OutboxManager storing items as JSON files in outboxDir (file storage).
func NewOutboxManager(outboxDir string, sender Sender, onSuccess OutboxSuccessCallback) (*OutboxManager, error) {
	if err := os.MkdirAll(outboxDir, 0750); err != nil {
		return nil, fmt.Errorf("creating outbox directory %s: %w", outboxDir, err)
	}
	return newOutboxManager(&fileOutboxStore{dir: outboxDir}, sender, onSuccess), nil
}

// NewRepositoryOutboxManager initializes an OutboxManager storing items in the
// database through repo (PostgreSQL storage).
func NewRepositoryOutboxManager(repo OutboxRepository, sender Sender, onSuccess OutboxSuccessCallback) *OutboxManager {
	return newOutboxManager(&repositoryOutboxStore{repo: repo}, sender, onSuccess)
}

// newOutboxID returns a unique identifier ("outbox-" prefix, 64 characters at most).
func newOutboxID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("outbox-%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	return fmt.Sprintf("outbox-%d-%s", time.Now().UnixNano(), hex.EncodeToString(b[:]))
}

// prepare gives an item the defaults of a new queued item.
func prepare(item *OutboxItem) {
	if item.ID == "" {
		item.ID = newOutboxID()
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now().UTC()
	}
	if item.Status == "" {
		item.Status = OutboxPending
	}
	if item.MaxAttempts == 0 {
		item.MaxAttempts = 12 // about four hours of retries with the backoff below (15 s doubling, 1 h at most)
	}
	// A new item has no next attempt: it is due at once (the database sets it with
	// its own clock, the one the due items are selected with).
	item.Message.Category = item.Category
	item.Message.IsMandatory = item.IsMandatory
}

// Enqueue saves a new OutboxItem; the worker delivers it (Wake makes that prompt).
func (o *OutboxManager) Enqueue(ctx context.Context, item *OutboxItem) error {
	prepare(item)
	return o.store.save(item)
}

// EnqueueIn saves new items through tx, the repository of a transaction the
// caller is running, so that they are queued if and only if that transaction
// commits. With file storage (no database) the items are saved at once.
func (o *OutboxManager) EnqueueIn(ctx context.Context, tx OutboxRepository, items ...*OutboxItem) error {
	store := o.store
	if _, ok := store.(*repositoryOutboxStore); ok && tx != nil {
		store = &repositoryOutboxStore{repo: tx}
	}
	for _, item := range items {
		prepare(item)
		if err := store.save(item); err != nil {
			return err
		}
	}
	return nil
}

// Wake asks the worker to look at the queue now instead of at its next tick. It
// never blocks.
func (o *OutboxManager) Wake() {
	select {
	case o.wakeCh <- struct{}{}:
	default:
	}
}

// LoadAllItems returns the items of the outbox (all of them with file storage;
// the due pending ones and the undelivered mandatory ones with the database).
func (o *OutboxManager) LoadAllItems() ([]*OutboxItem, error) {
	return o.store.all()
}

// fileOutboxStore keeps one JSON file per item in dir. mu serialises the
// read-modify-write of a file (claim) with the writes.
type fileOutboxStore struct {
	dir string
	mu  sync.Mutex
}

// save writes the item to {dir}/{id}.json atomically.
func (f *fileOutboxStore) save(item *OutboxItem) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.saveLocked(item)
}

func (f *fileOutboxStore) saveLocked(item *OutboxItem) error {
	if item.retryIn > 0 {
		// File storage belongs to one process: its clock is the only one.
		item.NextAttemptAt = time.Now().Add(item.retryIn)
		item.retryIn = 0
	}
	filePath := filepath.Join(f.dir, item.ID+".json")
	tmpPath := filePath + ".tmp"

	data, err := json.MarshalIndent(item, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling outbox item %s: %w", item.ID, err)
	}

	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return fmt.Errorf("writing outbox item temp file %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, filePath); err != nil {
		return fmt.Errorf("renaming outbox temp file to %s: %w", filePath, err)
	}

	return nil
}

func (f *fileOutboxStore) all() ([]*OutboxItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.allLocked()
}

func (f *fileOutboxStore) allLocked() ([]*OutboxItem, error) {
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		return nil, fmt.Errorf("reading outbox dir %s: %w", f.dir, err)
	}

	var items []*OutboxItem
	for _, entry := range entries {
		if entry.IsDir() || !(strings.HasPrefix(entry.Name(), "outbox-") || strings.HasPrefix(entry.Name(), "inv-")) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		filePath := filepath.Join(f.dir, entry.Name())
		data, err := os.ReadFile(filePath)
		if err != nil {
			log.Printf("[OUTBOX-WARN] Cannot read %s: %v", filePath, err)
			continue
		}

		var item OutboxItem
		if err := json.Unmarshal(data, &item); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot unmarshal %s: %v", filePath, err)
			continue
		}

		items = append(items, &item)
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].CreatedAt.Before(items[j].CreatedAt)
	})

	return items, nil
}

func (f *fileOutboxStore) due(limit int) ([]*OutboxItem, error) {
	items, err := f.all()
	now := time.Now()
	var out []*OutboxItem
	for _, it := range items {
		if it.Status == OutboxPending && !it.NextAttemptAt.After(now) {
			out = append(out, it)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsMandatory != out[j].IsMandatory {
			return out[i].IsMandatory
		}
		return out[i].NextAttemptAt.Before(out[j].NextAttemptAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

func (f *fileOutboxStore) undeliveredMandatory() ([]*OutboxItem, error) {
	items, err := f.all()
	var out []*OutboxItem
	for _, it := range items {
		if it.IsMandatory && it.Status != OutboxSent {
			out = append(out, it)
		}
	}
	return out, err
}

func (f *fileOutboxStore) mandatoryOf(wrpIdentifier string) ([]*OutboxItem, error) {
	items, err := f.all()
	var out []*OutboxItem
	for _, it := range items {
		if it.IsMandatory && it.WRPIdentifier == wrpIdentifier {
			out = append(out, it)
		}
	}
	return out, err
}

func (f *fileOutboxStore) sentMandatory() ([]*OutboxItem, error) {
	items, err := f.all()
	var out []*OutboxItem
	for _, it := range items {
		if it.IsMandatory && it.Status == OutboxSent {
			out = append(out, it)
		}
	}
	return out, err
}

// claim reads the file again and takes the item only if it is still pending
// with the next attempt the caller saw, then writes the lease: an item that was
// claimed or changed meanwhile is not won twice.
func (f *fileOutboxStore) claim(item *OutboxItem, lease time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	filePath := filepath.Join(f.dir, item.ID+".json")
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false, fmt.Errorf("reading outbox item %s: %w", item.ID, err)
	}
	var stored OutboxItem
	if err := json.Unmarshal(data, &stored); err != nil {
		return false, fmt.Errorf("reading outbox item %s: %w", item.ID, err)
	}
	if stored.Status != OutboxPending || !stored.NextAttemptAt.Equal(item.NextAttemptAt) {
		return false, nil
	}
	stored.NextAttemptAt = time.Now().Add(lease)
	if err := f.saveLocked(&stored); err != nil {
		return false, err
	}
	item.NextAttemptAt = stored.NextAttemptAt
	return true, nil
}

func (f *fileOutboxStore) purgeSent(before time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items, err := f.allLocked()
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, it := range items {
		if it.Status != OutboxSent || it.SentAt == nil || !it.SentAt.Before(before) {
			continue
		}
		if err := os.Remove(filepath.Join(f.dir, it.ID+".json")); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot delete the sent item %s: %v", it.ID, err)
			continue
		}
		purged++
	}
	return purged, nil
}

func (f *fileOutboxStore) purgeUndelivered(before time.Time, keep []string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	items, err := f.allLocked()
	if err != nil {
		return 0, err
	}
	purged := 0
	for _, it := range items {
		if !finalUndelivered(it.Status) || !lastActivity(it).Before(before) || slices.Contains(keep, it.ID) {
			continue
		}
		if err := os.Remove(filepath.Join(f.dir, it.ID+".json")); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot delete the undelivered item %s: %v", it.ID, err)
			continue
		}
		purged++
	}
	return purged, nil
}

// finalUndelivered reports whether an item in this status will never be sent.
func finalUndelivered(status string) bool {
	return status == OutboxRefused || status == OutboxFailed || status == OutboxNotSent
}

// lastActivity is the time of the last attempt to send an item, or of its creation.
func lastActivity(it *OutboxItem) time.Time {
	if it.LastAttemptAt != nil {
		return *it.LastAttemptAt
	}
	return it.CreatedAt
}

// repositoryOutboxStore keeps the items in the database.
type repositoryOutboxStore struct {
	repo OutboxRepository
}

func toOutboxMessage(it *OutboxItem) *model.OutboxMessage {
	return &model.OutboxMessage{
		ID:            it.ID,
		ToEmail:       strings.Join(it.Message.To, ", "),
		Subject:       it.Message.Subject,
		BodyText:      it.Message.TextBody,
		BodyHTML:      it.Message.HTMLBody,
		Status:        it.Status,
		Attempts:      it.Attempts,
		ErrorMessage:  it.LastError,
		CreatedAt:     it.CreatedAt,
		SentAt:        it.SentAt,
		Recipients:    it.Message.To,
		Category:      it.Category,
		IsMandatory:   it.IsMandatory,
		WRPIdentifier: it.WRPIdentifier,
		HistoryIndex:  it.HistoryIndex,
		MaxAttempts:   it.MaxAttempts,
		NextAttemptAt: it.NextAttemptAt,
		LastAttemptAt: it.LastAttemptAt,
		RetryIn:       it.retryIn,
	}
}

// recipientsOf returns the recipients of a stored message: its list, or, for a
// row that has none (stored before the list existed, or queued with ToEmail
// only), the address or addresses of ToEmail.
func recipientsOf(m *model.OutboxMessage) []string {
	if len(m.Recipients) > 0 {
		return m.Recipients
	}
	var out []string
	for _, addr := range strings.Split(m.ToEmail, ",") {
		if addr = strings.TrimSpace(addr); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

func fromOutboxMessage(m *model.OutboxMessage) *OutboxItem {
	return &OutboxItem{
		ID:            m.ID,
		CreatedAt:     m.CreatedAt,
		Category:      m.Category,
		IsMandatory:   m.IsMandatory,
		WRPIdentifier: m.WRPIdentifier,
		HistoryIndex:  m.HistoryIndex,
		Message: EmailMessage{
			To:          recipientsOf(m),
			Subject:     m.Subject,
			TextBody:    m.BodyText,
			HTMLBody:    m.BodyHTML,
			Category:    m.Category,
			IsMandatory: m.IsMandatory,
		},
		Attempts:      m.Attempts,
		MaxAttempts:   m.MaxAttempts,
		LastAttemptAt: m.LastAttemptAt,
		NextAttemptAt: m.NextAttemptAt,
		Status:        m.Status,
		LastError:     m.ErrorMessage,
		SentAt:        m.SentAt,
	}
}

func fromOutboxMessages(ms []*model.OutboxMessage, err error) ([]*OutboxItem, error) {
	var items []*OutboxItem
	for _, m := range ms {
		items = append(items, fromOutboxMessage(m))
	}
	return items, err
}

func (r *repositoryOutboxStore) save(item *OutboxItem) error {
	err := r.repo.SaveOutbox(toOutboxMessage(item))
	item.retryIn = 0
	return err
}

// saveWithAudit saves the item and its audit row in one transaction: the state of
// a legal notice and the record of it exist together or not at all. If the
// transaction fails the state is saved alone (a delivered notice must not be sent
// again because its audit row could not be written) and the error is logged with
// every field of the row, so that the record can be made good.
func (r *repositoryOutboxStore) saveWithAudit(item *OutboxItem, entry *model.AuditEntry) error {
	msg := toOutboxMessage(item)
	err := r.repo.WithTx(context.Background(), func(tx repository.Repository) error {
		if err := tx.SaveOutbox(msg); err != nil {
			return err
		}
		return tx.LogAudit(entry)
	})
	item.retryIn = 0
	if err == nil {
		return nil
	}
	log.Printf("[OUTBOX-ERROR] The state of notice %s and its audit row could not be written together (%v); saving the state alone. Audit row to record: action=%s organisation=%s category=%s recipient=%v details=%v",
		item.ID, err, entry.Action, item.WRPIdentifier, item.Category, item.Message.To, entry.Details)
	return r.save(item)
}

func (r *repositoryOutboxStore) due(limit int) ([]*OutboxItem, error) {
	return fromOutboxMessages(r.repo.FetchDueOutbox(limit))
}

func (r *repositoryOutboxStore) undeliveredMandatory() ([]*OutboxItem, error) {
	return fromOutboxMessages(r.repo.ListUndeliveredMandatoryOutbox())
}

func (r *repositoryOutboxStore) mandatoryOf(wrpIdentifier string) ([]*OutboxItem, error) {
	return fromOutboxMessages(r.repo.ListMandatoryOutboxOf(wrpIdentifier))
}

func (r *repositoryOutboxStore) sentMandatory() ([]*OutboxItem, error) {
	return fromOutboxMessages(r.repo.ListSentMandatoryOutbox())
}

func (r *repositoryOutboxStore) all() ([]*OutboxItem, error) {
	due, err := r.due(dueBatch)
	if err != nil {
		return nil, err
	}
	undelivered, err := r.undeliveredMandatory()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var items []*OutboxItem
	for _, it := range append(due, undelivered...) {
		if !seen[it.ID] {
			seen[it.ID] = true
			items = append(items, it)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.Before(items[j].CreatedAt) })
	return items, nil
}

func (r *repositoryOutboxStore) claim(item *OutboxItem, lease time.Duration) (bool, error) {
	return r.repo.ClaimOutbox(item.ID, item.NextAttemptAt, lease)
}

func (r *repositoryOutboxStore) purgeUndelivered(before time.Time, keep []string) (int, error) {
	return r.repo.PurgeUndeliveredOutbox(before, keep)
}

func (r *repositoryOutboxStore) purgeSent(before time.Time) (int, error) {
	return r.repo.PurgeSentOutbox(before)
}

// ProcessOutbox delivers the pending items that are due, and returns when they are handled.
// Only one pass runs at a time in a process: a call made while the worker is in a pass
// waits for it, then makes its own. The request path never calls it (it queues the notice
// and wakes the worker); it is for the worker, for tests and for tools that flush the queue.
// The mandatory notices are read, hence delivered, before the other messages.
func (o *OutboxManager) ProcessOutbox(ctx context.Context) error {
	o.passMu.Lock()
	defer o.passMu.Unlock()

	// An item that was handled in this pass is not handled twice, whatever the
	// store returns, so a pass always ends.
	handled := map[string]bool{}
	o.takeOverQueued()
	if d, ok := o.sender.(interface{ Disabled() bool }); ok && d.Disabled() {
		// Nothing can be sent: the items are not claimed and not rewritten at each pass;
		// the reason is recorded once.
		o.noteDisabled(ctx)
		return nil
	}
	for {
		items, err := o.store.due(dueBatch)
		if err != nil {
			return err
		}
		fresh := 0
		for _, item := range items {
			if item.Status != OutboxPending || handled[item.ID] {
				continue
			}
			handled[item.ID] = true
			fresh++
			if ctx.Err() != nil {
				return ctx.Err()
			}
			o.processItem(ctx, item)
		}
		if fresh == 0 || len(items) < dueBatch {
			return nil
		}
	}
}

// noteDisabled records on each due item, once, that the mail server is disabled. An item
// that has no valid recipient is handled as usual: it can never be sent, so it is recorded
// as such at once.
func (o *OutboxManager) noteDisabled(ctx context.Context) {
	items, err := o.store.due(dueBatch)
	if err != nil {
		return
	}
	for _, item := range items {
		if item.Status != OutboxPending {
			continue
		}
		if valid, reasons := validRecipients(item.Message.To); len(valid) == 0 || (item.IsMandatory && len(reasons) > 0) {
			o.processItem(ctx, item)
			continue
		}
		if o.expireHeld(item, time.Now().UTC()) {
			continue
		}
		if item.LastError == ErrSMTPDisabled.Error() {
			continue
		}
		item.LastError = ErrSMTPDisabled.Error()
		if err := o.store.save(item); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot record the state of item %s: %v", item.ID, err)
		}
	}
}

// expireHeld ends a message that is not mandatory and has waited longer than maxHeldAge for the
// mail server: it is recorded as not sent, with the audit row of an invitation. It reports
// whether it did.
func (o *OutboxManager) expireHeld(item *OutboxItem, now time.Time) bool {
	if item.IsMandatory || item.Status != OutboxPending || item.CreatedAt.IsZero() || now.Sub(item.CreatedAt) <= maxHeldAge {
		return false
	}
	item.Status = OutboxNotSent
	item.LastError = storedError(fmt.Errorf("not sent: the mail server was unavailable or misconfigured for more than %d days (last error: %s)", int(maxHeldAge/(24*time.Hour)), item.LastError))
	item.retryIn = 0
	log.Printf("[OUTBOX-NOT-SENT] Message %s (category: %s) was held for more than %v and is dropped", item.ID, item.Category, maxHeldAge)
	if err := o.saveFinal(item, now); err != nil {
		log.Printf("[OUTBOX-ERROR] Cannot record the state of item %s: %v", item.ID, err)
	}
	return true
}

// messageIDer is implemented by a sender that gives each queued message a stable
// Message-ID (SMTPNotifier does): the identifier is the same on every attempt, and
// the audit row of a legal notice records it.
type messageIDer interface {
	MessageID(msg EmailMessage) string
}

// messageID returns the Message-ID the sender gives to the item, or the identifier
// of the item if the sender does not say.
func (o *OutboxManager) messageID(item *OutboxItem) string {
	msg := item.Message
	msg.OutboxID = item.ID
	if s, ok := o.sender.(messageIDer); ok {
		return s.MessageID(msg)
	}
	return item.ID
}

// noticeAudit returns the audit row of a legal notice that reached a final state
// (accepted by the mail server, refused for good, or without a valid recipient), or
// nil for any other message or state. The row holds the organisation, the category
// of the recipient, the address, the message identifier, the time and the state: it
// never holds the text of the message.
func (o *OutboxManager) noticeAudit(item *OutboxItem, at time.Time) *model.AuditEntry {
	if item.Category == CategoryInvitation && !item.IsMandatory {
		return o.invitationAudit(item, at)
	}
	if !item.IsMandatory {
		return nil
	}
	action, result := "", "SUCCESS"
	switch item.Status {
	case OutboxSent:
		action = AuditNoticeSent
	case OutboxRefused:
		action, result = AuditNoticeRefused, "FAILURE"
	case OutboxNotSent:
		action, result = AuditNoticeNotSent, "FAILURE"
	default:
		return nil
	}
	details := map[string]string{
		"organisation": item.WRPIdentifier,
		"category":     item.Category,
		"recipient":    strings.Join(item.Message.To, ", "),
		"message_id":   o.messageID(item),
		"notice_id":    item.ID,
		"status":       item.Status,
		"at":           at.UTC().Format(time.RFC3339),
		"attempts":     fmt.Sprint(item.Attempts),
	}
	if item.LastError != "" {
		details["error"] = item.LastError
	}
	return &model.AuditEntry{
		Timestamp:  at.UTC(),
		Actor:      "system",
		Role:       "system",
		Action:     action,
		TargetType: "WRP",
		TargetID:   item.WRPIdentifier,
		Result:     result,
		Details:    details,
	}
}

// invitationAccount returns the identifier of the account an invitation was queued for
// (the identifier of the item is "inv-" and the account, then, for an invitation sent
// again, "-" and a time stamp).
func invitationAccount(itemID string) string {
	id := strings.TrimPrefix(itemID, "inv-")
	if i := strings.LastIndex(id, "-"); i > 0 {
		if suffix := id[i+1:]; len(suffix) >= 15 && strings.Trim(suffix, "0123456789") == "" {
			id = id[:i]
		}
	}
	return id
}

// invitationAudit returns the audit row of an account invitation that will never be sent
// (refused, failed or without a valid recipient), or nil for any other state, and logs
// the loss with the account, so that an administrator can invite the person again.
func (o *OutboxManager) invitationAudit(item *OutboxItem, at time.Time) *model.AuditEntry {
	if !finalUndelivered(item.Status) {
		return nil
	}
	account := invitationAccount(item.ID)
	recipient := strings.Join(item.Message.To, ", ")
	log.Printf("[OUTBOX-INVITATION-LOST] The invitation %s was not sent (status %s): account=%s recipient=%s error=%q; invite the account again once the address or the mail configuration is corrected",
		item.ID, item.Status, account, sanitizeHeader(recipient), item.LastError)
	return &model.AuditEntry{
		Timestamp:  at.UTC(),
		Actor:      "system",
		Role:       "system",
		Action:     AuditInvitationNotSent,
		TargetType: "account",
		TargetID:   account,
		Result:     "FAILURE",
		Details: map[string]string{
			"notice_id": item.ID,
			"recipient": recipient,
			"status":    item.Status,
			"error":     item.LastError,
			"attempts":  fmt.Sprint(item.Attempts),
			"at":        at.UTC().Format(time.RFC3339),
		},
	}
}

// saveFinal saves an item that reached a final state, with the audit row of a legal
// notice: in one transaction with database storage, one after the other with file
// storage (where the manager has an audit log). It reports whether the state was
// saved.
func (o *OutboxManager) saveFinal(item *OutboxItem, at time.Time) error {
	entry := o.noticeAudit(item, at)
	if entry == nil {
		return o.store.save(item)
	}
	if rs, ok := o.store.(*repositoryOutboxStore); ok {
		return rs.saveWithAudit(item, entry)
	}
	if err := o.store.save(item); err != nil {
		return err
	}
	if o.audit == nil {
		log.Printf("[OUTBOX-WARN] No audit log: the state of notice %s is not recorded in it", item.ID)
		return nil
	}
	if err := o.audit.LogAudit(entry); err != nil {
		log.Printf("[OUTBOX-ERROR] The audit row of notice %s was not written (%v): action=%s organisation=%s category=%s recipient=%v",
			item.ID, err, entry.Action, item.WRPIdentifier, item.Category, item.Message.To)
	}
	return nil
}

func (o *OutboxManager) processItem(ctx context.Context, item *OutboxItem) {
	attemptedAt := time.Now()
	if won, err := o.store.claim(item, claimLease); err != nil {
		log.Printf("[OUTBOX-WARN] Cannot claim item %s: %v", item.ID, err)
		return
	} else if !won {
		return // another instance is delivering it
	}
	item.LastAttemptAt = &attemptedAt

	// The exchange with the mail server is bounded, and nothing is locked while it
	// lasts.
	msg := item.Message
	msg.OutboxID = item.ID
	sendCtx, cancel := context.WithTimeout(ctx, o.sendTimeout)
	sendErr := o.sender.Send(sendCtx, msg)
	cancel()
	// The time of the acceptance is taken after the send, not before it.
	now := time.Now().UTC()

	switch {
	case sendErr == nil:
		item.Attempts++
		item.Status = OutboxSent
		item.SentAt = &now
		item.LastError = ""
		if err := o.saveFinal(item, now); err != nil {
			// The mail was accepted but its state could not be recorded: no success
			// callback runs (it would record a date for a notice the queue still shows
			// as pending). The lease ends and the notice is sent again, with the same
			// Message-ID.
			log.Printf("[OUTBOX-ERROR] Item %s was sent but its status could not be recorded: %v", item.ID, err)
			return
		}
		if o.onSuccess != nil {
			if err := o.onSuccess(ctx, item); err != nil {
				log.Printf("[OUTBOX-WARN] OnSuccess callback failed for item %s (the repair pass records it later): %v", item.ID, err)
			}
		}
		log.Printf("[OUTBOX-SUCCESS] Notification %s sent successfully to %v (category: %s)", item.ID, item.Message.To, item.Category)
		return

	case errors.Is(sendErr, ErrSMTPDisabled):
		// Nothing was sent: the item stays pending (no attempt is counted) until
		// the mail server is enabled, and the reason is recorded.
		item.LastError = storedError(sendErr)
		item.retryIn = disabledRetryDelay
		if o.expireHeld(item, now) {
			return
		}
		log.Printf("[OUTBOX-PENDING] Notification %s not sent (%v); it stays pending", item.ID, sendErr)

	case errors.Is(sendErr, ErrNoRecipient):
		// A retry cannot help: the status says that nobody was notified.
		item.Attempts++
		item.Status = OutboxNotSent
		item.LastError = storedError(sendErr)
		log.Printf("[OUTBOX-NOT-SENT] Notification %s (category: %s) has no valid recipient: %v", item.ID, item.Category, sendErr)

	case errors.Is(sendErr, ErrRefused):
		// The server refused the message for good: a retry cannot help. A mandatory
		// notice reaches a final state that the overdue alert shows; it is not
		// retried for ever.
		item.Attempts++
		item.Status = OutboxRefused
		if !item.IsMandatory {
			item.Status = OutboxFailed
		}
		item.LastError = storedError(sendErr)
		log.Printf("[OUTBOX-REFUSED] Notification %s (category: %s) refused permanently: %v", item.ID, item.Category, sendErr)

	case ctx.Err() != nil:
		// The worker is stopping: the attempt was interrupted, not refused. It is not
		// counted, and the lease is released so that the item is due again at once.
		item.retryIn = time.Nanosecond // due again at once
		log.Printf("[OUTBOX-PENDING] Delivery of %s interrupted by shutdown; it stays pending", item.ID)

	default:
		item.Attempts++
		item.LastError = storedError(sendErr)
		if errors.Is(sendErr, ErrMailConfiguration) {
			// A permanent answer to the greeting, the authentication or MAIL FROM says
			// that the configuration is wrong, whatever the message. The notice is
			// retried (it may be delivered once the configuration is corrected), and
			// the alert shows it at once.
			item.LastError = configFaultPrefix + storedError(sendErr)
			if o.expireHeld(item, now) {
				return
			}
			log.Printf("[OUTBOX-CONFIG-ERROR] Notification %s (category: %s) cannot be delivered: the mail configuration is at fault: %s", item.ID, item.Category, storedError(sendErr))
		} else {
			log.Printf("[OUTBOX-FAIL] Failed sending item %s (attempt %d/%d): %s", item.ID, item.Attempts, item.MaxAttempts, storedError(sendErr))
		}

		if item.Attempts >= item.MaxAttempts && !item.IsMandatory && !errors.Is(sendErr, ErrMailConfiguration) {
			// A message that is not mandatory can fail for good, but not because of a
			// fault of the mail configuration: it is held and retried like the
			// mandatory ones, so that it is sent once the configuration is corrected.
			item.Status = OutboxFailed
		} else {
			// Exponential backoff: baseDelay * 2^(attempts-1) capped at maxBackoffDelay
			backoffFactor := math.Pow(2, math.Min(float64(item.Attempts-1), 30))
			backoffDuration := time.Duration(float64(o.baseDelay) * backoffFactor)
			if backoffDuration > o.maxBackoffDelay || backoffDuration <= 0 {
				backoffDuration = o.maxBackoffDelay
			}
			item.retryIn = backoffDuration
		}
	}

	if err := o.saveFinal(item, now); err != nil {
		log.Printf("[OUTBOX-ERROR] Cannot record the status of item %s: %v", item.ID, err)
	}
}

// alertDue reports whether an undelivered mandatory item is to be shown at once or
// is overdue: a notice that was refused, that has no usable address or that failed
// is final and shown at once; so is one held back by a fault of the mail
// configuration; a pending one is shown once it is older than the threshold.
func alertDue(it *OutboxItem, now time.Time, threshold time.Duration) bool {
	switch it.Status {
	case OutboxRefused, OutboxNotSent, OutboxFailed:
		return true
	case OutboxPending:
		return it.ConfigFault() || now.Sub(it.CreatedAt) >= threshold
	}
	return false
}

// GetOverdueLegalAlerts returns the mandatory Article 9(5) notices that were not
// delivered and need the attention of an operator: the final ones at once (see
// alertDue), the pending ones after the threshold. A notice for the organisation
// is left out when another contact of the same organisation accepted the same
// notice (the organisation was reached), and so is a notice an operator
// acknowledged or sent again. A read error is returned, never dropped.
func (o *OutboxManager) GetOverdueLegalAlerts(threshold time.Duration) ([]*OutboxItem, error) {
	items, err := o.store.undeliveredMandatory()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	notices := map[string][]*OutboxItem{} // mandatory items of an organisation, read once
	var overdue []*OutboxItem
	for _, it := range items {
		if !it.IsMandatory || !alertDue(it, now, threshold) {
			continue
		}
		if it.Category == CategoryLegalWRP {
			siblings, ok := notices[it.WRPIdentifier]
			if !ok {
				if siblings, err = o.store.mandatoryOf(it.WRPIdentifier); err != nil {
					return nil, err
				}
				notices[it.WRPIdentifier] = siblings
			}
			reached := false
			for _, sib := range siblings {
				if sib.Category == CategoryLegalWRP && sib.HistoryIndex == it.HistoryIndex && sib.Status == OutboxSent {
					reached = true
					break
				}
			}
			if reached {
				continue
			}
		}
		handled, err := o.noticeHandled(it.ID)
		if err != nil {
			return nil, err
		}
		if !handled {
			overdue = append(overdue, it)
		}
	}
	return overdue, nil
}

// noticeHandled reports whether an operator acknowledged the notice or sent it
// again (the audit log keeps both actions).
func (o *OutboxManager) noticeHandled(id string) (bool, error) {
	return o.noticeHasAction(id, AuditNoticeAcknowledged, AuditNoticeResent)
}

// noticeSentAgain reports whether an operator sent the notice again: a new notice
// replaced it, so it no longer stands for a recipient that was not reached.
func (o *OutboxManager) noticeSentAgain(id string) (bool, error) {
	return o.noticeHasAction(id, AuditNoticeResent)
}

func (o *OutboxManager) noticeHasAction(id string, actions ...string) (bool, error) {
	if o.audit == nil {
		return false, nil
	}
	entries, err := o.audit.ListAudit(repository.AuditFilter{TargetType: AuditTargetNotice, TargetID: id, Limit: 20})
	if err != nil {
		return false, fmt.Errorf("reading the audit rows of notice %s: %w", id, err)
	}
	for _, e := range entries {
		for _, a := range actions {
			if e.Action == a {
				return true, nil
			}
		}
	}
	return false, nil
}

// Undelivered returns the undelivered mandatory notice with the given identifier,
// or nil if there is none.
func (o *OutboxManager) Undelivered(id string) (*OutboxItem, error) {
	items, err := o.store.undeliveredMandatory()
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if it.ID == id {
			return it, nil
		}
	}
	return nil, nil
}

// RepairRecordedDates calls the success callback again for the legal notices that
// were sent and are still stored, so that a notice whose date is missing from the
// history of the organisation (a crash between the saved state and the callback, a
// callback that failed) gets it. The callback leaves a date that is already
// recorded as it is.
func (o *OutboxManager) RepairRecordedDates(ctx context.Context) {
	if o.onSuccess == nil {
		return
	}
	items, err := o.store.sentMandatory()
	if err != nil {
		log.Printf("[OUTBOX-WARN] Cannot read the sent notices to repair their dates: %v", err)
		return
	}
	for _, it := range items {
		if ctx.Err() != nil {
			return
		}
		if err := o.onSuccess(ctx, it); err != nil {
			log.Printf("[OUTBOX-WARN] Cannot record the date of the sent notice %s: %v", it.ID, err)
		}
	}
}

// StartWorker starts a background loop processing outbox items at the specified
// interval (and when Wake is called), and purging the delivered items after the
// retention period. The first pass also repairs the dates of the sent notices, and
// so does the hourly one.
func (o *OutboxManager) StartWorker(ctx context.Context, interval time.Duration) {
	ctx, o.cancel = context.WithCancel(ctx)
	o.workerWg.Add(1)
	go func() {
		defer o.workerWg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		var lastHousekeeping time.Time
		pass := func() {
			_ = o.ProcessOutbox(ctx)
			if time.Since(lastHousekeeping) < purgeInterval {
				return
			}
			lastHousekeeping = time.Now()
			o.RepairRecordedDates(ctx)
			if o.retention > 0 {
				if n, err := o.store.purgeSent(time.Now().Add(-o.retention)); err != nil {
					log.Printf("[OUTBOX-WARN] Cannot purge the delivered items: %v", err)
				} else if n > 0 {
					log.Printf("[OUTBOX] Purged %d delivered item(s) older than %s", n, o.retention)
				}
			}
			o.purgeUndelivered()
		}

		// Run immediately at startup
		pass()

		for {
			select {
			case <-o.stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				pass()
			case <-o.wakeCh:
				pass()
			}
		}
	}()
}

// purgeUndelivered deletes the items that were refused, failed or could not be sent,
// once their retention period since the last attempt has passed. A legal notice that
// still raises an alert (no operator acknowledged it or sent it again) is kept: it is
// the operator's to-do list, and "send again" needs its text.
func (o *OutboxManager) purgeUndelivered() {
	if o.undeliveredKeep <= 0 {
		return
	}
	before := time.Now().Add(-o.undeliveredKeep)
	var keep []string
	pending, err := o.store.undeliveredMandatory()
	if err != nil {
		log.Printf("[OUTBOX-WARN] Cannot purge the undelivered items: %v", err)
		return
	}
	for _, it := range pending {
		if !finalUndelivered(it.Status) || !lastActivity(it).Before(before) {
			continue
		}
		handled, err := o.noticeHandled(it.ID)
		if err != nil {
			log.Printf("[OUTBOX-WARN] Cannot purge the undelivered items: %v", err)
			return
		}
		if !handled {
			keep = append(keep, it.ID)
		}
	}
	if n, err := o.store.purgeUndelivered(before, keep); err != nil {
		log.Printf("[OUTBOX-WARN] Cannot purge the undelivered items: %v", err)
	} else if n > 0 {
		log.Printf("[OUTBOX] Purged %d refused, failed or unsendable item(s) older than %s", n, o.undeliveredKeep)
	}
}

// Stop stops the background worker. A delivery in progress is cancelled, and the
// wait for the worker is bounded. It can be called more than once.
func (o *OutboxManager) Stop() {
	o.stopOnce.Do(func() {
		close(o.stopCh)
		if o.cancel != nil {
			o.cancel()
		}
	})
	done := make(chan struct{})
	go func() {
		o.workerWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(o.stopTimeout):
		log.Printf("[OUTBOX-WARN] The delivery worker did not stop within %s; shutting down anyway", o.stopTimeout)
	}
}

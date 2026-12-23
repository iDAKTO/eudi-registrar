// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

var (
	// ErrSMTPDisabled is returned by Send when the SMTP gateway is disabled:
	// nothing was sent. The outbox keeps such a message pending; it never
	// reports it as sent.
	ErrSMTPDisabled = errors.New("the SMTP gateway is disabled: message not sent")
	// ErrNoRecipient is returned by Send when the message has no valid recipient.
	ErrNoRecipient = errors.New("no valid recipient")
	// ErrRefused is matched (errors.Is) by the error of Send when the mail server
	// refused the message permanently (a 5xx answer to a recipient or to the
	// content): a retry cannot help. A temporary refusal (4xx), a failed connection
	// or a timeout does not match it: the message is retried.
	ErrRefused = errors.New("refused permanently by the mail server")
	// ErrMailConfiguration is matched (errors.Is) by the error of Send when the mail
	// server answered the greeting, the authentication or MAIL FROM with a permanent
	// (5xx) refusal: the fault is in the mail configuration (credentials, sender
	// address, access rights of this registrar), not in the message. The message is
	// still retried, since it may be delivered once the configuration is corrected;
	// the outbox logs the fault as an error and the overdue alert shows it at once.
	ErrMailConfiguration = errors.New("the mail server refused the configuration")
)

// configFaultError is a permanent refusal of the greeting, of the authentication
// or of MAIL FROM.
type configFaultError struct{ err error }

func (e *configFaultError) Error() string        { return e.err.Error() }
func (e *configFaultError) Unwrap() error        { return e.err }
func (e *configFaultError) Is(target error) bool { return target == ErrMailConfiguration }

// configReply marks err as a configuration fault if it is a 5xx reply of the server.
func configReply(err error) error {
	var tpe *textproto.Error
	if errors.As(err, &tpe) && tpe.Code >= 500 {
		return &configFaultError{err: err}
	}
	return err
}

// refusedError is a permanent refusal by the mail server.
type refusedError struct{ err error }

func (e *refusedError) Error() string        { return e.err.Error() }
func (e *refusedError) Unwrap() error        { return e.err }
func (e *refusedError) Is(target error) bool { return target == ErrRefused }

// permanentReply marks err as a permanent refusal if it is a 5xx reply of the
// server.
func permanentReply(err error) error {
	var tpe *textproto.Error
	if errors.As(err, &tpe) && tpe.Code >= 500 {
		return &refusedError{err: err}
	}
	return err
}

// stepTimeout bounds one step of the dialogue (a command and its reply).
const stepTimeout = 30 * time.Second

// maxExchangeBytes is the number of bytes the registrar reads from the mail server
// in one exchange, before and after STARTTLS together (the TLS handshake, with its
// certificate chain, included). A mail dialogue needs a few kilobytes: the limit
// stops a server, or anyone on the path before STARTTLS, that sends an endless
// reply, which net/textproto would otherwise keep in memory.
const maxExchangeBytes = 128 << 10

// errReplyTooLarge ends an attempt whose replies exceed the byte budget. It is a
// temporary error: the message is retried like after any other transport fault.
var errReplyTooLarge = errors.New("the mail server sent more data than a mail dialogue needs; the attempt was cut")

// budgetConn is a connection that fails once more than a fixed number of bytes
// have been read from it.
type budgetConn struct {
	net.Conn
	left int64
}

func (c *budgetConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errReplyTooLarge
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// maxStoredError is the size of the error text kept in the outbox row and shown to
// the operator.
const maxStoredError = 300

// storedError returns the text of err as it is stored: printable characters only
// (a server reply can carry anything), cut to maxStoredError bytes.
func storedError(err error) string {
	if err == nil {
		return ""
	}
	var b strings.Builder
	for _, r := range err.Error() {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxStoredError-3 {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SMTPNotifier implements Notifier sending emails via SMTP or Mailpit, with an outbox queue.
type SMTPNotifier struct {
	cfg           config.SMTPConfig
	from          string
	orgName       string
	publicBaseURL string
	outbox        *OutboxManager
	lang          string // e-mail language
	heloName      string // name given in the greeting (EHLO)

	// production is true when the notices carry no demonstrator wording
	// (cfg.ProductionWording).
	production  bool
	sendTimeout time.Duration // whole exchange with the mail server
	stepTimeout time.Duration // one step of the dialogue
}

// newSMTPNotifier builds the notifier without outbox.
func newSMTPNotifier(cfg config.SMTPConfig) *SMTPNotifier {
	from := cfg.From
	if from == "" {
		from = "no-reply@example.org"
	}
	orgName := cfg.OrgName
	if orgName == "" {
		orgName = config.DefaultNoticeOrgName
	}

	return &SMTPNotifier{
		cfg:         cfg,
		from:        from,
		orgName:     orgName,
		lang:        i18n.Source,
		production:  cfg.ProductionWording,
		sendTimeout: sendTimeout,
		stepTimeout: stepTimeout,
	}
}

// outboxPollInterval is the delay between two passes of the outbox worker.
const outboxPollInterval = 10 * time.Second

// NewSMTPNotifier creates a new SMTPNotifier. With a non-empty outboxDir the
// queue is kept as files in that directory (file storage). The delivery worker
// does not run until Start: configure the notifier first (public URL, language,
// audit log).
func NewSMTPNotifier(cfg config.SMTPConfig, outboxDir string, onSuccess OutboxSuccessCallback) *SMTPNotifier {
	notifier := newSMTPNotifier(cfg)

	if outboxDir != "" {
		ob, err := NewOutboxManager(outboxDir, notifier, onSuccess)
		if err != nil {
			log.Printf("[NOTIFY-WARN] Could not initialize outbox manager in %s: %v", outboxDir, err)
		} else {
			notifier.attach(ob)
		}
	}

	return notifier
}

// NewSMTPNotifierWithRepository creates a notifier whose queue is stored in the
// database through repo (PostgreSQL storage): mandatory notices survive a restart,
// are retried and keep a recorded status. The delivery worker does not run until
// Start.
func NewSMTPNotifierWithRepository(cfg config.SMTPConfig, repo OutboxRepository, onSuccess OutboxSuccessCallback) *SMTPNotifier {
	notifier := newSMTPNotifier(cfg)
	ob := NewRepositoryOutboxManager(repo, notifier, onSuccess)
	ob.SetAuditLog(repo)
	notifier.attach(ob)
	return notifier
}

// attach sets the outbox manager of the notifier.
func (s *SMTPNotifier) attach(ob *OutboxManager) {
	ob.sendTimeout = s.sendTimeout
	if s.cfg.OutboxRetentionDays > 0 {
		ob.SetRetention(time.Duration(s.cfg.OutboxRetentionDays) * 24 * time.Hour)
	}
	if s.cfg.OutboxUndeliveredRetentionDays > 0 {
		ob.SetUndeliveredRetention(time.Duration(s.cfg.OutboxUndeliveredRetentionDays) * 24 * time.Hour)
	}
	s.outbox = ob
}

// Start starts the delivery worker. Call it once the notifier is configured and
// the configuration validated: the first pass delivers what is already queued and
// repairs the dates of the sent notices.
func (s *SMTPNotifier) Start() {
	if s.outbox != nil {
		s.outbox.StartWorker(context.Background(), outboxPollInterval)
	}
}

// SetAuditLog sets the audit log in which the legal notices are recorded when they
// are accepted or finally refused (see OutboxManager.SetAuditLog). With database
// storage the notifier already writes through its repository.
func (s *SMTPNotifier) SetAuditLog(a AuditLog) {
	if s.outbox != nil {
		s.outbox.SetAuditLog(a)
	}
}

// Disabled reports whether the SMTP gateway is disabled: nothing can be sent.
func (s *SMTPNotifier) Disabled() bool { return !s.cfg.Enabled }

// SetQueueSource sets the queue whose messages the file outbox takes over (see
// OutboxManager.SetQueueSource): the account invitations that the repository holds.
func (s *SMTPNotifier) SetQueueSource(q QueueSource) {
	if s.outbox != nil {
		s.outbox.SetQueueSource(q)
	}
}

// Close stops the background delivery worker, after the delivery in progress.
func (s *SMTPNotifier) Close() {
	if s.outbox != nil {
		s.outbox.Stop()
	}
}

// SetPublicBaseURL sets the base public URL used in notification links.
func (s *SMTPNotifier) SetPublicBaseURL(baseURL string) {
	s.publicBaseURL = strings.TrimRight(baseURL, "/")
	s.heloName = greetingName(s.cfg.HeloName, s.publicBaseURL)
}

// greetingName returns the name the registrar gives in the greeting (EHLO): the
// configured one, else the host of the public URL, else "localhost" (a URL with no
// usable host). An IP address is given as an address literal.
func greetingName(configured, publicBaseURL string) string {
	name := strings.TrimSpace(configured)
	if name == "" {
		if u, err := url.Parse(publicBaseURL); err == nil {
			name = u.Hostname()
		}
	}
	name = sanitizeHeader(name)
	if name == "" || strings.ContainsAny(name, " \t") {
		return "localhost"
	}
	if ip := net.ParseIP(name); ip != nil {
		if ip.To4() != nil {
			return "[" + name + "]"
		}
		return "[IPv6:" + name + "]"
	}
	return name
}

// SetLanguage sets the e-mail language (en, fr or el; English if the
// language is not supported), from REGISTRAR_NOTIFICATION_LANG.
func (s *SMTPNotifier) SetLanguage(lang string) {
	if !i18n.Supported(lang) {
		lang = i18n.Source
	}
	s.lang = lang
}

// legalItems builds the mandatory Article 9(5) notices of a status change: one
// message per legal recipient, so that each has its own delivery state and that
// no recipient sees the address of another.
//   - the organisation: one message per contact address (the organisation is
//     notified as soon as one of them is accepted);
//   - the provider of access certificates (WRPAC) and the provider of registration
//     certificates (WRPRC): one message each.
//
// A recipient without address still gets its message, with no recipient: it is
// recorded NOT_SENT and the overdue alert shows it, instead of being skipped.
func legalItems(b brand, from, wrpacProvider, wrprcProvider string, params LegalStatusChangeParams) []*OutboxItem {
	var items []*OutboxItem
	add := func(category string, msg EmailMessage) {
		items = append(items, &OutboxItem{
			Category:      category,
			IsMandatory:   true,
			WRPIdentifier: params.WRP.Identifier,
			HistoryIndex:  params.HistoryIndex,
			Message:       msg,
		})
		item := items[len(items)-1]
		item.Message.Category = category
		item.Message.IsMandatory = true
	}

	decisionDate := time.Now()
	orgContacts := params.WRPRecipients
	if len(orgContacts) == 0 {
		add(CategoryLegalWRP, buildWRPStatusEmail(b, from, params.WRP, params.PrevStatus, params.NewStatus, params.Origin, params.Reason, params.Appeals, params.RevokedCerts, nil))
	}
	for _, contact := range orgContacts {
		add(CategoryLegalWRP, buildWRPStatusEmail(b, from, params.WRP, params.PrevStatus, params.NewStatus, params.Origin, params.Reason, params.Appeals, params.RevokedCerts, []string{contact}))
	}
	if params.NewStatus == model.WRPStatusRegistered {
		// The lifting of a suspension is notified to the organisation only: there is
		// nothing for the providers to revoke.
		return items
	}
	for _, p := range []struct{ category, addr string }{
		{CategoryLegalWRPACProvider, wrpacProvider},
		{CategoryLegalWRPRCProvider, wrprcProvider},
	} {
		// The recipients are the configured addresses; the production configuration
		// check guarantees that they are real ones. An empty one is not addressed.
		var to []string
		if addr := strings.TrimSpace(p.addr); addr != "" {
			to = []string{addr}
		}
		add(p.category, buildProviderRevocationEmail(b, from, params.WRP.Identifier, string(params.NewStatus), decisionDate, params.WRPACSerials, params.WRPRCIDs, to))
	}
	return items
}

// LegalNotices builds the notices of a status change with the configuration of the
// notifier (one per legal recipient, see legalItems). It queues nothing.
func (s *SMTPNotifier) LegalNotices(params LegalStatusChangeParams) []*OutboxItem {
	return legalItems(s.brand(), s.from, s.cfg.WRPACProviderEmail, s.cfg.WRPRCProviderEmail, params)
}

// QueueWRPStatusChange queues the mandatory notices of a status change through
// tx, the repository of the transaction that saves the change: they are queued if
// and only if it commits (with file storage they are saved at once). It sends
// nothing and never waits for a mail server; call WakeOutbox after the commit so
// that the worker delivers them without waiting for its next tick.
func (s *SMTPNotifier) QueueWRPStatusChange(ctx context.Context, tx OutboxRepository, params LegalStatusChangeParams) error {
	if s.outbox == nil {
		return errors.New("the notices cannot be queued: there is no outbox")
	}
	if err := s.outbox.EnqueueIn(ctx, tx, s.LegalNotices(params)...); err != nil {
		log.Printf("[NOTIFY-ERROR] Failed to queue the Article 9(5) notices: %v", err)
		return fmt.Errorf("queuing the Article 9(5) notices: %w", err)
	}
	return nil
}

// ProvidersNotified reports whether every provider notice of the status change that
// item belongs to has been delivered (item itself having just been delivered). The
// notification date of the providers is recorded only then.
func (s *SMTPNotifier) ProvidersNotified(item *OutboxItem) (bool, error) {
	if s.outbox == nil {
		return true, nil
	}
	undelivered, err := s.outbox.store.undeliveredMandatory()
	if err != nil {
		return false, err
	}
	for _, it := range undelivered {
		if it.ID != item.ID && it.WRPIdentifier == item.WRPIdentifier && it.HistoryIndex == item.HistoryIndex &&
			(it.Category == CategoryLegalWRPACProvider || it.Category == CategoryLegalWRPRCProvider) {
			// A notice that an operator sent again was replaced by a new one, which is
			// in the list while it is not delivered: the old row no longer counts.
			if again, err := s.outbox.noticeSentAgain(it.ID); err != nil {
				return false, err
			} else if again {
				continue
			}
			return false, nil
		}
	}
	return true, nil
}

// WakeOutbox makes the delivery worker look at the queue now. It never blocks.
func (s *SMTPNotifier) WakeOutbox() {
	if s.outbox != nil {
		s.outbox.Wake()
	}
}

// ResendNotice queues, through tx, a copy of the undelivered legal notice id
// addressed to the current recipients, and returns the notice and the new
// messages. The text of the notice is kept as it was written (the decision, its
// date and its grounds are those of the day of the decision): only the recipients
// change. A notice to the organisation goes to orgContacts (one message per
// address, like the first time); a notice to a provider goes to the address
// configured for that provider. Only a notice that reached a final state (refused,
// without a valid recipient, failed) is sent again: a pending one is still being
// retried, and a second copy would reach the recipient twice. A recipient without
// a valid address is an error, and nothing is queued.
func (s *SMTPNotifier) ResendNotice(ctx context.Context, tx OutboxRepository, id string, orgContacts []string) (*OutboxItem, []*OutboxItem, []string, error) {
	if s.outbox == nil {
		return nil, nil, nil, errors.New("the notice cannot be queued: there is no outbox")
	}
	old, err := s.outbox.Undelivered(id)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("reading the notice: %w", err)
	}
	if old == nil {
		return nil, nil, nil, ErrNoticeNotFound
	}
	if old.Status == OutboxPending {
		return old, nil, nil, ErrNoticePending
	}
	var recipients []string
	switch old.Category {
	case CategoryLegalWRP:
		recipients = orgContacts
	case CategoryLegalWRPACProvider:
		recipients = []string{s.cfg.WRPACProviderEmail}
	case CategoryLegalWRPRCProvider:
		recipients = []string{s.cfg.WRPRCProviderEmail}
	default:
		return old, nil, nil, ErrNoticeNotFound
	}
	// The valid addresses get the notice; the invalid ones are reported (never silently
	// dropped) so that the operator sees which contact still has to be corrected.
	var valid, skipped []string
	for _, addr := range recipients {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		ascii, err := model.NormalizeMailbox(addr)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", sanitizeHeader(addr), err))
			continue
		}
		if !slices.Contains(valid, ascii) {
			valid = append(valid, ascii)
		}
	}
	if len(valid) == 0 {
		if len(skipped) > 0 {
			return old, nil, skipped, fmt.Errorf("%w: %s", ErrNoRecipient, strings.Join(skipped, "; "))
		}
		return old, nil, nil, ErrNoRecipient
	}
	var items []*OutboxItem
	for _, addr := range valid {
		msg := old.Message
		msg.To = []string{addr}
		msg.Headers = nil
		items = append(items, &OutboxItem{
			Category:      old.Category,
			IsMandatory:   true,
			WRPIdentifier: old.WRPIdentifier,
			HistoryIndex:  old.HistoryIndex,
			Message:       msg,
		})
	}
	if err := s.outbox.EnqueueIn(ctx, tx, items...); err != nil {
		return old, nil, skipped, fmt.Errorf("queuing the notice again: %w", err)
	}
	return old, items, skipped, nil
}

var (
	// ErrNoticeNotFound is returned by ResendNotice when no undelivered legal notice has the identifier.
	ErrNoticeNotFound = errors.New("no undelivered legal notice with this identifier")
	// ErrNoticePending is returned by ResendNotice for a notice that is still being retried.
	ErrNoticePending = errors.New("the notice is still being retried")
)

// queue saves a message in the outbox, as a message that is not mandatory, and
// wakes the worker. It never sends and never waits for a mail server.
func (s *SMTPNotifier) queue(ctx context.Context, category string, msg EmailMessage) error {
	if s.outbox == nil {
		return errors.New("the message cannot be queued: there is no outbox")
	}
	msg.Category = category
	msg.IsMandatory = false
	if err := s.outbox.Enqueue(ctx, &OutboxItem{Category: category, Message: msg}); err != nil {
		return fmt.Errorf("queuing the %s message: %w", category, err)
	}
	s.outbox.Wake()
	return nil
}

// RequestStatusMessage builds the message about the progress of a registration
// request. It queues nothing.
func (s *SMTPNotifier) RequestStatusMessage(req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment, recipient string) (EmailMessage, error) {
	msg, err := buildRequestStatusEmail(s.brand(), s.from, req, prevStatus, newStatus, comment, recipient, s.publicBaseURL)
	if err != nil {
		return EmailMessage{}, fmt.Errorf("creating the request status e-mail: %w", err)
	}
	return msg, nil
}

// CertificatesReadyMessage builds the message that tells a declarant the
// certificates are available. It queues nothing.
func (s *SMTPNotifier) CertificatesReadyMessage(wrp *model.WRP, recipient string) (EmailMessage, error) {
	msg, err := buildCertificatesReadyEmail(s.brand(), s.from, wrp, recipient, s.publicBaseURL)
	if err != nil {
		return EmailMessage{}, fmt.Errorf("creating the certificates-ready e-mail: %w", err)
	}
	return msg, nil
}

// KeyDownloadedMessage builds the security message sent after a private key was
// downloaded. It queues nothing.
func (s *SMTPNotifier) KeyDownloadedMessage(wrp *model.WRP, format, recipient string) EmailMessage {
	return buildKeyDownloadedEmail(s.brand(), s.from, wrp, format, recipient)
}

// NotifyRequestStatus queues the message about the progress of a registration
// request. The request never waits for a mail server.
func (s *SMTPNotifier) NotifyRequestStatus(ctx context.Context, req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment string, recipient string) error {
	if recipient == "" {
		return nil
	}
	msg, err := s.RequestStatusMessage(req, prevStatus, newStatus, comment, recipient)
	if err != nil {
		return err
	}
	return s.queue(ctx, CategoryRequestStatus, msg)
}

// NotifyCertificatesReady queues the message that tells a declarant the
// certificates are available.
func (s *SMTPNotifier) NotifyCertificatesReady(ctx context.Context, wrp *model.WRP, recipient string) error {
	if recipient == "" {
		return nil
	}
	msg, err := s.CertificatesReadyMessage(wrp, recipient)
	if err != nil {
		return err
	}
	return s.queue(ctx, CategoryCertificatesReady, msg)
}

// NotifyKeyDownloaded queues the security message sent after a private key was downloaded.
func (s *SMTPNotifier) NotifyKeyDownloaded(ctx context.Context, wrp *model.WRP, format string, recipient string) error {
	if recipient == "" {
		return nil
	}
	return s.queue(ctx, CategoryKeyDownloaded, s.KeyDownloadedMessage(wrp, format, recipient))
}

// GetOverdueAlerts returns the legal notices that need an operator (see
// OutboxManager.GetOverdueLegalAlerts).
func (s *SMTPNotifier) GetOverdueAlerts(threshold time.Duration) ([]*OutboxItem, error) {
	if s.outbox != nil {
		return s.outbox.GetOverdueLegalAlerts(threshold)
	}
	return nil, nil
}

// UndeliveredNotice returns the undelivered legal notice with the identifier, or nil.
func (s *SMTPNotifier) UndeliveredNotice(id string) (*OutboxItem, error) {
	if s.outbox == nil {
		return nil, nil
	}
	return s.outbox.Undelivered(id)
}

// ProcessOutbox flushes pending outbox items.
func (s *SMTPNotifier) ProcessOutbox(ctx context.Context) error {
	if s.outbox != nil {
		return s.outbox.ProcessOutbox(ctx)
	}
	return nil
}

// brand returns the wording of the notices of this deployment.
func (s *SMTPNotifier) brand() brand {
	return brand{lang: s.lang, orgName: s.orgName, production: s.production}
}

// base64Lines encodes b in base64 and wraps it at 76 characters per line (RFC 2045).
func base64Lines(b []byte) string {
	enc := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(enc) > 76 {
		out.WriteString(enc[:76])
		out.WriteString("\r\n")
		enc = enc[76:]
	}
	out.WriteString(enc)
	return out.String()
}

// MessageID returns the Message-ID the message is sent with: for a queued message
// (OutboxID set) it is derived from the identifier of the queue entry, so that it
// is the same on every attempt and a notice sent twice can be recognised as one;
// otherwise it is random. The domain is that of the sender address.
func (s *SMTPNotifier) MessageID(msg EmailMessage) string {
	if id := idLocalPart(msg.OutboxID); id != "" {
		return "<" + id + "@" + senderDomain(s.from) + ">"
	}
	return newMessageID(s.from)
}

// idLocalPart keeps the characters of an identifier that are safe in the local
// part of a Message-ID.
func idLocalPart(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return -1
	}, id)
}

// senderDomain returns the domain of an address, or "localhost".
func senderDomain(from string) string {
	if at := strings.LastIndex(from, "@"); at >= 0 && at < len(from)-1 {
		return from[at+1:]
	}
	return "localhost"
}

// newMessageID returns a random Message-ID in the domain of the sender address.
func newMessageID(from string) string {
	domain := senderDomain(from)
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("<%d@%s>", time.Now().UnixNano(), domain)
	}
	return fmt.Sprintf("<%s@%s>", hex.EncodeToString(b[:]), domain)
}

// formatFrom returns the From header value: the display name quoted or encoded as
// the standard requires, then the bare address.
func formatFrom(name, address string) string {
	return (&mail.Address{Name: sanitizeHeader(name), Address: address}).String()
}

// rawMessage builds the MIME message (RFC 2046 multipart/alternative with a text
// and an HTML part, or a single text part when the message has no HTML body; base64
// parts wrapped at 76 characters, CRLF line ends).
func (s *SMTPNotifier) rawMessage(msg EmailMessage) []byte {
	var boundaryBytes [12]byte
	boundary := fmt.Sprintf("boundary-%d", time.Now().UnixNano())
	if _, err := rand.Read(boundaryBytes[:]); err == nil {
		boundary = "boundary-" + hex.EncodeToString(boundaryBytes[:])
	}

	type part struct{ contentType, body string }
	parts := []part{{"text/plain", msg.TextBody}}
	if msg.HTMLBody != "" {
		// No empty HTML part: mail clients prefer it to the text part.
		parts = append(parts, part{"text/html", msg.HTMLBody})
	}
	multipart := len(parts) > 1

	// The headers have a fixed order.
	headers := [][2]string{
		{"From", formatFrom(s.orgName, s.from)},
		{"To", sanitizeHeader(strings.Join(msg.To, ", "))},
		{"Subject", encodeSubject(msg.Subject)},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", s.MessageID(msg)},
		{"MIME-Version", "1.0"},
	}
	if multipart {
		headers = append(headers, [2]string{"Content-Type", fmt.Sprintf("multipart/alternative; boundary=%s", boundary)})
	} else {
		headers = append(headers,
			[2]string{"Content-Type", "text/plain; charset=UTF-8"},
			[2]string{"Content-Transfer-Encoding", "base64"})
	}
	if msg.IsMandatory {
		headers = append(headers, [2]string{"X-EUDI-Legal-Notice", "Article-9-5"}, [2]string{"X-Priority", "1"})
	}

	var raw strings.Builder
	for _, h := range headers {
		raw.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	raw.WriteString("\r\n")
	if !multipart {
		raw.WriteString(base64Lines([]byte(parts[0].body)))
		raw.WriteString("\r\n")
		return []byte(raw.String())
	}
	for _, p := range parts {
		raw.WriteString("--" + boundary + "\r\n")
		raw.WriteString("Content-Type: " + p.contentType + "; charset=UTF-8\r\n")
		raw.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		raw.WriteString(base64Lines([]byte(p.body)))
		raw.WriteString("\r\n\r\n")
	}
	raw.WriteString("--" + boundary + "--\r\n")
	return []byte(raw.String())
}

// validRecipients returns the valid recipients of a message, and the reasons the
// others were dropped (so that a refusal is visible to operators, never silent).
func validRecipients(to []string) (valid, reasons []string) {
	for _, rcpt := range to {
		ascii, err := model.NormalizeMailbox(rcpt)
		if err != nil {
			reason := fmt.Sprintf("%q: %v", sanitizeHeader(rcpt), err)
			log.Printf("[NOTIFY-ERROR] Recipient refused: %s", reason)
			reasons = append(reasons, reason)
			continue
		}
		valid = append(valid, ascii)
	}
	return valid, reasons
}

func isASCII(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}

// Send dispatches an EmailMessage via SMTP. The whole exchange is bounded (sendTimeout,
// and stepTimeout for each step), and cancelling ctx aborts it: a server that
// accepts the connection and stays silent cannot block the caller for ever.
//
// A mandatory message is sent only if every one of its recipients is accepted;
// otherwise nothing is sent and the error says why. The error matches ErrRefused
// when the refusal is permanent (5xx), and not when it may pass (4xx, no
// connection, timeout).
func (s *SMTPNotifier) Send(ctx context.Context, msg EmailMessage) (err error) {
	// Every recipient is one bare address: nothing else can end up in a header
	// or in an SMTP command.
	recipients, reasons := validRecipients(msg.To)
	if len(recipients) == 0 {
		if len(reasons) > 0 {
			return fmt.Errorf("%w: %s", ErrNoRecipient, strings.Join(reasons, "; "))
		}
		return ErrNoRecipient
	}
	if msg.IsMandatory && len(reasons) > 0 {
		// A legal recipient whose address is invalid is not notified: the notice
		// is not sent to the others as if it were complete.
		return fmt.Errorf("%w: %s", ErrNoRecipient, strings.Join(reasons, "; "))
	}
	msg.To = recipients
	if err := config.ValidateMailbox(s.from); err != nil {
		return fmt.Errorf("sender address %q: %w", sanitizeHeader(s.from), err)
	}

	if !s.cfg.Enabled {
		return ErrSMTPDisabled
	}

	if s.cfg.User != "" && s.cfg.Pass == "" {
		// A user name without a password would skip the authentication silently.
		return fmt.Errorf("%w: a user name is set without a password", &configFaultError{err: errors.New("SMTP credentials incomplete")})
	}

	host := s.cfg.Host
	if host == "" {
		host = "localhost" // no relay named: development with a local mail catcher
	}
	port := s.cfg.Port
	if port == 0 {
		port = 1025 // Mailpit default
	}

	addr := net.JoinHostPort(host, fmt.Sprint(port))
	bodyBytes := s.rawMessage(msg)

	total, step := s.sendTimeout, s.stepTimeout
	if total <= 0 {
		total = sendTimeout
	}
	if step <= 0 {
		step = stepTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	deadline, _ := ctx.Deadline()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("smtp exchange with %s interrupted (%v): %w", addr, ctx.Err(), err)
		}
	}()

	// Connect to SMTP server with timeout
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		log.Printf("[NOTIFY-ERROR] Failed to connect to SMTP %s: %v", addr, err)
		return fmt.Errorf("connecting to smtp server %s: %w", addr, err)
	}
	// Closing the connection aborts a blocked read or write when ctx ends.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Every step has its own deadline, never later than the end of the exchange.
	renew := func() {
		next := time.Now().Add(step)
		if next.After(deadline) {
			next = deadline
		}
		_ = conn.SetDeadline(next)
	}
	renew()

	client, err := smtp.NewClient(&budgetConn{Conn: conn, left: maxExchangeBytes}, host)
	if err != nil {
		_ = conn.Close()
		log.Printf("[NOTIFY-ERROR] Failed to create SMTP client: %v", err)
		return fmt.Errorf("creating smtp client (greeting of %s): %w", addr, configReply(err))
	}
	defer client.Close()

	// The greeting names this registrar by the host of its public URL (or the
	// configured name), not by "localhost", which many servers refuse.
	helo := s.heloName
	if helo == "" {
		helo = greetingName(s.cfg.HeloName, s.publicBaseURL)
	}
	renew()
	if err = client.Hello(helo); err != nil {
		log.Printf("[NOTIFY-ERROR] SMTP greeting (EHLO %s) refused: %v", helo, err)
		return fmt.Errorf("smtp EHLO %s to %s: %w", helo, addr, configReply(err))
	}

	// TLS is mandatory, except towards a local server (Mailpit in development).
	renew()
	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsConfig := &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
		renew()
		if err = client.StartTLS(tlsConfig); err != nil {
			log.Printf("[NOTIFY-ERROR] STARTTLS failed: %v", err)
			return fmt.Errorf("smtp STARTTLS with %s: %w", addr, err)
		}
	} else if !plaintextAllowed(host) {
		log.Printf("[NOTIFY-ERROR] SMTP server %s does not offer STARTTLS; refusing to send in clear", addr)
		return fmt.Errorf("smtp server %s does not offer STARTTLS", addr)
	}

	// Authenticate if credentials provided
	if s.cfg.User != "" {
		auth := smtp.PlainAuth("", s.cfg.User, s.cfg.Pass, host)
		renew()
		if err = client.Auth(auth); err != nil {
			log.Printf("[NOTIFY-ERROR] SMTP auth failed: %v", err)
			return fmt.Errorf("authenticating to smtp server %s: %w", addr, configReply(err))
		}
	}

	renew()
	if err = client.Mail(s.from); err != nil {
		log.Printf("[NOTIFY-ERROR] SMTP MAIL FROM failed: %v", err)
		return fmt.Errorf("smtp MAIL FROM %s: %w", s.from, configReply(err))
	}

	accepted := 0
	var refusals []error
	permanent := true
	for _, recipient := range msg.To {
		renew()
		if err = client.Rcpt(recipient); err != nil {
			log.Printf("[NOTIFY-ERROR] SMTP RCPT TO %s refused: %v", recipient, err)
			err = permanentReply(err)
			if !errors.Is(err, ErrRefused) {
				permanent = false
			}
			refusals = append(refusals, err)
			continue
		}
		accepted++
	}
	if accepted == 0 || (msg.IsMandatory && len(refusals) > 0) {
		// Nothing is sent: a mandatory notice is complete only if every legal
		// recipient accepts it, and a retry then does not send it twice to the others.
		renew()
		_ = client.Reset()
		cause := errors.Join(refusals...)
		if permanent {
			cause = &refusedError{err: cause}
		}
		return fmt.Errorf("smtp RCPT TO: %d of %d recipients refused: %w", len(refusals), len(msg.To), cause)
	}

	renew()
	w, err := client.Data()
	if err != nil {
		log.Printf("[NOTIFY-ERROR] SMTP DATA command failed: %v", err)
		return fmt.Errorf("smtp DATA command: %w", permanentReply(err))
	}

	renew()
	if _, err = w.Write(bodyBytes); err != nil {
		_ = w.Close()
		log.Printf("[NOTIFY-ERROR] Failed writing email body: %v", err)
		return fmt.Errorf("writing email body: %w", err)
	}

	renew()
	if err = w.Close(); err != nil {
		log.Printf("[NOTIFY-ERROR] Failed closing SMTP data writer: %v", err)
		return fmt.Errorf("closing smtp writer: %w", permanentReply(err))
	}

	renew()
	_ = client.Quit()
	return nil
}

// plaintextAllowed reports whether the connection may stay unencrypted: only
// towards a local server (host "localhost" or a loopback address), for
// development with Mailpit. The host is compared exactly after parsing.
func plaintextAllowed(host string) bool {
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sanitizeHeader removes CR, LF and other control characters from a value put in a header.
func sanitizeHeader(v string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, v)
}

// encodeWord removes control characters and, if the value is not plain
// printable ASCII, encodes it as an RFC 2047 Base64 word (UTF-8).
func encodeWord(v string) string {
	v = sanitizeHeader(v)
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return mime.BEncoding.Encode("UTF-8", v)
		}
	}
	return v
}

// encodeSubject cleans the subject (no control characters, so no header injection)
// and encodes it as RFC 2047 if it is not plain printable ASCII.
func encodeSubject(subject string) string {
	return encodeWord(subject)
}

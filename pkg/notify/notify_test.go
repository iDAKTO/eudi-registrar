// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// disclaimer returns the expected "demonstrator" banner for each e-mail
// language; in French it must be the original text.
func disclaimer(t *testing.T, lang string) string {
	t.Helper()
	d := i18n.T(lang, "notify.demo_tag")
	if lang == i18n.FR && d != "Démonstrateur — service non officiel" {
		t.Fatalf("French banner changed: %q", d)
	}
	return d
}

func TestArticle9_5_NoStateUsurpationAndContentSplit(t *testing.T) {
	for _, lang := range i18n.Codes() {
		t.Run(lang, func(t *testing.T) { testArticle95(t, lang) })
	}
}

func testArticle95(t *testing.T, lang string) {
	mock := newRecorder()
	mock.SetLanguage(lang)
	ctx := context.Background()

	wrp := &model.WRP{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
		Status:     model.WRPStatusRegistered,
		Contact: &model.ElectronicAddress{
			Email: "contact@acme-bank.example",
		},
	}

	recipients := []string{"contact@acme-bank.example"}
	origin := "Own initiative (market surveillance)"
	reason := "Serious breach of compliance in the processing of personal data"
	appealText := "Pursuant to Article 4(3)(f) of Implementing Regulation (EU) 2025/848, any decision may be subject to administrative or judicial appeal before the competent authority."
	revokedCerts := []string{"WRPAC no. 0123456789 (Active)", "WRPRC no. 9876543210 (Active)"}
	wrpacSerials := []string{"0123456789"}
	wrprcIDs := []string{"9876543210"}

	params := LegalStatusChangeParams{
		WRP:           wrp,
		PrevStatus:    model.WRPStatusRegistered,
		NewStatus:     model.WRPStatusSuspended,
		Origin:        origin,
		Reason:        reason,
		Appeals:       appealText,
		HistoryIndex:  0,
		RevokedCerts:  revokedCerts,
		WRPACSerials:  wrpacSerials,
		WRPRCIDs:      wrprcIDs,
		WRPRecipients: recipients,
	}

	err := mock.NotifyWRPStatusChange(ctx, params)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	messages := mock.GetMessages()
	// One message per legal recipient: the organisation (one contact), the provider of
	// access certificates and the provider of registration certificates.
	if len(messages) != 3 {
		t.Fatalf("expected exactly 3 messages (1 for the WRP, 1 per provider), got %d", len(messages))
	}
	for _, msg := range messages {
		if len(msg.To) != 1 {
			t.Errorf("each notice has one recipient, got %v", msg.To)
		}
	}

	forbiddenWords := []string{"république", "republique", "ministère", "ministere", "marianne"}

	for idx, msg := range messages {
		// 1. No state usurpation test
		combined := strings.ToLower(msg.Subject + " " + msg.TextBody + " " + msg.HTMLBody + " " + msg.From)
		for _, forbidden := range forbiddenWords {
			if strings.Contains(combined, forbidden) {
				t.Fatalf("Message %d contains forbidden state reference %q:\nSubject: %s\nBody: %s", idx, forbidden, msg.Subject, msg.TextBody)
			}
		}

		// [DEMO] prefix
		if !strings.HasPrefix(msg.Subject, "[DEMO]") {
			t.Errorf("Message %d subject should start with [DEMO], got: %s", idx, msg.Subject)
		}

		// Body disclaimer
		if !strings.Contains(msg.TextBody, disclaimer(t, lang)) {
			t.Errorf("Message %d text body missing %q", idx, disclaimer(t, lang))
		}
		if !strings.Contains(msg.HTMLBody, disclaimer(t, lang)) {
			t.Errorf("Message %d HTML body missing %q", idx, disclaimer(t, lang))
		}
	}

	// 2. Specific WRP email inspection
	wrpMsg := messages[0]
	if wrpMsg.Category != "legal_art9_5_wrp" {
		t.Errorf("expected category legal_art9_5_wrp, got %s", wrpMsg.Category)
	}
	if !strings.Contains(wrpMsg.TextBody, reason) {
		t.Errorf("WRP email must contain grounds/reason")
	}
	if !strings.Contains(wrpMsg.TextBody, appealText) {
		t.Errorf("WRP email must contain exact recours text")
	}
	if !strings.Contains(wrpMsg.TextBody, origin) {
		t.Errorf("WRP email must contain origin")
	}
	// Proportionality must NOT be in the email
	if strings.Contains(strings.ToLower(wrpMsg.TextBody), "proportionnalité") || strings.Contains(strings.ToLower(wrpMsg.HTMLBody), "proportionnalité") {
		t.Errorf("WRP email must NOT contain internal proportionality assessment")
	}

	// 3. Specific Provider email inspection
	provMsg := messages[1]
	if provMsg.Category != CategoryLegalWRPACProvider || messages[2].Category != CategoryLegalWRPRCProvider {
		t.Errorf("expected the categories %s and %s, got %s and %s", CategoryLegalWRPACProvider, CategoryLegalWRPRCProvider, provMsg.Category, messages[2].Category)
	}
	if !strings.Contains(provMsg.TextBody, wrp.Identifier) {
		t.Errorf("Provider email must contain WRP identifier")
	}
	if !strings.Contains(provMsg.TextBody, "0123456789") {
		t.Errorf("Provider email must contain WRPAC serial number")
	}
	if !strings.Contains(provMsg.TextBody, "9876543210") {
		t.Errorf("Provider email must contain WRPRC identifier")
	}
	// Neither reasons nor proportionality in provider email
	if strings.Contains(provMsg.TextBody, reason) {
		t.Errorf("Provider email must NOT contain detailed grounds/reason")
	}
	if strings.Contains(strings.ToLower(provMsg.TextBody), "proportionnalité") {
		t.Errorf("Provider email must NOT contain proportionality assessment")
	}
}

func TestComfortEmails_NoStateUsurpation(t *testing.T) {
	for _, lang := range i18n.Codes() {
		t.Run(lang, func(t *testing.T) { testComfortEmails(t, lang) })
	}
}

func testComfortEmails(t *testing.T, lang string) {
	mock := newRecorder()
	mock.SetLanguage(lang)
	ctx := context.Background()

	wrp := &model.WRP{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
	}

	_ = mock.NotifyCertificatesReady(ctx, wrp, "declarant@acme-bank.example")
	_ = mock.NotifyKeyDownloaded(ctx, wrp, "p12", "declarant@acme-bank.example")
	req := &model.RegistrationRequest{
		RequestID: "req-12345",
		Proposed:  *wrp,
	}
	_ = mock.NotifyRequestStatus(ctx, req, model.ReqStatusUnderReview, model.ReqStatusAccepted, "Request approved", "declarant@acme-bank.example")

	forbiddenWords := []string{"république", "republique", "ministère", "ministere", "marianne"}

	for _, msg := range mock.GetMessages() {
		combined := strings.ToLower(msg.Subject + " " + msg.TextBody + " " + msg.HTMLBody + " " + msg.From)
		for _, forbidden := range forbiddenWords {
			if strings.Contains(combined, forbidden) {
				t.Fatalf("Comfort email contains forbidden state reference %q:\nSubject: %s", forbidden, msg.Subject)
			}
		}
		if !strings.HasPrefix(msg.Subject, "[DEMO]") {
			t.Errorf("Comfort email subject should start with [DEMO], got: %s", msg.Subject)
		}
		if !strings.Contains(msg.TextBody, disclaimer(t, lang)) {
			t.Errorf("Comfort email text body missing disclaimer")
		}
	}
}

func TestOutbox_ReliabilityAndRecovery(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "outbox-test-*")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	mockSender := newRecorder()
	var notifiedWRPAt *time.Time
	var notifiedProvidersAt *time.Time

	onSuccess := func(ctx context.Context, item *OutboxItem) error {
		if item.Category == "legal_art9_5_wrp" {
			notifiedWRPAt = item.SentAt
		} else if item.Category == CategoryLegalWRPACProvider || item.Category == CategoryLegalWRPRCProvider {
			notifiedProvidersAt = item.SentAt
		}
		return nil
	}

	ob, err := NewOutboxManager(tempDir, mockSender, onSuccess)
	if err != nil {
		t.Fatalf("outbox manager: %v", err)
	}

	ctx := context.Background()
	wrp := &model.WRP{
		Identifier: "FR-SIREN-912345678",
		LegalName:  "Test WRP",
	}

	// 1. Simulate an SMTP outage
	mockSender.FailNextCall = true

	params := LegalStatusChangeParams{
		WRP:           wrp,
		PrevStatus:    model.WRPStatusRegistered,
		NewStatus:     model.WRPStatusSuspended,
		Origin:        "Supervision",
		Reason:        "Security defect",
		Appeals:       "Test appeal",
		HistoryIndex:  0,
		WRPRecipients: []string{"admin@test.example"},
	}

	mockSender.OutboxMgr = ob
	err = mockSender.NotifyWRPStatusChange(ctx, params)
	if err != nil {
		t.Logf("Expected send error during simulated outage: %v", err)
	}

	// Check that the items are in the outbox as PENDING
	items, err := ob.LoadAllItems()
	if err != nil {
		t.Fatalf("load items: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 queued items, got %d", len(items))
	}
	for _, it := range items {
		if it.Status != "PENDING" {
			t.Errorf("expected status PENDING during outage, got %s", it.Status)
		}
		if it.Attempts == 0 {
			t.Errorf("expected at least 1 attempt made")
		}
	}

	// Timestamps must be nil because sending did not succeed
	if notifiedWRPAt != nil || notifiedProvidersAt != nil {
		t.Fatalf("timestamps must remain nil while delivery has not succeeded!")
	}

	// 2. Simulate an alert after more than 20 hours
	// Force the item's CreatedAt to 21 hours ago
	items[0].CreatedAt = time.Now().Add(-21 * time.Hour)
	_ = ob.store.save(items[0])

	alerts, err := ob.GetOverdueLegalAlerts(20 * time.Hour)
	if err != nil {
		t.Fatalf("get alerts: %v", err)
	}
	if len(alerts) != 1 {
		t.Errorf("expected 1 overdue alert, got %d", len(alerts))
	}

	// 3. SMTP restored
	mockSender.FailNextCall = false
	// Force NextAttemptAt to now for an immediate retry
	for _, it := range items {
		it.NextAttemptAt = time.Now().Add(-1 * time.Second)
		_ = ob.store.save(it)
	}

	err = ob.ProcessOutbox(ctx)
	if err != nil {
		t.Fatalf("process outbox: %v", err)
	}

	// Check that both items moved to SENT
	itemsAfter, _ := ob.LoadAllItems()
	for _, it := range itemsAfter {
		if it.Status != "SENT" {
			t.Errorf("expected status SENT after recovery, got %s (err: %s)", it.Status, it.LastError)
		}
		if it.SentAt == nil {
			t.Errorf("expected SentAt to be populated")
		}
	}

	// Check that the timestamps were recorded after success
	if notifiedWRPAt == nil || notifiedProvidersAt == nil {
		t.Fatalf("expected notifiedWRPAt and notifiedProvidersAt to be populated after successful outbox flush!")
	}
}

func TestPublicBaseURL_Required_NoSilentFallback(t *testing.T) {
	req := &model.RegistrationRequest{
		RequestID: "req-test-url",
		Proposed: model.WRP{
			Identifier: "FR-SIREN-123456789",
			LegalName:  "Banque Test",
		},
	}
	wrp := &model.WRP{
		Identifier: "FR-SIREN-123456789",
		LegalName:  "Banque Test",
	}

	// 1. buildRequestStatusEmail without baseURL must fail
	_, err := buildRequestStatusEmail(brand{lang: i18n.Source, orgName: "Org"}, "from@test.example", req, model.ReqStatusUnderReview, model.ReqStatusAccepted, "ok", "user@test.example")
	if err == nil {
		t.Fatal("expected error when baseURL is missing in buildRequestStatusEmail, got nil")
	}
	if !strings.Contains(err.Error(), "publicBaseUrl is required") {
		t.Fatalf("expected 'publicBaseUrl is required' error, got %v", err)
	}

	// 2. buildCertificatesReadyEmail without baseURL must fail
	_, err = buildCertificatesReadyEmail(brand{lang: i18n.Source, orgName: "Org"}, "from@test.example", wrp, "user@test.example")
	if err == nil {
		t.Fatal("expected error when baseURL is missing in buildCertificatesReadyEmail, got nil")
	}
	if !strings.Contains(err.Error(), "publicBaseUrl is required") {
		t.Fatalf("expected 'publicBaseUrl is required' error, got %v", err)
	}

	// 3. SMTPNotifier without publicBaseURL must reject notifications and NOT send
	smtpSender := &SMTPNotifier{
		from:          "from@test.example",
		orgName:       "Org",
		publicBaseURL: "", // Empty!
	}
	ctx := context.Background()

	err = smtpSender.NotifyRequestStatus(ctx, req, model.ReqStatusUnderReview, model.ReqStatusAccepted, "ok", "user@test.example")
	if err == nil {
		t.Fatal("expected error when SMTPNotifier has empty publicBaseURL for NotifyRequestStatus")
	}
	if !strings.Contains(err.Error(), "publicBaseUrl is required") {
		t.Fatalf("expected 'publicBaseUrl is required' error, got %v", err)
	}

	err = smtpSender.NotifyCertificatesReady(ctx, wrp, "user@test.example")
	if err == nil {
		t.Fatal("expected error when SMTPNotifier has empty publicBaseURL for NotifyCertificatesReady")
	}
	if !strings.Contains(err.Error(), "publicBaseUrl is required") {
		t.Fatalf("expected 'publicBaseUrl is required' error, got %v", err)
	}
	t.Logf("✓ publicBaseUrl requirement enforced: sending refused with an explicit error when missing")
}

// TestEmails_LinkToPortalRoutes checks that the links placed in e-mails point
// to the portal routes served by the registrar.
func TestEmails_LinkToPortalRoutes(t *testing.T) {
	const base = "https://registrar.example.org"
	req := &model.RegistrationRequest{
		RequestID: "req-link",
		Proposed:  model.WRP{Identifier: "FR-SIREN-123456789", LegalName: "Test Bank"},
	}
	wrp := &model.WRP{Identifier: "FR-SIREN-123456789", LegalName: "Test Bank"}

	status, err := buildRequestStatusEmail(brand{lang: "en", orgName: "Org"}, "from@test.example", req, model.ReqStatusUnderReview, model.ReqStatusAccepted, "ok", "user@test.example", base)
	if err != nil {
		t.Fatalf("request status e-mail: %v", err)
	}
	if want := base + "/declarant/requests/req-link"; !strings.Contains(status.TextBody, want) {
		t.Errorf("request status e-mail does not link to %s:\n%s", want, status.TextBody)
	}

	ready, err := buildCertificatesReadyEmail(brand{lang: "en", orgName: "Org"}, "from@test.example", wrp, "user@test.example", base)
	if err != nil {
		t.Fatalf("certificates ready e-mail: %v", err)
	}
	if want := base + "/declarant/certificates?wrp=FR-SIREN-123456789"; !strings.Contains(ready.TextBody, want) {
		t.Errorf("certificates ready e-mail does not link to %s:\n%s", want, ready.TextBody)
	}
}

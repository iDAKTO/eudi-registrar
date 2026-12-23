// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Catalogue wording checks, following the English and French versions of
// Implementing Regulation (EU) 2025/848: entitlements h) and i) of Annex I,
// point 12 (management of a remote device); official name (Annex I, point 1)
// and user-friendly name (point 2); power of attorney (Article 6(3)(b));
// "registrar" for the body in English.

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Demonstration request (tests and screenshots): an identity change for alice's
// organisation, under review, with a new official name and a new user-friendly
// name, the reference of a power of attorney without a file (fallback page of
// the viewer) and entitlements h) and i).
const terminologyRequestID = "req-demo-identity-change"

func terminologyFixture(t *testing.T, repo *repository.FileRepository) string {
	t.Helper()
	wrp, err := repo.GetWRP(regressionWRP)
	if err != nil {
		t.Fatal(err)
	}
	proposed := *wrp
	proposed.LegalName = "Acme Bank & Trust SA"
	proposed.TradeName = "Acme Bank Online"
	proposed.Services = append([]model.WalletRelyingPartyService(nil), wrp.Services...)
	if len(proposed.Services) > 0 {
		s := &proposed.Services[0]
		s.Entitlements = append(append([]string(nil), s.Entitlements...), "rQSigCDs_Provider", "rQSealCDs_Provider")
	}
	now := time.Now().UTC()
	due := now.AddDate(0, 0, 14)
	req := &model.Request{
		RequestID: terminologyRequestID, Type: model.ReqTypeUpdateIdentity, WRPIdentifier: wrp.Identifier,
		Status: model.ReqStatusUnderReview, SubmittedBy: "alice", SubmittedAt: &now, ResponseDueAt: &due,
		AssignedTo: "claire", BaseVersion: wrp.Version, Proposed: proposed,
		Evidence: []model.EvidenceEntry{{Kind: "power_of_attorney", Ref: "DEMO-2026-01"}},
		Checks: []model.CheckResult{{
			ID: "service_name_present", Block: "transparency", Title: "Service name", Result: "PASS",
		}},
		History: []model.RequestHistoryEntry{
			{At: now, By: "alice", From: model.ReqStatusDraft, To: model.ReqStatusSubmitted},
			{At: now, By: "claire", From: model.ReqStatusSubmitted, To: model.ReqStatusUnderReview},
		},
		InitiatorRole: "DECLARANT",
		CreatedAt:     now, UpdatedAt: now,
	}
	if err := repo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	return req.RequestID
}

// terminologyTexts returns all the forms (text or plural forms) of a key in a language.
func terminologyTexts(lang, key string) []string {
	m := i18n.Default().Get(lang, key)
	if m == nil {
		return nil
	}
	if m.Forms == nil {
		return []string{m.Text}
	}
	out := make([]string, 0, len(m.Forms))
	for _, v := range m.Forms {
		out = append(out, v)
	}
	return out
}

var (
	// "mandat" or "mandats" (the document of Article 6(3)(b) is a power of
	// attorney, "procuration"); "mandataire" and "mandante" designate persons.
	mandateTermFR = regexp.MustCompile(`(?i)\bmandats?\b`)
	mandateTermEN = regexp.MustCompile(`(?i)\bmandates?\b`)
	// The register (list) remains "register"; the body is the "registrar".
	registerTermEN = regexp.MustCompile(`(?i)\bregister(?:'s)?\b`)
	oldNameTerm    = regexp.MustCompile(`(?i)nom commercial|dénomination sociale`)
)

func TestTerminology_Catalogue(t *testing.T) {
	cat := i18n.Default()
	expected := map[string]map[string]string{
		"common.entitlement.rQSigCDs_Provider": {
			i18n.EN: "Provider managing remote qualified electronic signature creation devices",
			i18n.FR: "Prestataire de gestion de dispositifs de création de signature électronique qualifiés à distance",
			i18n.EL: "Πάροχος εγκεκριμένης διάταξης εξ αποστάσεως δημιουργίας ηλεκτρονικής υπογραφής",
		},
		"common.entitlement.rQSealCDs_Provider": {
			i18n.EN: "Provider managing remote qualified electronic seal creation devices",
			i18n.FR: "Prestataire de gestion de dispositifs de création de cachet électronique qualifiés à distance",
			i18n.EL: "Πάροχος εγκεκριμένης διάταξης εξ αποστάσεως δημιουργίας ηλεκτρονικής σφραγίδας",
		},
		"newreq.identity.legal_name": {i18n.EN: "Official name", i18n.FR: "Nom officiel"},
		"newreq.identity.trade_name": {
			i18n.EN: "User-friendly name (trade name or service name)",
			i18n.FR: "Pseudonyme commode (raison sociale ou nom de service)",
		},
	}
	for key, byLang := range expected {
		for lang, want := range byLang {
			if got := cat.T(lang, key); got != want {
				t.Errorf("[%s] %s = %q, want %q", lang, key, got, want)
			}
		}
	}
	for _, key := range cat.Keys() {
		for _, fr := range terminologyTexts(i18n.FR, key) {
			if mandateTermFR.MatchString(fr) {
				t.Errorf("[fr] %s: \"mandat\" instead of \"procuration\": %q", key, fr)
			}
			if oldNameTerm.MatchString(fr) || strings.Contains(strings.ToLower(fr), "raison sociale") && !strings.Contains(fr, "Pseudonyme commode") {
				t.Errorf("[fr] %s: old label for the name of the organisation: %q", key, fr)
			}
			// The body is the "bureau d'enregistrement" in French; English says "registrar".
			if strings.Contains(fr, "bureau d'enregistrement") {
				for _, en := range terminologyTexts(i18n.EN, key) {
					if !strings.Contains(strings.ToLower(en), "registrar") || registerTermEN.MatchString(en) {
						t.Errorf("[en] %s: \"registrar\" expected for the body: %q", key, en)
					}
				}
			}
		}
		for _, en := range terminologyTexts(i18n.EN, key) {
			if mandateTermEN.MatchString(en) {
				t.Errorf("[en] %s: \"mandate\" instead of \"power of attorney\": %q", key, en)
			}
			if strings.Contains(strings.ToLower(en), "trust lists") {
				t.Errorf("[en] %s: \"trust lists\": %q", key, en)
			}
		}
	}
}

// TestTerminology_Pages checks the pages that show the two names of the organisation,
// the power of attorney and entitlements h) and i): no screen keeps the old
// label or mixes the two names.
func TestTerminology_Pages(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	id := terminologyFixture(t, repo)
	pages := []struct{ chemin, compte string }{
		{"/operator/requests/" + id, "claire"},
		{"/operator/requests/" + id + "/mandate", "claire"},
		{"/operator/wrp/" + regressionWRP, "claire"},
		{"/declarant/requests/" + id, "alice"},
		{"/declarant/new-request", "alice"},
		{"/wrp/" + regressionWRP, ""},
	}
	expected := map[string][]string{
		i18n.FR: {"Nom officiel", "Pseudonyme commode", "procuration", "Prestataire de gestion de dispositifs"},
		i18n.EN: {"Official name", "User-friendly name", "power of attorney", "Provider managing remote qualified"},
		i18n.EL: {"Επωνυμία", "Φιλικό προς τον χρήστη όνομα", "πληρεξούσιο"},
	}
	forbidden := map[string]*regexp.Regexp{
		i18n.FR: regexp.MustCompile(`(?i)\bmandats?\b|raison sociale :|nom commercial|dénomination sociale`),
		i18n.EN: regexp.MustCompile(`(?i)\bmandates?\b|company name|trade name:|legal name`),
		i18n.EL: regexp.MustCompile(`εξουσία(ς)? εκπροσώπησης|Εμπορική επωνυμία:`),
	}
	for _, lang := range i18n.Codes() {
		tout := ""
		for _, p := range pages {
			rec := getPage(t, router, p.chemin+"?lang="+lang, tok[p.compte], nil)
			if rec.Code != http.StatusOK {
				t.Errorf("[%s] %s: HTTP %d", lang, p.chemin, rec.Code)
				continue
			}
			text := textOf(rec.Body.String())
			if m := forbidden[lang].FindString(text); m != "" {
				t.Errorf("[%s] %s: old label %q", lang, p.chemin, m)
			}
			tout += " " + text
		}
		for _, want := range expected[lang] {
			if !strings.Contains(tout, want) {
				t.Errorf("[%s] %q missing from the pages", lang, want)
			}
		}
	}
}

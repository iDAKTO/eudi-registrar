// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Two uses: "shared-use" (use A, identity verification) and "use-b" (a harmless newsletter).
// useB gives use-b its own content; takeContentOfA gives it the content of the first one.
func useBContent(u *model.IntendedUse) {
	u.Purpose = []model.LanguageString{{Lang: "en", Value: "Newsletter"}}
	u.PrivacyPolicy = model.Policy{PolicyURI: "https://support.example/newsletter-privacy"}
	u.Credentials = []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"given_name"}}}}}
}

func takeContentOfA(w *model.WalletRelyingParty) {
	a := w.Services[0].IntendedUses[0]
	for i := range w.Services[0].IntendedUses {
		u := &w.Services[0].IntendedUses[i]
		if u.IntendedUseID == "use-b" {
			u.Purpose, u.PrivacyPolicy, u.Credentials = a.Purpose, a.PrivacyPolicy, a.Credentials
		}
	}
}

// registerTwoUsesAndWithdrawTheFirst registers the organisation with use A, adds the harmless use B
// (applied at once, no measure yet), then has an operator withdraw the certificate of A.
func registerTwoUsesAndWithdrawTheFirst(t *testing.T) (*issuance.Service, repository.Repository, string, string, func()) {
	t.Helper()
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "use-b"
		useBContent(&u)
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatalf("a harmless second use is applied without review before any measure: %v", err)
	}
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "shared-use" {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatal("the certificate of the first use was not issued")
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	return svc, repo, wrp.Identifier, withdrawn, func() { os.RemoveAll(tempDir) }
}

func validCertIDs(t *testing.T, repo repository.Repository, id string) []string {
	t.Helper()
	var out []string
	for _, c := range validWRPRCs(t, repo, id) {
		out = append(out, c.ID)
	}
	sort.Strings(out)
	return out
}

// An existing use that takes the purpose, privacy policy and attributes of a withdrawn use does not
// get a valid certificate with that content without an operator: the change is held, nothing is
// issued, and the operator is shown the changed use.
func TestMeasure_ExistingUseTakingTheContentOfAWithdrawnUseIsHeld(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	before := validCertIDs(t, repo, id)

	if err := autoApply(t, svc, repo, "req-takeover", id, takeContentOfA); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("the change must be held for an operator, got %v", err)
	}
	if got := validCertIDs(t, repo, id); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("a certificate was issued by the held change: %v (was %v)", got, before)
	}
	reg, _ := repo.GetWRP(id)
	if reg.Services[0].IntendedUses[1].Purpose[0].Value != "Newsletter" {
		t.Error("the held change reached the register")
	}

	// An acceptance on the review path sees it in the list to confirm, as a changed use.
	req := regressionRequest(t, repo, "req-review", func() model.WalletRelyingParty {
		p := *reg
		p.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
		p.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
		takeContentOfA(&p)
		return p
	}())
	req.Type = model.ReqTypeUpdateTransparency
	req.SetBase(reg)
	measured, err := svc.UsesUnderMeasure(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(measured) != 1 || measured[0].IntendedUseID != "use-b" || !measured[0].Changed ||
		measured[0].WithdrawnID != withdrawn || measured[0].WithdrawnBy != "operator1" || measured[0].Reason == "" {
		t.Fatalf("the changed use must be listed with the withdrawn certificate: %+v", measured)
	}

	// Without the confirmation nothing is issued; with it, the new certificate is issued and the
	// withdrawn one stays withheld.
	if err := update(t, svc, repo, "req-unconfirmed", id, model.ReqTypeUpdateTransparency, takeContentOfA); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("an acceptance without confirmation must be refused, got %v", err)
	}
	if got := validCertIDs(t, repo, id); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("a certificate was issued without confirmation: %v", got)
	}
	if err := updateConfirming(t, svc, repo, "req-confirmed", id, model.ReqTypeUpdateTransparency, takeContentOfA); err != nil {
		t.Fatalf("an operator's confirmation must issue it: %v", err)
	}
	if got := validUseIDs(t, repo, id); !got["use-b"] || got["shared-use"] {
		t.Fatalf("valid uses after confirmation: %v", got)
	}
	if !entryByID(t, repo, id, withdrawn).OperatorHold {
		t.Error("the withdrawn certificate must stay withheld")
	}
}

// A pure renewal goes through under a measure: same content, new dates. The withdrawn certificate
// is not renewed.
func TestMeasure_PureRenewalStillPasses(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	old := validWRPRCs(t, repo, id)
	if len(old) != 1 || old[0].ContentDigest == "" {
		t.Fatalf("want one valid certificate that records its content digest, got %+v", old)
	}
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	n, err := svc.RenewRegistrationCertificates(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("the renewal must pass under a measure: renewed %d, err %v", n, err)
	}
	now := validWRPRCs(t, repo, id)
	if len(now) != 1 || now[0].ID == old[0].ID || now[0].IUseID != "use-b" || now[0].ContentDigest != old[0].ContentDigest {
		t.Fatalf("the certificate must be replaced by one with the same content: %+v", now)
	}
	if !entryByID(t, repo, id, withdrawn).OperatorHold || validUseIDs(t, repo, id)["shared-use"] {
		t.Error("the withdrawn certificate came back")
	}
}

// The renewal job re-issues nothing with changed content: a certificate whose recorded content is not
// what the registered record would certify (here: an intermediary renamed, which no change of this
// organisation re-issues) is left as it is and reported, not renewed. It is not an error of the run.
func TestMeasure_RenewalDoesNotCarryAChange(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	ids := registerIntermediaries(t, svc, repo, "000000208")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, repo, "req-create", wrp)
	if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "use-b"
		useBContent(&u)
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatal(err)
	}
	var first string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "shared-use" {
			first = c.ID
		}
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, first, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	// The intermediary changes its name in the register: the certificate of use B was issued with the
	// old name.
	interm, _ := repo.GetWRP(ids[0])
	interm.TradeName, interm.LegalName = "Renamed Intermediary", "Renamed Intermediary"
	if err := repo.SaveWRP(interm); err != nil {
		t.Fatal(err)
	}
	before := validCertIDs(t, repo, wrp.Identifier)
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatalf("a renewal that is held is not a failure of the run: %v", err)
	}
	if got := validCertIDs(t, repo, wrp.Identifier); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("the renewal re-issued with changed content: %v (was %v)", got, before)
	}
	rows, err := repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalHeld, TargetID: wrp.Identifier})
	if err != nil || len(rows) != 1 || rows[0].Details["intendedUseId"] != "use-b" {
		t.Fatalf("the held renewal is audited once: %v %+v", err, rows)
	}
	// A second run does not write the row again.
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rows, _ := repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalHeld, TargetID: wrp.Identifier}); len(rows) != 1 {
		t.Fatalf("one audit row for one certificate, got %d", len(rows))
	}
}

// Under a measure, one certificate that cannot be renewed as it is does not stop the renewal of the
// others: with two intermediaries, the one whose name changed holds its certificate, the other
// intermediary's is renewed.
func TestMeasure_OneHeldRenewalDoesNotStopTheOthers(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, repo, "req-create", wrp)
	certs := validWRPRCs(t, repo, wrp.Identifier)
	if len(certs) != 2 {
		t.Fatalf("one certificate per intermediary expected, got %d", len(certs))
	}
	// The measure is on a certificate of another service use: withdraw a use that is not renewed here.
	if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "use-b"
		useBContent(&u)
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatal(err)
	}
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "use-b" && c.IntermediaryID == ids[1] {
			withdrawn = c.ID
		}
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	interm, _ := repo.GetWRP(ids[0])
	interm.TradeName, interm.LegalName = "Renamed Intermediary", "Renamed Intermediary"
	if err := repo.SaveWRP(interm); err != nil {
		t.Fatal(err)
	}
	before := map[string]bool{}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		before[c.ID] = true
	}
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	renewedVia, keptVia := 0, 0
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		switch {
		case before[c.ID] && c.IntermediaryID == ids[0]:
			keptVia++
		case !before[c.ID] && c.IntermediaryID == ids[1]:
			renewedVia++
		case !before[c.ID]:
			t.Errorf("a certificate through %s was renewed with changed content: %+v", c.IntermediaryID, c)
		}
	}
	// The certificate of the shared use through the renamed intermediary is held; the one through the
	// other intermediary is renewed. The certificate of the withdrawn use through the renamed
	// intermediary is a sibling of the withdrawn one: nobody withdrew it, so it stays valid and its
	// renewal is left to an operator, like the other held one (it was revoked and not replaced
	// before).
	if keptVia != 2 || renewedVia != 1 {
		t.Fatalf("the two certificates through the renamed intermediary are held (kept: %d) and the other one renewed (renewed: %d)", keptVia, renewedVia)
	}
	rows, _ := repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalHeld, TargetID: wrp.Identifier})
	if len(rows) != 2 {
		t.Fatalf("each certificate that is not renewed is audited, got %d rows", len(rows))
	}
}

// Every field that appears in a certificate is under the same rule: a change of one of them, applied
// without review, is held while a measure stands (and is applied at once when there is none).
func TestMeasure_AChangeOfAnyCertifiedFieldIsHeld(t *testing.T) {
	changes := map[string]func(*model.WalletRelyingParty){
		"legal name":       func(w *model.WalletRelyingParty) { w.LegalName = "Other Legal Name" },
		"trade name":       func(w *model.WalletRelyingParty) { w.TradeName = "Other Trade Name" },
		"country":          func(w *model.WalletRelyingParty) { w.Country = "BE" },
		"public body":      func(w *model.WalletRelyingParty) { w.IsPSB = true },
		"website":          func(w *model.WalletRelyingParty) { w.URL = "https://www.other.example/" },
		"supervisory body": func(w *model.WalletRelyingParty) { w.SupervisoryAuthority.URI = "https://dpa.example/" },
		"service support":  func(w *model.WalletRelyingParty) { w.Services[0].SupportURI = "https://support.example/other" },
		"service describes": func(w *model.WalletRelyingParty) {
			w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "x"}}
		},
		"purpose of a use": func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[1].Purpose = []model.LanguageString{{Lang: "en", Value: "Another"}}
		},
	}
	for name, change := range changes {
		t.Run(name+"/no measure", func(t *testing.T) {
			svc, repo, _, _, tempDir := setupTestEnvironment(t)
			defer os.RemoveAll(tempDir)
			wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
			register(t, svc, repo, "req-create", wrp)
			if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, func(w *model.WalletRelyingParty) {
				u := w.Services[0].IntendedUses[0]
				u.IntendedUseID = "use-b"
				useBContent(&u)
				w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
			}); err != nil {
				t.Fatal(err)
			}
			err := autoApply(t, svc, repo, "req-change", wrp.Identifier, change)
			if name == "country" {
				// The country is part of the identity: a change of it is never applied without
				// review, and one that is would need an access certificate that the change does not
				// replace.
				if !errors.Is(err, issuance.ErrAccessCertificateNamesAnotherOrganisation) {
					t.Fatalf("a change of country without review cannot be signed under the access certificate: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("with no measure the change is applied at once: %v", err)
			}
		})
		t.Run(name+"/under a measure", func(t *testing.T) {
			svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
			defer cleanup()
			before := validCertIDs(t, repo, id)
			if err := autoApply(t, svc, repo, "req-change", id, change); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("the change must be held, got %v", err)
			}
			if got := validCertIDs(t, repo, id); strings.Join(got, ",") != strings.Join(before, ",") {
				t.Fatalf("a certificate was issued: %v (was %v)", got, before)
			}
			// An operator's acceptance without the confirmation is refused with nothing issued.
			if err := update(t, svc, repo, "req-unconfirmed", id, model.ReqTypeUpdateTransparency, change); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("an acceptance without confirmation must be refused, got %v", err)
			}
			if err := updateConfirming(t, svc, repo, "req-confirmed", id, model.ReqTypeUpdateTransparency, change); err != nil {
				t.Fatalf("an operator's confirmation issues it: %v", err)
			}
		})
	}
}

// The provider certificate of a service is under the same rule as the certificate of a use.
func TestMeasure_ProviderCertificateOfAChangedServiceIsHeld(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.Services = append(wrp.Services, regressionWRP("000000109", "Org", true).Services[0])
	wrp.Services[1].ServiceIdentifier = "srv-provider"
	register(t, svc, repo, "req-create", wrp)
	var use string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "shared-use" {
			use = c.ID
		}
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, use, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	before := validCertIDs(t, repo, wrp.Identifier)
	err := autoApply(t, svc, repo, "req-change", wrp.Identifier, func(w *model.WalletRelyingParty) {
		w.Services[1].SupportURI = "https://support.example/changed"
	})
	if !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("the change of the provider service must be held, got %v", err)
	}
	if got := validCertIDs(t, repo, wrp.Identifier); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("a certificate was issued: %v", got)
	}
}

// A resumption under a measure re-issues what has the content it had, and nothing else.
func TestMeasure_ResumptionIssuesOnlyTheSameContent(t *testing.T) {
	t.Run("same content", func(t *testing.T) {
		svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
		defer cleanup()
		if err := svc.RevokeAllForWRP(id, "suspension", "operator1"); err != nil {
			t.Fatal(err)
		}
		setStatus(t, repo, id, model.WRPStatusSuspended)
		if err := svc.ResumeWRPAndIssueNewCertificates(id, "operator1"); err != nil {
			t.Fatalf("the resumption re-issues the same content: %v", err)
		}
		if got := validUseIDs(t, repo, id); !got["use-b"] || got["shared-use"] {
			t.Fatalf("valid uses after the resumption: %v", got)
		}
		if !entryByID(t, repo, id, withdrawn).OperatorHold {
			t.Error("the withdrawn certificate must stay withheld")
		}
	})
	t.Run("changed content", func(t *testing.T) {
		svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
		defer cleanup()
		if err := svc.RevokeAllForWRP(id, "suspension", "operator1"); err != nil {
			t.Fatal(err)
		}
		w, _ := repo.GetWRP(id)
		w.Status, w.LegalName = model.WRPStatusSuspended, "Changed While Suspended"
		if err := repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}
		if err := svc.ResumeWRPAndIssueNewCertificates(id, "operator1"); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
			t.Fatalf("a resumption with changed content must be refused, got %v", err)
		}
		if n := len(validWRPRCs(t, repo, id)); n != 0 {
			t.Fatalf("%d certificates were issued by the refused resumption", n)
		}
	})
}

// Lifting the measure on one certificate issues it even when another measure remains: the lift is the
// operator's own act.
func TestMeasure_LiftingOneOfTwoMeasuresIssuesThatCertificate(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	var second string
	for _, c := range validWRPRCs(t, repo, id) {
		second = c.ID
	}
	if err := svc.RevokeSingleCertificate(id, second, "abuse too", "operator1"); err != nil {
		t.Fatal(err)
	}
	if err := liftHold(t, svc, id, withdrawn, "fixed"); err != nil {
		t.Fatalf("lifting one of two measures: %v", err)
	}
	if got := validUseIDs(t, repo, id); !got["shared-use"] || got["use-b"] {
		t.Fatalf("valid uses: %v", got)
	}
}

// Under a measure, whatever the change, nothing is issued unless the content of the certificates is
// unchanged: for generated changes, a change that is applied without review leaves the set of valid
// certificates as it was, and a change that would issue anything is held.
func TestMeasure_NothingIsIssuedWithoutConfirmationUnlessTheDigestIsUnchanged(t *testing.T) {
	mutations := []func(*model.WalletRelyingParty, *rand.Rand){
		func(w *model.WalletRelyingParty, r *rand.Rand) { w.LegalName = fmt.Sprintf("Name %d", r.Intn(1000)) },
		func(w *model.WalletRelyingParty, r *rand.Rand) { w.TradeName = fmt.Sprintf("Trade %d", r.Intn(1000)) },
		func(w *model.WalletRelyingParty, r *rand.Rand) {
			w.URL = fmt.Sprintf("https://www.example.org/%d", r.Intn(1000))
		},
		func(w *model.WalletRelyingParty, r *rand.Rand) { w.IsPSB = !w.IsPSB },
		func(w *model.WalletRelyingParty, r *rand.Rand) {
			w.Services[0].IntendedUses[1].Purpose = []model.LanguageString{{Lang: "en", Value: fmt.Sprintf("p%d", r.Intn(1000))}}
		},
		func(w *model.WalletRelyingParty, r *rand.Rand) { takeContentOfA(w) },
		func(w *model.WalletRelyingParty, r *rand.Rand) {
			w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: fmt.Sprintf("d%d", r.Intn(1000))}}
		},
		// A field that no certificate carries.
		func(w *model.WalletRelyingParty, r *rand.Rand) {
			w.Contact = &model.ElectronicAddress{Email: fmt.Sprintf("c%d@example.org", r.Intn(1000))}
		},
	}
	rnd := rand.New(rand.NewSource(7))
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	for i := 0; i < 24; i++ {
		before := validCertIDs(t, repo, id)
		regBefore, _ := repo.GetWRP(id)
		var picked []int
		change := func(w *model.WalletRelyingParty) {
			for _, m := range picked {
				mutations[m](w, rnd)
			}
		}
		for j := 0; j <= rnd.Intn(3); j++ {
			picked = append(picked, rnd.Intn(len(mutations)))
		}
		err := autoApply(t, svc, repo, fmt.Sprintf("req-gen-%d", i), id, change)
		after := validCertIDs(t, repo, id)
		switch {
		case err == nil:
			if strings.Join(after, ",") != strings.Join(before, ",") {
				t.Fatalf("round %d (mutations %v): the change was applied and certificates were issued: %v -> %v", i, picked, before, after)
			}
		case errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure):
			if strings.Join(after, ",") != strings.Join(before, ",") {
				t.Fatalf("round %d (mutations %v): the change was held but certificates were issued", i, picked)
			}
			regAfter, _ := repo.GetWRP(id)
			if regAfter.Version != regBefore.Version {
				t.Fatalf("round %d: the held change reached the register", i)
			}
		default:
			t.Fatalf("round %d (mutations %v): unexpected error %v", i, picked, err)
		}
	}
}

// The start-up seeding starts the certificate history again, so it leaves alone an organisation that
// has a certificate under a measure: it never issues what an operator withdrew.
func TestMeasure_SeedingLeavesAnOrganisationUnderAMeasureAlone(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	w := regressionWRP("000000109", "Sample", false, "auth.sample.example")
	w.Status = model.WRPStatusRegistered
	w.Certificates = []model.CertificateHistoryEntry{{
		ID: "wrprc-token-withdrawn", Type: "WRPRC", ServiceID: "srv-01", IUseID: "shared-use",
		Status: "REVOKED", OperatorHold: true, RevokedBy: "operator1", RevocationReason: "abuse",
	}}
	if err := repo.SaveWRP(&w); err != nil {
		t.Fatal(err)
	}
	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatal(err)
	}
	got, _ := repo.GetWRP(w.Identifier)
	if len(got.Certificates) != 1 || !got.Certificates[0].OperatorHold {
		t.Fatalf("the seeding changed the certificate history of an organisation under a measure: %+v", got.Certificates)
	}
}

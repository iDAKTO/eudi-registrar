// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// registerWithWithdrawnUseThroughIntermediary registers an organisation that goes through the first
// of two intermediaries, and has an operator withdraw its only registration certificate.
func registerWithWithdrawnUseThroughIntermediary(t *testing.T) (*issuance.Service, repository.Repository, string, []string, func()) {
	t.Helper()
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids[:1]
	register(t, svc, repo, "req-create", wrp)
	certs := validWRPRCs(t, repo, wrp.Identifier)
	if len(certs) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(certs))
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, certs[0].ID, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	return svc, repo, wrp.Identifier, ids, func() { os.RemoveAll(tempDir) }
}

func setIntermediaries(ids ...string) func(*model.WalletRelyingParty) {
	return func(w *model.WalletRelyingParty) { w.UsesIntermediaries = ids }
}

// A measure on a service and an intended use covers every intermediary: the withdrawn use does not
// come back when the organisation adds, removes or changes the intermediary it goes through: the
// change is held when it is applied without review, and an acceptance, confirmed, leaves the use withdrawn.
func TestMeasureCoversEveryIntermediary_WithdrawnUseDoesNotComeBack(t *testing.T) {
	changes := map[string]func(ids []string) func(*model.WalletRelyingParty){
		"intermediary added":   func(ids []string) func(*model.WalletRelyingParty) { return setIntermediaries(ids...) },
		"intermediary changed": func(ids []string) func(*model.WalletRelyingParty) { return setIntermediaries(ids[1]) },
		"intermediary removed": func(ids []string) func(*model.WalletRelyingParty) { return setIntermediaries() },
	}
	for name, change := range changes {
		t.Run(name+"/without review", func(t *testing.T) {
			svc, repo, id, ids, cleanup := registerWithWithdrawnUseThroughIntermediary(t)
			defer cleanup()
			// The certificate that the lift would sign changes with the intermediary: the change
			// is held for an operator, and the use stays withdrawn.
			if err := autoApply(t, svc, repo, "req-auto", id, change(ids)); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("the change must be held and the use stays withdrawn: %v", err)
			}
			if got := validUseIDs(t, repo, id); len(got) != 0 {
				t.Fatalf("the withdrawn use came back: %v", got)
			}
		})
		t.Run(name+"/accepted and confirmed", func(t *testing.T) {
			svc, repo, id, ids, cleanup := registerWithWithdrawnUseThroughIntermediary(t)
			defer cleanup()
			if err := updateConfirming(t, svc, repo, "req-op", id, model.ReqTypeUpdateIdentity, change(ids)); err != nil {
				t.Fatalf("the acceptance: %v", err)
			}
			if got := validUseIDs(t, repo, id); len(got) != 0 {
				t.Fatalf("the withdrawn use came back through the acceptance: %v", got)
			}
		})
	}
}

// A use that comes back under a new identifier, with or without an intermediary, is a new use on a
// service under a measure: it is issued only when an operator confirms it.
func TestMeasure_NewIdentifierNeedsTheOperatorsConfirmation(t *testing.T) {
	cases := map[string]func(*model.WalletRelyingParty){
		"renamed use": renameUse("shared-use-b"),
		"renamed use through another intermediary": func(w *model.WalletRelyingParty) {
			renameUse("shared-use-b")(w)
			w.UsesIntermediaries = w.UsesIntermediaries[:0]
		},
		"added next to the withdrawn one": addUse("shared-use-b"),
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, repo, id, ids, cleanup := registerWithWithdrawnUseThroughIntermediary(t)
			defer cleanup()
			_ = ids
			if err := autoApply(t, svc, repo, "req-auto", id, mutate); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("without review: expected the change to be held, got %v", err)
			}
			if err := update(t, svc, repo, "req-unconfirmed", id, model.ReqTypeUpdateIdentity, mutate); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("an acceptance without the confirmation must be refused, got %v", err)
			}
			if got := validUseIDs(t, repo, id); len(got) != 0 {
				t.Fatalf("a certificate was issued without the confirmation: %v", got)
			}
			if reg, _ := repo.GetWRP(id); reg.Services[0].IntendedUses[0].IntendedUseID != "shared-use" {
				t.Error("the refused acceptance reached the register")
			}
			if err := updateConfirming(t, svc, repo, "req-confirmed", id, model.ReqTypeUpdateIdentity, mutate); err != nil {
				t.Fatalf("the confirmed acceptance: %v", err)
			}
			if got := validUseIDs(t, repo, id); !got["shared-use-b"] || got["shared-use"] {
				t.Fatalf("valid uses after the confirmed acceptance: %v", got)
			}
		})
	}
}

// Every use under a measure is confirmed on its own: confirming one of two issues nothing.
func TestMeasure_EveryUseIsConfirmedOnItsOwn(t *testing.T) {
	svc, repo, id, _, cleanup := registerWithWithdrawnUseThroughIntermediary(t)
	defer cleanup()
	mutate := func(w *model.WalletRelyingParty) { addUse("use-b")(w); addUse("use-c")(w) }

	reg, _ := repo.GetWRP(id)
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	prop.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
	mutate(&prop)
	req := regressionRequest(t, repo, "req-two", prop)
	req.Type = model.ReqTypeUpdateTransparency
	req.InitDomainValidationsWithExisting(reg)
	validateAllDomains(req)
	saveValidated(t, repo, req)

	measured, err := svc.UsesUnderMeasure(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(measured) != 2 {
		t.Fatalf("want two uses under the measure, got %+v", measured)
	}
	for _, m := range measured {
		if m.WithdrawnID == "" || m.WithdrawnAt == nil || m.WithdrawnBy != "operator1" || m.Reason != "abuse of the intended use" {
			t.Errorf("the measure must say which certificate was withdrawn, when, by whom and why: %+v", m)
		}
	}
	if err := svc.ApplyAcceptedRequestWithOptions(req, "operator1", issuance.ConfirmUsesUnderMeasure(measured[0].ID())); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("one confirmation for two uses must be refused, got %v", err)
	}
	if got := validUseIDs(t, repo, id); len(got) != 0 {
		t.Fatalf("a certificate was issued: %v", got)
	}
	if err := svc.ApplyAcceptedRequestWithOptions(req, "operator1", issuance.ConfirmUsesUnderMeasure(measured[0].ID(), measured[1].ID())); err != nil {
		t.Fatal(err)
	}
	if got := validUseIDs(t, repo, id); !got["use-b"] || !got["use-c"] {
		t.Fatalf("both uses must be issued: %v", got)
	}
}

// A change applied without review is never confirmed: the option is ignored for it.
func TestMeasure_AChangeAppliedWithoutReviewCannotBeConfirmed(t *testing.T) {
	svc, repo, id, _, cleanup := registerWithWithdrawnUseThroughIntermediary(t)
	defer cleanup()
	reg, _ := repo.GetWRP(id)
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	prop.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
	renameUse("shared-use-b")(&prop)
	req := regressionRequest(t, repo, "req-auto-confirmed", prop)
	req.Type = model.ReqTypeUpdateTransparency
	req.SetBase(reg)
	req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED"}
	measured, _ := svc.UsesUnderMeasure(req)
	var ids []string
	for _, m := range measured {
		ids = append(ids, m.ID())
	}
	if err := svc.ApplyAcceptedRequestWithOptions(req, "declarant1", issuance.ConfirmUsesUnderMeasure(ids...)); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected the change to be held, got %v", err)
	}
}

// serviceWith copies the first service of the organisation under another identifier.
func serviceWith(w *model.WalletRelyingParty, id, dns string, mutate func(*model.WalletRelyingPartyService)) model.WalletRelyingPartyService {
	srv := w.Services[0]
	srv.ServiceIdentifier = id
	srv.DNSNames = []string{dns}
	srv.IntendedUses = append([]model.IntendedUse{}, w.Services[0].IntendedUses...)
	if mutate != nil {
		mutate(&srv)
	}
	return srv
}

// The measure is on the organisation's registration certificates: a service that is removed and
// added again under another identifier with the same use, a provider certificate of a new service,
// and an unrelated new service all need an operator's confirmation, and nothing is issued or stored
// without it. The withdrawn certificate itself stays withheld.
func TestMeasure_NewServicesNeedTheOperatorsConfirmation(t *testing.T) {
	cases := map[string]struct {
		mutate func(*model.WalletRelyingParty)
		want   string // identifier of the certificate (use, or "" for a provider certificate) that is issued
		onSrv  string
	}{
		"service renamed (removed, added again with the same use)": {
			mutate: func(w *model.WalletRelyingParty) {
				w.Services = []model.WalletRelyingPartyService{serviceWith(w, "srv-02", "auth.org.example", nil)}
			},
			want: "shared-use", onSrv: "srv-02",
		},
		"unrelated new service next to the one under a measure": {
			mutate: func(w *model.WalletRelyingParty) {
				w.Services = append(w.Services, serviceWith(w, "srv-02", "auth.org.example", func(s *model.WalletRelyingPartyService) {
					s.IntendedUses[0].IntendedUseID = "other-use"
				}))
			},
			want: "other-use", onSrv: "srv-02",
		},
		"provider certificate of a new service": {
			mutate: func(w *model.WalletRelyingParty) {
				w.Services = append(w.Services, serviceWith(w, "srv-02", "auth.org.example", func(s *model.WalletRelyingPartyService) {
					s.Entitlements = []string{"PID_Provider"}
					s.ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}}
					s.IntendedUses = nil
				}))
			},
			want: "", onSrv: "srv-02",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			svc, repo, id, withdrawn, cleanup := registerWithRevokedUse(t)
			defer cleanup()
			if err := autoApply(t, svc, repo, "req-auto", id, c.mutate); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("without review: expected the change to be held, got %v", err)
			}
			if err := update(t, svc, repo, "req-unconfirmed", id, model.ReqTypeUpdateIdentity, c.mutate); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
				t.Fatalf("an acceptance without the confirmation must be refused, got %v", err)
			}
			if got := validWRPRCs(t, repo, id); len(got) != 0 {
				t.Fatalf("a certificate was issued without the confirmation: %+v", got)
			}
			if reg, _ := repo.GetWRP(id); len(reg.Services) != 1 || reg.Services[0].ServiceIdentifier != "srv-01" {
				t.Fatal("the refused acceptance reached the register")
			}
			req := regressionRequest(t, repo, "req-detail", func() model.WalletRelyingParty {
				reg, _ := repo.GetWRP(id)
				p := *reg
				p.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
				c.mutate(&p)
				return p
			}())
			measured, err := svc.UsesUnderMeasure(req)
			if err != nil || len(measured) != 1 {
				t.Fatalf("one certificate under the measure expected, got %+v (%v)", measured, err)
			}
			if m := measured[0]; m.ServiceID != c.onSrv || m.IntendedUseID != c.want || m.WithdrawnServiceID != "srv-01" || m.WithdrawnID != withdrawn || m.WithdrawnBy != "operator1" {
				t.Errorf("the measure must name the service of the withdrawn certificate: %+v", m)
			}
			if err := updateConfirming(t, svc, repo, "req-confirmed", id, model.ReqTypeUpdateIdentity, c.mutate); err != nil {
				t.Fatalf("the confirmed acceptance: %v", err)
			}
			issued := false
			for _, cert := range validWRPRCs(t, repo, id) {
				issued = issued || (cert.ServiceID == c.onSrv && cert.IUseID == c.want)
			}
			if !issued {
				t.Errorf("the confirmed certificate is missing: %+v", validWRPRCs(t, repo, id))
			}
			if !entryByID(t, repo, id, withdrawn).OperatorHold {
				t.Error("the withdrawn certificate must stay withheld")
			}
		})
	}
}

// An organisation with no measure, or whose measures were all lifted, is not asked anything.
func TestMeasure_NoMeasureOrLiftedMeansNoConfirmation(t *testing.T) {
	addService := func(w *model.WalletRelyingParty) {
		w.Services = append(w.Services, serviceWith(w, "srv-02", "auth.org.example", nil))
	}
	t.Run("no measure", func(t *testing.T) {
		svc, repo, _, _, tempDir := setupTestEnvironment(t)
		defer os.RemoveAll(tempDir)
		wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
		register(t, svc, repo, "req-create", wrp)
		if err := update(t, svc, repo, "req-new", wrp.Identifier, model.ReqTypeUpdateIdentity, addService); err != nil {
			t.Fatal(err)
		}
		if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 2 {
			t.Fatalf("want 2 certificates, got %d", n)
		}
	})
	t.Run("measure lifted", func(t *testing.T) {
		svc, repo, id, withdrawn, cleanup := registerWithRevokedUse(t)
		defer cleanup()
		if err := liftHold(t, svc, id, withdrawn, "reviewed"); err != nil {
			t.Fatal(err)
		}
		if err := update(t, svc, repo, "req-new", id, model.ReqTypeUpdateIdentity, addService); err != nil {
			t.Fatalf("a lifted measure must not ask for a confirmation: %v", err)
		}
	})
}

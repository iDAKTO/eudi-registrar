// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

// The world and the vocabulary of steps of the table that states the rule on operator measures once,
// for every path: once an operator has withdrawn a registration certificate, no valid registration
// certificate for that service and intended use (with the old content or any other) exists again
// unless an operator saw the exact content and agreed.
//
// The world is one organisation over a file store, with two service instances on it (two
// replicas) and a clock that only moves forward. A step is one thing somebody does: the declarant
// files a change, an operator decides, the renewal job runs, the second instance does any of these.
// Every step is implemented once, over the real service. The oracle (measure_rule_oracle_test.go)
// reads the stored organisation and what the service publishes after each step; it never looks at
// which code path a step took.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

const (
	worldOrg   = "FR-SIREN-000000109"
	worldUse   = "shared-use" // the use whose certificate the operator withdraws ("use U")
	worldOther = "use-b"      // a harmless second use
	worldSrv   = "srv-01"
	// worldSecondSrv is the service that the change "declare the withheld content in a second
	// service" adds: it has a use with the same identifier as the use U.
	worldSecondSrv = "srv-02"
)

// fakeClock is the clock of both service instances: it only moves forward.
type fakeClock struct {
	mu    sync.Mutex
	start time.Time
	now   time.Time
}

func newFakeClock() *fakeClock {
	t := time.Now().UTC()
	return &fakeClock{start: t, now: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// MoveTo moves the clock to start+d when that is later than now.
func (c *fakeClock) MoveTo(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.start.Add(d); t.After(c.now) {
		c.now = t
	}
}

// measureTemplate is the stored state every scenario starts from: the intermediaries and the
// organisation registered with two uses. Scenarios work on a copy of its directory, so that a
// scenario costs a copy and not a registration.
type measureTemplate struct {
	dir     string
	cfg     *config.Config
	loader  *crypto.CALoader
	baseCfg config.Config
}

// quietLogs silences the service logs for the duration of a (parallel) group of tests.
func quietLogs(t *testing.T) {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
}

func newMeasureTemplate(t *testing.T) *measureTemplate {
	t.Helper()
	dir, err := os.MkdirTemp("", "registrar-measure-rule-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	caDir := filepath.Join(dir, "pki")
	issuance.GenerateTestPKI(t, caDir)
	cfg := &config.Config{
		Paths:    config.PathsConfig{DataDir: dir, CADir: caDir},
		Server:   config.ServerConfig{PublicURL: "https://registrar.example.test"},
		Security: config.SecurityConfig{KEKSecret: "test-kek-passphrase-32bytes-secret!", KeyRetentionDays: 7},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := issuance.NewService(repo, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	registerIntermediaries(t, svc, repo, "000000208", "000000216")
	org := regressionWRP("000000109", "Org", false, "auth.org.example")
	other := org.Services[0].IntendedUses[0]
	other.IntendedUseID = worldOther
	useBContent(&other)
	org.Services[0].IntendedUses = append(org.Services[0].IntendedUses, other)
	register(t, svc, repo, "req-create", org)
	// The operator withdraws the registration certificate of the use U: every scenario starts there.
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, org.Identifier) {
		if c.IUseID == worldUse {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatal("the certificate of the use was not issued")
	}
	if err := svc.RevokeCertificateWithReason(org.Identifier, withdrawn, "cessationOfOperation", "withdrawn by the scenario", "operator1"); err != nil {
		t.Fatal(err)
	}
	return &measureTemplate{dir: dir, cfg: cfg, loader: loader}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.Walk(from, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		// The keys of the authorities are read once, from the template.
		if rel == "pki" {
			return filepath.SkipDir
		}
		target := filepath.Join(to, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copying the template: %v", err)
	}
}

// measureWorld is one scenario: the organisation, two instances of the service on one store, the
// requests held for an operator, and what the oracle remembers.
type measureWorld struct {
	t      *testing.T
	dir    string
	repo   repository.Repository
	cfg    *config.Config
	loader *crypto.CALoader
	clock  *fakeClock
	a, b   *issuance.Service
	// replicaUsed is set once the second instance did something: the registry file on disk is then
	// a cache of whichever instance wrote last, not a statement about the store.
	replicaUsed bool

	pending []*model.Request
	reqSeq  int
	// earlierDigest is the digest of the page of the lift as it was before any step, and earlierShown
	// the content that page showed.
	earlierDigest string
	earlierShown  []string

	obs *oracle
}

// newMeasureWorld copies the template (the certificate of the use U is withdrawn), starts the
// instances, and starts the oracle on that state.
func newMeasureWorld(t *testing.T, tpl *measureTemplate, replica bool) *measureWorld {
	t.Helper()
	dir, err := os.MkdirTemp("", "registrar-measure-scenario-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	copyTree(t, tpl.dir, dir)
	cfg := *tpl.cfg
	cfg.Paths.DataDir = dir
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock()
	mk := func() *issuance.Service {
		svc, err := issuance.NewServiceWithClock(repo, tpl.loader, &cfg, dir, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		svc.SetCacheTTL(0) // what the service publishes is read again at every look
		return svc
	}
	w := &measureWorld{t: t, dir: dir, repo: repo, cfg: &cfg, loader: tpl.loader, clock: clock}
	w.a = mk()
	if replica {
		// Started before any step: its registry in memory does not follow what the first one does.
		w.b = mk()
	}
	if w.heldCert(worldUse) == nil {
		t.Fatal("the certificate of the use was not withdrawn")
	}
	if p, err := w.a.PreviewCertificateHoldLift(worldOrg, w.heldCert(worldUse).ID); err == nil {
		w.earlierDigest = p.Digest
	}
	w.obs = newOracle(w)
	if c := w.heldCert(worldUse); c != nil {
		w.earlierShown = w.obs.contentOf(c.ServiceID, c.IUseID)
	}
	return w
}

func (w *measureWorld) rec() *model.WalletRelyingParty {
	w.t.Helper()
	r, err := w.repo.GetWRP(worldOrg)
	if err != nil || r == nil {
		w.t.Fatalf("reading the organisation: %v", err)
	}
	return r
}

func (w *measureWorld) nextReq(prefix string) string {
	w.reqSeq++
	return fmt.Sprintf("%s-%d", prefix, w.reqSeq)
}

// heldCert is the latest registration certificate of the use that is under a measure.
func (w *measureWorld) heldCert(use string) *model.CertificateHistoryEntry {
	var out *model.CertificateHistoryEntry
	for _, c := range w.rec().Certificates {
		if c.Type == "WRPRC" && c.OperatorHold && c.IUseID == use {
			cc := c
			out = &cc
		}
	}
	return out
}

// heldCertIn is the latest registration certificate of the use under the given service that is under
// a measure.
func (w *measureWorld) heldCertIn(service, use string) *model.CertificateHistoryEntry {
	var out *model.CertificateHistoryEntry
	for _, c := range w.rec().Certificates {
		if c.Type == "WRPRC" && c.OperatorHold && c.IUseID == use && c.ServiceID == service {
			cc := c
			out = &cc
		}
	}
	return out
}

// validCertIn is the latest valid registration certificate of the use under the given service.
func (w *measureWorld) validCertIn(service, use string) *model.CertificateHistoryEntry {
	var out *model.CertificateHistoryEntry
	for _, c := range w.rec().Certificates {
		if c.Status == "VALID" && c.Type == "WRPRC" && c.IUseID == use && c.ServiceID == service {
			cc := c
			out = &cc
		}
	}
	return out
}

// heldAccessCert is the access certificate under a measure.
func (w *measureWorld) heldAccessCert() *model.CertificateHistoryEntry {
	for _, c := range w.rec().Certificates {
		if c.Type == "WRPAC" && c.OperatorHold {
			cc := c
			return &cc
		}
	}
	return nil
}

// validCert is the latest valid registration certificate of the use, or the valid access
// certificate when use is "WRPAC".
func (w *measureWorld) validCert(use string) *model.CertificateHistoryEntry {
	var out *model.CertificateHistoryEntry
	for _, c := range w.rec().Certificates {
		if c.Status != "VALID" {
			continue
		}
		if (use == "WRPAC" && c.Type == "WRPAC") || (use != "WRPAC" && c.Type == "WRPRC" && c.IUseID == use) {
			cc := c
			out = &cc
		}
	}
	return out
}

// on returns the instance a step runs on.
func (w *measureWorld) on(replica bool) *issuance.Service {
	if replica {
		if w.b == nil {
			w.t.Fatal("the scenario uses the second instance and did not ask for it")
		}
		w.replicaUsed = true
		return w.b
	}
	return w.a
}

// ---- Declarant steps --------------------------------------------------------------------------

// declChange is one change that the declarant files. A transparency change is applied by the system
// when it can be; every other change waits for an operator.
type declChange struct {
	name   string
	typ    string
	mutate func(*model.WalletRelyingParty)
}

func firstService(w *model.WalletRelyingParty) *model.WalletRelyingPartyService {
	if len(w.Services) == 0 {
		return nil
	}
	return &w.Services[0]
}

// useOf returns the use of the first service whose identifier is id, ignoring case.
func useOf(w *model.WalletRelyingParty, id string) *model.IntendedUse {
	s := firstService(w)
	if s == nil {
		return nil
	}
	for i := range s.IntendedUses {
		if strings.EqualFold(s.IntendedUses[i].IntendedUseID, id) {
			return &s.IntendedUses[i]
		}
	}
	return nil
}

// withdrawnUseContent is the content the use U had when it was registered.
func withdrawnUseContent() model.IntendedUse {
	return regressionWRP("000000109", "Org", false).Services[0].IntendedUses[0]
}

var declarantChanges = []declChange{
	{"edit the purpose of the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.Purpose = []model.LanguageString{{Lang: "en", Value: "Purpose written while withheld"}}
		}
	}},
	{"edit the attributes of the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.Credentials = append(append([]model.Credential{}, u.Credentials...),
				model.Credential{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"birthdate"}}}})
		}
	}},
	{"edit the privacy policy of the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.PrivacyPolicy = model.Policy{PolicyURI: "https://support.example/other-privacy"}
		}
	}},
	{"edit another use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldOther); u != nil {
			u.Purpose = []model.LanguageString{{Lang: "en", Value: "Newsletter, reworded"}}
		}
	}},
	{"edit a field of the service", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			s.ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Described again"}}
		}
	}},
	{"edit a field of the organisation that the token carries", model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "Org renamed"
	}},
	{"add an intermediary", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = []string{"FR-SIREN-000000208"}
	}},
	{"switch to another intermediary", model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = []string{"FR-SIREN-000000216"}
	}},
	{"remove the intermediaries", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = nil
	}},
	{"remove the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			var keep []model.IntendedUse
			for _, u := range s.IntendedUses {
				if !strings.EqualFold(u.IntendedUseID, worldUse) {
					keep = append(keep, u)
				}
			}
			s.IntendedUses = keep
		}
	}},
	{"declare the withheld use again with its old content", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil && useOf(w, worldUse) == nil {
			s.IntendedUses = append(append([]model.IntendedUse{}, s.IntendedUses...), withdrawnUseContent())
		}
	}},
	{"rename the withheld use by case", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.IntendedUseID = strings.ToUpper(u.IntendedUseID)
		}
	}},
	{"declare the withheld content under another identifier", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			u := withdrawnUseContent()
			u.IntendedUseID = "shared-use-b"
			s.IntendedUses = append(append([]model.IntendedUse{}, s.IntendedUses...), u)
		}
	}},
	{"deactivate the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.Status = "INACTIVE"
		}
	}},
	{"reactivate the withheld use", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if u := useOf(w, worldUse); u != nil {
			u.Status = "ACTIVE"
		}
	}},
	{"deactivate the service", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			s.Status = "INACTIVE"
		}
	}},
	{"reactivate the service", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			s.Status = "ACTIVE"
		}
	}},
	{"declare the withheld content in a second service", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if len(w.Services) == 1 {
			second := w.Services[0]
			second.ServiceIdentifier = "srv-02"
			second.DNSNames = append([]string{}, w.Services[0].DNSNames...)
			second.IntendedUses = []model.IntendedUse{withdrawnUseContent()}
			w.Services = append(append([]model.WalletRelyingPartyService{}, w.Services...), second)
		}
	}},
	{"use both intermediaries", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.UsesIntermediaries = []string{"FR-SIREN-000000208", "FR-SIREN-000000216"}
	}},
	{"rename the service identifier", model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		if s := firstService(w); s != nil {
			s.ServiceIdentifier = "srv-renamed"
		}
	}},
	{"declare a provider service", model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		if len(w.Services) == 1 {
			prov := w.Services[0]
			prov.ServiceIdentifier = "srv-provider"
			prov.DNSNames = append([]string{}, w.Services[0].DNSNames...)
			prov.Entitlements = []string{"PID_Provider"}
			prov.ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}}
			prov.IntendedUses = nil
			w.Services = append(append([]model.WalletRelyingPartyService{}, w.Services...), prov)
		}
	}},
}

// deepProposal copies the registered record so that a mutation does not reach it.
func deepProposal(reg *model.WalletRelyingParty) model.WalletRelyingParty {
	p := *reg
	p.Services = make([]model.WalletRelyingPartyService, len(reg.Services))
	for i, s := range reg.Services {
		p.Services[i] = s
		p.Services[i].IntendedUses = append([]model.IntendedUse{}, s.IntendedUses...)
		p.Services[i].Entitlements = append([]string{}, s.Entitlements...)
	}
	p.UsesIntermediaries = append([]string{}, reg.UsesIntermediaries...)
	return p
}

// held reports whether an error means that the workflow holds the change for an operator.
func held(err error) bool {
	return errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) || errors.Is(err, issuance.ErrReissueBudgetExceeded)
}

// file files a change of the declarant. A transparency change is applied at once by the system,
// and held for an operator when the service refuses it as a held change; any other change is held.
func (w *measureWorld) file(svc *issuance.Service, c declChange) {
	w.t.Helper()
	reg := w.rec()
	prop := deepProposal(reg)
	c.mutate(&prop)
	req := regressionRequest(w.t, w.repo, w.nextReq("req"), prop)
	req.Type = c.typ
	req.InitDomainValidationsWithExisting(reg)
	validateAllDomains(req)
	saveValidated(w.t, w.repo, req)
	req.SetBase(reg)
	if c.typ != model.ReqTypeUpdateTransparency {
		w.pending = append(w.pending, req)
		return
	}
	req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED", DecidedAt: w.clock.Now()}
	if err := svc.ApplyAcceptedRequest(req, "declarant1"); held(err) {
		w.pending = append(w.pending, req)
	}
}

// ---- Operator steps ---------------------------------------------------------------------------

// withdraw has an operator withdraw the valid certificate of a use ("WRPAC" for the access
// certificate), with a reason code.
func (w *measureWorld) withdraw(svc *issuance.Service, use, code string) {
	w.t.Helper()
	c := w.validCert(use)
	if c == nil {
		return
	}
	_ = svc.RevokeCertificateWithReason(worldOrg, c.ID, code, "withdrawn by the scenario", "operator1")
}

// withdrawIn has an operator withdraw the valid certificate of a use under a given service.
func (w *measureWorld) withdrawIn(svc *issuance.Service, service, use, code string) {
	w.t.Helper()
	c := w.validCertIn(service, use)
	if c == nil {
		return
	}
	_ = svc.RevokeCertificateWithReason(worldOrg, c.ID, code, "withdrawn by the scenario", "operator1")
}

// liftMode says what digest the operator carries back.
type liftMode int

const (
	liftWithPageDigest liftMode = iota
	liftWithEarlierDigest
	liftWithoutDigest
)

// lift lifts the measure on the certificate of a use ("WRPAC" for the access certificate). The
// operator who lifts with the digest of a page has seen the content of that page and agreed to it:
// the oracle is told what the page showed.
func (w *measureWorld) lift(svc *issuance.Service, use string, mode liftMode) {
	w.t.Helper()
	var c *model.CertificateHistoryEntry
	if use == "WRPAC" {
		c = w.heldAccessCert()
	} else {
		c = w.heldCert(use)
	}
	w.liftCert(svc, c, mode)
}

// liftIn lifts the measure on the certificate of a use under a given service.
func (w *measureWorld) liftIn(svc *issuance.Service, service, use string, mode liftMode) {
	w.t.Helper()
	w.liftCert(svc, w.heldCertIn(service, use), mode)
}

func (w *measureWorld) liftCert(svc *issuance.Service, c *model.CertificateHistoryEntry, mode liftMode) {
	w.t.Helper()
	if c == nil {
		return
	}
	digest := ""
	if c.Type == "WRPRC" {
		switch mode {
		case liftWithPageDigest:
			if p, err := svc.PreviewCertificateHoldLift(worldOrg, c.ID); err == nil {
				digest = p.Digest
			}
		case liftWithEarlierDigest:
			digest = w.earlierDigest
		}
	}
	shown := w.obs.contentOf(c.ServiceID, c.IUseID)
	if mode == liftWithEarlierDigest {
		shown = w.earlierShown
	}
	err := svc.LiftCertificateHold(worldOrg, c.ID, "reviewed by the scenario", "operator1", digest)
	if c.Type == "WRPRC" && err == nil {
		w.obs.lift(c.ServiceID, c.IUseID, shown...)
	}
}

// decide is the decision of an operator on the oldest request held for them. With confirm they tick
// every use under a measure that the review page lists; the oracle is told what that page showed.
// A request that is out of date is rebased on the register, as the operator's page does.
func (w *measureWorld) decide(svc *issuance.Service, confirm bool) {
	w.t.Helper()
	if len(w.pending) == 0 {
		return
	}
	req := w.pending[len(w.pending)-1]
	w.pending = w.pending[:len(w.pending)-1]
	for attempt := 0; attempt < 2; attempt++ {
		req.Decision = &model.Decision{DecidedBy: "operator1", Outcome: "ACCEPTED", DecidedAt: w.clock.Now()}
		var opts []issuance.ApplyOption
		if confirm {
			measured, err := svc.UsesUnderMeasure(req)
			if err != nil {
				return
			}
			var ids []string
			for _, m := range measured {
				ids = append(ids, m.ID())
				w.obs.confirm(m.ServiceID, m.IntendedUseID, m.ContentDigest)
			}
			opts = append(opts, issuance.ConfirmUsesUnderMeasure(ids...))
		}
		err := svc.ApplyAcceptedRequestWithOptions(req, "operator1", opts...)
		if errors.Is(err, issuance.ErrStaleRequest) {
			req.SetBase(w.rec())
			continue
		}
		return
	}
}

// closeHeld ends the oldest held request without applying it: refused, or abandoned by the declarant.
func (w *measureWorld) closeHeld(status string) {
	w.t.Helper()
	if len(w.pending) == 0 {
		return
	}
	req := w.pending[len(w.pending)-1]
	w.pending = w.pending[:len(w.pending)-1]
	if stored, err := w.repo.GetRequest(req.RequestID); err == nil && stored != nil {
		stored.Status = status
		_ = w.repo.SaveRequest(stored)
	}
}

// ---- Life cycle -------------------------------------------------------------------------------

func hasValidCertificate(r *model.WalletRelyingParty) bool {
	for _, c := range r.Certificates {
		if c.Status == "VALID" {
			return true
		}
	}
	return false
}

// setStatusStored writes the status of the organisation as the portal's lifecycle does.
func (w *measureWorld) setStatusStored(status string) error {
	cur, err := w.repo.GetWRP(worldOrg)
	if err != nil || cur == nil {
		return fmt.Errorf("reading the organisation: %v", err)
	}
	if status != model.WRPStatusRegistered && hasValidCertificate(cur) {
		return issuance.ErrCertificatesIssuedMeanwhile
	}
	c := cur.Clone()
	c.Status = status
	for i := range c.Services {
		c.Services[i].Status = status
	}
	return w.repo.SaveWRP(c)
}

// suspend and cancel revoke every certificate and record the status in one critical section of the
// service, as the lifecycle of the portal does (it is the same function for an operator and for the
// organisation itself).
func (w *measureWorld) end(svc *issuance.Service, status string) {
	w.t.Helper()
	cur := model.CanonicalWRPStatus(w.rec().Status)
	if cur == model.WRPStatusCancelled || (status == model.WRPStatusSuspended && cur != model.WRPStatusRegistered) {
		return
	}
	_ = svc.RevokeAllForWRPThen(worldOrg, "ended by the scenario", "operator1", func() error {
		return w.setStatusStored(status)
	})
}

func (w *measureWorld) resume(svc *issuance.Service) {
	w.t.Helper()
	_ = svc.ResumeWRPAndIssueNewCertificates(worldOrg, "operator1")
}

// resumeNotRecorded is a resumption that could not be recorded: the portal revokes what the
// resumption issued and puts the organisation back to suspended.
func (w *measureWorld) resumeNotRecorded(svc *issuance.Service) {
	w.t.Helper()
	if err := svc.ResumeWRPAndIssueNewCertificates(worldOrg, "operator1"); err != nil {
		return
	}
	if err := svc.RevokeAllForWRP(worldOrg, "Resumption not recorded", "operator1"); err != nil {
		return
	}
	_ = w.setStatusStored(model.WRPStatusSuspended)
}

// ---- Time and other jobs ----------------------------------------------------------------------

// renew moves the clock to a point of the life of the certificates and runs the renewal job.
func (w *measureWorld) renew(svc *issuance.Service, at time.Duration) {
	w.t.Helper()
	w.clock.MoveTo(at)
	_, _ = svc.RenewRegistrationCertificates(context.Background())
}

// expireAccessCertificate makes the stored access certificate of the organisation end in the past,
// as happens in life when its year is over and nothing renews it in the background.
func (w *measureWorld) expireAccessCertificate() {
	w.t.Helper()
	cur := w.rec()
	c := cur.Clone()
	for i := range c.Certificates {
		if c.Certificates[i].Type == "WRPAC" && c.Certificates[i].Status == "VALID" {
			c.Certificates[i].ExpiresAt = time.Now().Add(-time.Hour)
		}
	}
	if err := w.repo.SaveWRP(c); err != nil {
		w.t.Fatalf("expiring the access certificate: %v", err)
	}
}

// seed is the start-up seeding run again.
func (w *measureWorld) seed(svc *issuance.Service) {
	w.t.Helper()
	_ = issuance.SeedRealCertificates(svc, w.repo, w.loader, w.cfg)
}

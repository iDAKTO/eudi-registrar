// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

// The oracle of the rule on operator measures. It is written from data: the stored organisation
// (its certificate history, the tokens stored with it), what the service publishes (CRL and status
// list) and the registry file, and the consents that the steps of an operator record when they act.
//
// What "an operator saw the exact content and agreed" is, as seen from a test: the digest of the
// content of a certificate (crypto.WRPRCContentDigest, recorded on the history entry and
// recomputed from the stored token) equals a digest that an operator was shown on the page they
// acted on, namely the page of a lift or the review page of a held change that they confirmed.

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

type oracle struct {
	w *measureWorld
	// seen holds the identifiers of the registration certificates already examined.
	seen map[string]bool
	// withdrawn holds the uses (service and use, lower case) on which a measure was seen and no
	// certificate with a consented content has been issued since.
	withdrawn map[string]bool
	// lifted holds, per use, the digests of the contents that an operator saw on the page of a lift and
	// lifted the measure for: a certificate with such a content may be issued from then on.
	lifted map[string]map[string]bool
	// confirmed holds, per use, the digests of the contents that an operator confirmed on the review page
	// of a change. A confirmation is the consent of the application that follows it, which is the
	// step that records it: stepConfirmed is emptied after every step. The register may carry a
	// confirmed content for a use whose certificate is withdrawn; a certificate is not issued for it.
	confirmed     map[string]map[string]bool
	stepConfirmed map[string]map[string]bool
	// heldSeen holds the identifiers of the certificates already seen under a measure. A measure that
	// is new for a use makes the oracle forget what was consented to for that use: a content that an
	// operator agreed to before is not agreed to again by a later withdrawal.
	heldSeen map[string]bool
	// baseline holds, per use whose certificate is under a measure, the digests of the content the
	// register has for it: that content does not change while the measure stands, unless an
	// operator confirmed the change.
	baseline map[string]map[string]bool
	prev     *model.WalletRelyingParty

	idxOwner      map[int]string
	everIdx       map[int]bool
	everSerial    map[string]bool
	lastCRLNumber int64

	cancelled     bool
	cancelledSize int
}

func useKey(service, use string) string {
	return strings.ToLower(strings.TrimSpace(service)) + "|" + strings.ToLower(strings.TrimSpace(use))
}

func newOracle(w *measureWorld) *oracle {
	o := &oracle{
		w:         w,
		seen:      map[string]bool{},
		withdrawn: map[string]bool{},
		lifted:    map[string]map[string]bool{},
		confirmed: map[string]map[string]bool{},
		baseline:  map[string]map[string]bool{},
		heldSeen:  map[string]bool{},

		stepConfirmed: map[string]map[string]bool{},
		idxOwner:      map[int]string{},
		everIdx:       map[int]bool{},
		everSerial:    map[string]bool{},
	}
	rec := w.rec()
	for _, c := range rec.Certificates {
		if c.Type == "WRPRC" {
			o.seen[c.ID] = true
		}
	}
	o.discover(rec)
	o.prev = rec
	// The first look at the lists and the tokens only records them.
	_ = o.check()
	return o
}

func addDigests(set map[string]map[string]bool, key string, digests []string) {
	if set[key] == nil {
		set[key] = map[string]bool{}
	}
	for _, d := range digests {
		if d != "" {
			set[key][d] = true
		}
	}
}

// lift records that an operator saw these contents on the page of a lift of the use, and lifted.
func (o *oracle) lift(service, use string, digests ...string) {
	addDigests(o.lifted, useKey(service, use), digests)
}

// confirm records that an operator confirmed these contents on the review page of a change.
func (o *oracle) confirm(service, use string, digests ...string) {
	k := useKey(service, use)
	addDigests(o.confirmed, k, digests)
	addDigests(o.stepConfirmed, k, digests)
}

func (o *oracle) consented(service, use, digest string) bool {
	k := useKey(service, use)
	return digest != "" && (o.lifted[k][digest] || o.stepConfirmed[k][digest])
}

// contentOf is what a page of the lift shows for the use in the register as it is now: the digest
// of the content of the certificate of each intermediary the organisation uses (or the single one
// when it uses none).
func (o *oracle) contentOf(serviceID, useID string) []string {
	rec := o.w.rec()
	var intermediaries []*model.WalletRelyingParty
	seen := map[string]bool{}
	for _, id := range rec.UsesIntermediaries {
		if seen[id] {
			continue
		}
		seen[id] = true
		iw, err := o.w.repo.GetWRP(id)
		if err != nil || iw == nil {
			return nil
		}
		intermediaries = append(intermediaries, iw)
	}
	if len(intermediaries) == 0 {
		intermediaries = []*model.WalletRelyingParty{nil}
	}
	var out []string
	for i := range rec.Services {
		srv := rec.Services[i]
		if srv.ServiceIdentifier != serviceID {
			continue
		}
		for _, interm := range intermediaries {
			if useID == "" {
				if d, err := crypto.WRPRCContentDigest(rec, &srv, nil, interm); err == nil {
					out = append(out, d)
				}
				continue
			}
			for j := range srv.IntendedUses {
				u := srv.IntendedUses[j]
				if u.IntendedUseID != useID || !(u.Status == "ACTIVE" || u.Status == "") {
					continue
				}
				if d, err := crypto.WRPRCContentDigest(rec, &srv, &u, interm); err == nil {
					out = append(out, d)
				}
			}
		}
	}
	return out
}

func (o *oracle) discover(rec *model.WalletRelyingParty) {
	for _, c := range rec.Certificates {
		if c.Type == "WRPRC" && c.OperatorHold {
			k := useKey(c.ServiceID, c.IUseID)
			o.withdrawn[k] = true
			if !o.heldSeen[c.ID] {
				o.heldSeen[c.ID] = true
				delete(o.lifted, k)
				delete(o.confirmed, k)
			}
		}
	}
}

func validStatus(s string) bool { return s == "VALID" || s == "EXPIRING" }

func (o *oracle) token(rec *model.WalletRelyingParty, id string) string {
	raw, err := o.w.repo.GetWRPRCJWS(rec.Identifier, id)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// tokenIndex reads the status list position from a stored token.
func tokenIndex(token string) (int, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, false
	}
	var p map[string]any
	if json.Unmarshal(raw, &p) != nil {
		return 0, false
	}
	idx, _, err := crypto.ParseWRPRCStatus(p["status"])
	if err != nil {
		return 0, false
	}
	return idx, true
}

// check reads the stored organisation and what is published, and returns every way in which they
// break the rule, the lists or the life cycle. It also updates what the oracle remembers.
func (o *oracle) check() []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	w := o.w
	pre, post := o.prev, w.rec()
	o.discover(pre)
	o.discover(post)
	holdBefore := false
	for _, c := range pre.Certificates {
		if c.Type == "WRPRC" && c.OperatorHold {
			holdBefore = true
		}
	}

	// 1. The rule: a certificate issued while a measure stands needs the consent of an operator.
	digestOf := map[string]string{}
	issuedFor := map[string]bool{}
	for i, e := range post.Certificates {
		if e.Type != "WRPRC" || o.seen[e.ID] {
			continue
		}
		o.seen[e.ID] = true
		tok := o.token(post, e.ID)
		if tok == "" {
			continue
		}
		d, err := crypto.WRPRCTokenContentDigest(tok)
		if err != nil {
			add("the stored token of certificate %s cannot be read back: %v", e.ID, err)
			continue
		}
		digestOf[e.ID] = d
		if e.ContentDigest != d {
			add("the digest recorded on certificate %s (%q) is not the digest of its token (%q): the record does not say what was signed", e.ID, e.ContentDigest, d)
		}
		k := useKey(e.ServiceID, e.IUseID)
		switch {
		case o.withdrawn[k]:
			if !o.consented(e.ServiceID, e.IUseID, d) {
				add("a certificate for withdrawn use %q of service %q was issued (id %s) with content that no operator saw and agreed to: the rule on measures is broken", e.IUseID, e.ServiceID, e.ID)
			}
			issuedFor[k] = true
		case holdBefore:
			if !o.consented(e.ServiceID, e.IUseID, d) && !o.pureRenewal(post, i, d) {
				add("a certificate for use %q of service %q was issued (id %s) while a measure stood on the organisation, with content that is neither a pure renewal nor confirmed by an operator", e.IUseID, e.ServiceID, e.ID)
			}
		}
	}
	for k := range issuedFor {
		// A certificate with the content an operator agreed to was issued: the measure has done its work.
		if o.allConsented(post, k, digestOf) {
			delete(o.withdrawn, k)
		}
	}

	// 2. A valid certificate for the very use (the identifier, to the letter) that has a certificate
	// under a measure, issued after it. Another identifier is another use, which an operator may
	// confirm.
	for i, e := range post.Certificates {
		if e.Type != "WRPRC" || !validStatus(e.Status) {
			continue
		}
		for j := 0; j < i; j++ {
			h := post.Certificates[j]
			if h.Type == "WRPRC" && h.OperatorHold && h.ServiceID == e.ServiceID && h.IUseID == e.IUseID {
				add("certificate %s for use %q is valid although certificate %s of the same use is still under a measure: a measure is lifted by an operator, and nothing else brings the use back", e.ID, e.IUseID, h.ID)
			}
		}
	}

	// 3. The register does not change the content of a use whose certificate is under a measure,
	// unless an operator confirmed the change.
	standing := map[string][2]string{}
	for _, c := range post.Certificates {
		if c.Type == "WRPRC" && c.OperatorHold {
			standing[useKey(c.ServiceID, c.IUseID)] = [2]string{c.ServiceID, c.IUseID}
		}
	}
	for k := range o.baseline {
		if _, ok := standing[k]; !ok {
			delete(o.baseline, k)
		}
	}
	for k, su := range standing {
		now := o.contentOf(su[0], su[1])
		if o.baseline[k] == nil {
			addDigests(o.baseline, k, now)
			continue
		}
		for _, d := range now {
			if !o.baseline[k][d] && !o.confirmed[k][d] {
				add("the register changed the content of use %q while its certificate is under a measure, and no operator confirmed the change: the content that a lift would sign is one that no operator saw", su[1])
			}
		}
	}

	// 4. What is published.
	out = append(out, o.checkPublished(post)...)

	// 5. Life cycle.
	status := model.CanonicalWRPStatus(post.Status)
	if status == model.WRPStatusSuspended || status == model.WRPStatusCancelled {
		for _, c := range post.Certificates {
			if validStatus(c.Status) {
				add("the organisation is %s and certificate %s (%s) is still valid in the record", strings.ToLower(status), c.ID, c.Type)
			}
		}
	}
	if o.cancelled {
		if status != model.WRPStatusCancelled {
			add("the organisation was cancelled and is now %s: a cancellation is final", status)
		}
		if len(post.Certificates) > o.cancelledSize {
			add("a certificate was issued after the cancellation (%d certificates in the history, %d at the cancellation)", len(post.Certificates), o.cancelledSize)
		}
	} else if status == model.WRPStatusCancelled {
		o.cancelled, o.cancelledSize = true, len(post.Certificates)
	}
	o.prev = post
	o.stepConfirmed = map[string]map[string]bool{}
	return out
}

func (o *oracle) allConsented(post *model.WalletRelyingParty, k string, digestOf map[string]string) bool {
	for _, e := range post.Certificates {
		if e.Type == "WRPRC" && useKey(e.ServiceID, e.IUseID) == k {
			if d, ok := digestOf[e.ID]; ok && !o.consented(e.ServiceID, e.IUseID, d) {
				return false
			}
		}
	}
	return true
}

// pureRenewal reports whether the certificate at position i of the history has exactly the content
// of an earlier certificate for the same service, use and intermediary that was not under a measure.
func (o *oracle) pureRenewal(rec *model.WalletRelyingParty, i int, digest string) bool {
	e := rec.Certificates[i]
	for j := 0; j < i; j++ {
		p := rec.Certificates[j]
		if p.Type == "WRPRC" && !p.OperatorHold && p.ServiceID == e.ServiceID && p.IUseID == e.IUseID && p.IntermediaryID == e.IntermediaryID && p.ContentDigest == digest {
			return true
		}
	}
	return false
}

func (o *oracle) checkPublished(rec *model.WalletRelyingParty) []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	w := o.w

	// Status list.
	published := map[int]bool{}
	jwt := w.a.GetStatusList()
	if indices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(jwt); err != nil {
		add("the published status list cannot be read: %v", err)
	} else {
		for _, i := range indices {
			published[i] = true
		}
	}
	for _, c := range rec.Certificates {
		if c.Type != "WRPRC" {
			continue
		}
		idx, ok := tokenIndex(o.token(rec, c.ID))
		if !ok {
			continue
		}
		if owner, dup := o.idxOwner[idx]; dup && owner != c.ID {
			add("status list position %d belongs to two tokens (%s and %s): the revocation of one would revoke the other", idx, owner, c.ID)
		}
		o.idxOwner[idx] = c.ID
		switch {
		case c.Status == "REVOKED" && !published[idx]:
			what := "revoked"
			if c.OperatorHold {
				what = "withheld by a measure"
			}
			add("certificate %s (%s) is %s in the record and the published status list says it is valid (position %d)", c.ID, c.IUseID, what, idx)
		case validStatus(c.Status) && published[idx]:
			add("certificate %s (%s) is valid in the record and the published status list says it is revoked (position %d)", c.ID, c.IUseID, idx)
		}
	}
	for idx := range o.everIdx {
		if !published[idx] {
			add("status list position %d was published as revoked and is published as valid again", idx)
		}
	}
	for idx := range published {
		o.everIdx[idx] = true
	}

	// Revocation list.
	serials := map[string]bool{}
	if der := w.a.GetCRL(); len(der) > 0 {
		rl, err := x509.ParseRevocationList(der)
		if err != nil {
			add("the published revocation list cannot be read: %v", err)
		} else {
			for _, e := range rl.RevokedCertificateEntries {
				serials[e.SerialNumber.String()] = true
			}
			if rl.Number != nil {
				if n := rl.Number.Int64(); n < o.lastCRLNumber {
					add("the revocation list number went from %d down to %d", o.lastCRLNumber, n)
				} else {
					o.lastCRLNumber = n
				}
			}
		}
	}
	expiry := map[string]bool{}
	for _, c := range rec.Certificates {
		if c.Type != "WRPAC" {
			continue
		}
		n, ok := new(big.Int).SetString(strings.TrimPrefix(c.SerialHex, "0x"), 16)
		if !ok {
			continue
		}
		s := n.String()
		expired := c.ExpiresAt.Before(w.clock.Now())
		if expired {
			expiry[s] = true
		}
		switch {
		case c.Status == "REVOKED" && !serials[s] && !expired:
			what := "revoked"
			if c.OperatorHold {
				what = "withheld by a measure"
			}
			add("access certificate %s is %s in the record and absent from the published revocation list", c.SerialHex, what)
		case validStatus(c.Status) && serials[s]:
			add("access certificate %s is valid in the record and the published revocation list revokes it", c.SerialHex)
		}
	}
	for s := range o.everSerial {
		if !serials[s] && !expiry[s] {
			add("serial %s was published as revoked and is published as valid again", s)
		}
	}
	for s := range serials {
		o.everSerial[s] = true
	}

	// The registry that the service keeps (read from its file): a token revoked in the record is
	// revoked there too. With two instances the file belongs to whichever wrote last.
	if !w.replicaUsed {
		if data, err := os.ReadFile(filepath.Join(w.dir, "status", "status_list_registry.json")); err == nil {
			var reg issuance.StatusListRegistry
			if json.Unmarshal(data, &reg) == nil {
				status := map[string]string{}
				for _, c := range rec.Certificates {
					status[c.ID] = c.Status
				}
				for _, e := range reg.Entries {
					if e.WRPID == rec.Identifier && !e.Revoked && status[e.WRPRCID] == "REVOKED" {
						add("the status registry says valid for token %s whose record is revoked", e.WRPRCID)
					}
				}
			}
		}
	}
	return out
}

// assertMeasureInvariant fails the test when the stored organisation, or what the service
// publishes, breaks the rule on measures, the published lists or the life cycle. Every scenario
// calls it after every step.
func assertMeasureInvariant(t testing.TB, o *oracle, after string) {
	t.Helper()
	for _, v := range o.check() {
		t.Errorf("after %q: %s", after, v)
	}
}

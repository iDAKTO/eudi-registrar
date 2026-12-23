// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"reflect"
	"strings"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// ErrStatusListFull is returned when the next status list index does not fit in the status list:
// a registration certificate issued with it could never be shown as revoked.
var ErrStatusListFull = errors.New("the status list is full")

// ErrReissueBudgetExceeded is returned when a change that is applied without review would issue
// more registration certificates than the organisation may obtain in 24 hours without review. The
// change is not lost: the caller holds it for an operator (workflow.HoldForReview).
var ErrReissueBudgetExceeded = errors.New("too many registration certificates were issued for this organisation in the last 24 hours")

// ErrNewUseUnderOperatorMeasure is returned by every application (a change applied without review, an
// accepted request, a resumption, whatever the route) that would issue or re-issue a registration
// certificate while the organisation has a certificate under an operator measure, unless the
// certificate is a pure renewal (same content as the one it replaces) or the caller confirmed it
// (ConfirmUsesUnderMeasure). The rule rests on the content of the certificate, not on its
// identifiers: a declarant could otherwise obtain the content of a withdrawn certificate by declaring
// it under another identifier, on another use, another intermediary or another service. The text of
// the error is stored with held requests and matched by the portal: it is not changed. A change
// applied without review is not lost: the caller holds it for an operator (workflow.HoldForReview),
// who confirms the certificates when accepting it. The certificate that was withdrawn stays
// withdrawn.
var ErrNewUseUnderOperatorMeasure = errors.New("an operator withdrew a registration certificate of this service: a new intended use of it is reviewed by an operator")

// defaultReissueBudget is the number of registration certificates issued for one organisation in
// 24 hours beyond which a change applied without review is refused (wrprc.reissue_budget).
const defaultReissueBudget = 50

// certKey says what a registration certificate is for: a service, an intended use of that service
// (empty for the provider certificate of the service) and the intermediary it is issued through
// (empty when there is none).
type certKey struct {
	ServiceID      string
	IntendedUseID  string
	IntermediaryID string
}

func (e StatusListRecord) key() certKey {
	return certKey{ServiceID: e.ServiceID, IntendedUseID: e.IntendedUseID, IntermediaryID: e.IntermediaryID}
}

// wrprcTarget is one registration certificate that the registered state calls for.
type wrprcTarget struct {
	key          certKey
	service      model.WalletRelyingPartyService
	use          *model.IntendedUse
	intermediary *model.WalletRelyingParty
}

func shortEntitlement(ent string) string {
	ent = strings.TrimSpace(ent)
	if i := strings.LastIndex(ent, "/"); i != -1 {
		return ent[i+1:]
	}
	return ent
}

// holdsVerifierEntitlement reports whether the service holds Service_Provider: only such a service
// gets a certificate per intended use.
func holdsVerifierEntitlement(srv *model.WalletRelyingPartyService) bool {
	for _, ent := range srv.Entitlements {
		if shortEntitlement(ent) == "Service_Provider" {
			return true
		}
	}
	return false
}

// holdsProviderEntitlement reports whether the service holds an entitlement other than
// Service_Provider: such a service gets one provider certificate.
func holdsProviderEntitlement(srv *model.WalletRelyingPartyService) bool {
	for _, ent := range srv.Entitlements {
		if shortEntitlement(ent) != "Service_Provider" {
			return true
		}
	}
	return false
}

func isActiveUse(u *model.IntendedUse) bool {
	return u.Status == "ACTIVE" || u.Status == ""
}

// wrprcTargets lists the registration certificates the organisation is entitled to, one per
// service and active intended use (services holding Service_Provider) and one per service
// holding a provider entitlement, each of them once per intermediary the organisation uses. Every
// declared intermediary must be registered.
func (s *Service) wrprcTargets(wrp *model.WalletRelyingParty) ([]wrprcTarget, error) {
	var intermediaries []*model.WalletRelyingParty
	seenInterm := make(map[string]bool)
	for _, id := range wrp.UsesIntermediaries {
		if seenInterm[id] {
			continue
		}
		seenInterm[id] = true
		iw, err := s.repo.GetWRP(id)
		if err != nil || iw == nil {
			return nil, fmt.Errorf("intermediary %s of %s cannot be read: %v", id, wrp.Identifier, err)
		}
		intermediaries = append(intermediaries, iw)
	}
	if len(intermediaries) == 0 {
		intermediaries = []*model.WalletRelyingParty{nil}
	}

	var targets []wrprcTarget
	seen := make(map[certKey]bool)
	add := func(t wrprcTarget) error {
		if seen[t.key] {
			return fmt.Errorf("two registration certificates would be issued for the same service, intended use and intermediary: %+v", t.key)
		}
		seen[t.key] = true
		targets = append(targets, t)
		return nil
	}
	for i := range wrp.Services {
		srv := wrp.Services[i]
		for _, interm := range intermediaries {
			intermID := ""
			if interm != nil {
				intermID = interm.Identifier
			}
			if holdsVerifierEntitlement(&srv) {
				for j := range srv.IntendedUses {
					if !isActiveUse(&srv.IntendedUses[j]) {
						continue
					}
					use := srv.IntendedUses[j]
					if err := add(wrprcTarget{
						key:          certKey{srv.ServiceIdentifier, use.IntendedUseID, intermID},
						service:      srv,
						use:          &use,
						intermediary: interm,
					}); err != nil {
						return nil, err
					}
				}
			}
			if holdsProviderEntitlement(&srv) {
				if err := add(wrprcTarget{
					key:          certKey{srv.ServiceIdentifier, "", intermID},
					service:      srv,
					intermediary: interm,
				}); err != nil {
					return nil, err
				}
			}
		}
	}
	return targets, nil
}

// findUse returns the intended use of the service with the given identifier.
func findUseOfService(srv *model.WalletRelyingPartyService, id string) *model.IntendedUse {
	if srv == nil {
		return nil
	}
	for i := range srv.IntendedUses {
		if srv.IntendedUses[i].IntendedUseID == id {
			u := srv.IntendedUses[i]
			return &u
		}
	}
	return nil
}

// recordForCertificates is the record as certificates are made from it: the organisation identifier
// of a certificate is computed from the identifiers, so a stored one (an imported record) is not part
// of it. The page of a lift, its checks, the application and the reconciliation all work on this
// form, so that what an operator is shown is what is signed. The argument is not changed.
func recordForCertificates(wrp *model.WalletRelyingParty) *model.WalletRelyingParty {
	if wrp == nil || len(wrp.Identifiers) == 0 || wrp.OrganizationIdentifier == "" {
		return wrp
	}
	c := *wrp
	c.OrganizationIdentifier = ""
	return &c
}

// certificateRecord is the record as certificates are made from it: recordForCertificates, except that
// an organisation identifier stored on the record is kept while the valid access certificate of the
// organisation carries that very value. An imported record can be in that state (its access
// certificate was signed from the record as stored): the registration certificates are then signed
// with the identifier the access certificate has, so that the two name the organisation alike, the
// lift and the renewal can sign under that access certificate, and a change that nobody reviewed does
// not replace it. The stored value goes away when the access certificate is replaced or when the
// identifiers change (updatedCertificateRecord).
func (s *Service) certificateRecord(wrp *model.WalletRelyingParty) *model.WalletRelyingParty {
	stripped := recordForCertificates(wrp)
	if stripped == wrp || s.accessCertificateOrganisation(wrp) != wrp.OrganizationIdentifier {
		return stripped
	}
	return wrp
}

// updatedCertificateRecord is the new state of an organisation as certificates are made from it: the
// organisation identifier of a certificate is computed from the identifiers and the country, except
// that the stored identifier that the registered record kept (certificateRecord) stays while both are
// the same. An accepted change of either names the organisation by what follows from the accepted
// identity: the stored value of an import does not outlive it. A change of the name alone does not
// touch it, since the identifier is not computed from the name.
func (s *Service) updatedCertificateRecord(registered, proposed *model.WalletRelyingParty) *model.WalletRelyingParty {
	updated := recordForCertificates(proposed)
	if registered == nil || registered.OrganizationIdentifier == "" ||
		!reflect.DeepEqual(registered.Identifiers, updated.Identifiers) ||
		!strings.EqualFold(identifierCountry(registered), identifierCountry(updated)) {
		return updated
	}
	c := *updated
	c.OrganizationIdentifier = registered.OrganizationIdentifier
	return &c
}

// identifierCountry is the country that the organisation identifier is computed with
// (WalletRelyingParty.ComputeOrganizationIdentifier).
func identifierCountry(wrp *model.WalletRelyingParty) string {
	if wrp.Country == "" {
		return "FR"
	}
	return wrp.Country
}

// accessCertificateOrganisation reads the organisation identifier of the subject of the valid access
// certificate of the record, "" when it has none that can be read.
func (s *Service) accessCertificateOrganisation(wrp *model.WalletRelyingParty) string {
	cert := s.usableAccessCertificate(wrp)
	if cert == nil {
		return ""
	}
	return certificateOrganisationIdentifier(cert)
}

// usableAccessCertificate is the valid access certificate of the record, read from the store; nil
// when there is none or it cannot be read.
func (s *Service) usableAccessCertificate(wrp *model.WalletRelyingParty) *x509.Certificate {
	serial := s.getActiveWRPACSerial(*wrp)
	if serial == "" {
		return nil
	}
	certBytes, err := s.repo.GetWRPACCert(wrp.Identifier, serial)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(certBytes)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// certificateOrganisationIdentifier reads the organisation identifier of the subject of an access
// certificate.
func certificateOrganisationIdentifier(cert *x509.Certificate) string {
	for _, name := range cert.Subject.Names {
		if name.Type.Equal(crypto.OIDOrganizationIdentifier) {
			if s, ok := name.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// registeredContentMatches reports whether a certificate issued for the registered state still has
// the content the new state would give it. A state in which the certificate could not be issued
// does not match.
func registeredContentMatches(registered *model.WalletRelyingParty, t wrprcTarget, updated *model.WalletRelyingParty) bool {
	if registered == nil {
		return false
	}
	oldSrv := findService(registered, t.key.ServiceID)
	if oldSrv == nil {
		return false
	}
	var oldUse *model.IntendedUse
	if t.key.IntendedUseID != "" {
		if oldUse = findUseOfService(oldSrv, t.key.IntendedUseID); oldUse == nil {
			return false
		}
	}
	oldDigest, err := crypto.WRPRCContentDigest(registered, oldSrv, oldUse, t.intermediary)
	if err != nil {
		return false
	}
	newDigest, err := crypto.WRPRCContentDigest(updated, &t.service, t.use, t.intermediary)
	if err != nil {
		return false
	}
	return oldDigest == newDigest
}

// reconcileWRPRCs compares the active registration certificates of the organisation with the ones
// its new state calls for. It marks as revoked, in entries and in the certificate history of
// updated, every active certificate that no longer matches: one that is no longer called for, one
// whose content changed, one that expires before renewBefore, and any duplicate. It returns the
// certificates that must be issued, the ones that are not issued because an operator revoked them
// and has not lifted the measure, and the keys of the certificates that are pure renewals: replaced
// only because they expire, by a certificate with exactly the content they certified. A key in
// skip is left as it is: its active certificate is not revoked and nothing is issued for it (a
// renewal that an operator must decide, see applyAttempt).
func (s *Service) reconcileWRPRCs(registered, updated *model.WalletRelyingParty, targets []wrprcTarget, entries []StatusListRecord, now, renewBefore time.Time, skip map[certKey]bool) (issue []wrprcTarget, held []certKey, renewed map[certKey]bool) {
	renewed = make(map[certKey]bool)
	desired := make(map[certKey]wrprcTarget, len(targets))
	for _, t := range targets {
		desired[t.key] = t
	}
	kept := make(map[certKey]bool, len(targets))
	revoke := func(e *StatusListRecord, reason string) {
		e.Revoked = true
		e.RevokedAt = &now
		e.Reason = reason
		markWRPRCRevokedInHistory(updated, e.WRPRCID, now)
	}
	for i := range entries {
		e := &entries[i]
		if e.WRPID != updated.Identifier || e.Revoked {
			continue
		}
		t, called := desired[e.key()]
		switch {
		case called && skip[e.key()]:
			kept[e.key()] = true
		case !called:
			revoke(e, "Intended use, service or intermediary removed")
		case kept[e.key()]:
			revoke(e, "Duplicate registration certificate")
		case !registeredContentMatches(registered, t, updated):
			revoke(e, "Certified content changed (replaced by a new WRPRC)")
		case !e.ExpiresAt.IsZero() && e.ExpiresAt.Before(renewBefore):
			revoke(e, "Replaced before it expires")
			if s.sameContentAsIssued(updated, e.WRPRCID, t) {
				renewed[e.key()] = true
			}
		default:
			kept[e.key()] = true
		}
	}
	for _, t := range targets {
		if kept[t.key] {
			continue
		}
		// A certificate that an operator revoked on its own is not issued again by a change of the
		// organisation: the intended use looks as if it had none, but it has been withdrawn.
		if hasOperatorHold(updated, "WRPRC", t.key) {
			held = append(held, t.key)
			continue
		}
		issue = append(issue, t)
	}
	return issue, held, renewed
}

// contentDigestOf is the digest of what the certificate for the target would certify; empty when it
// cannot be computed.
func contentDigestOf(wrp *model.WalletRelyingParty, t wrprcTarget) string {
	d, err := crypto.WRPRCContentDigest(wrp, &t.service, t.use, t.intermediary)
	if err != nil {
		return ""
	}
	return d
}

// issuedDigest returns the digest of what the certificate certified, in the form of the current
// version of the digest. The digest recorded when the certificate was issued is used when it has the
// current version; a digest of another version is computed again from the stored token of the
// certificate. known is false when the certificate has no recorded digest (issued before digests
// were recorded) or when its digest has another version and its token cannot be read.
func (s *Service) issuedDigest(wrp *model.WalletRelyingParty, c model.CertificateHistoryEntry) (digest string, known bool) {
	if c.ContentDigest == "" {
		return "", false
	}
	if v := c.ContentDigestVersion; v == 0 || v == crypto.WRPRCContentDigestVersion {
		return c.ContentDigest, true
	}
	if s.repo == nil {
		return "", false
	}
	token, err := s.repo.GetWRPRCJWS(wrp.Identifier, c.ID)
	if err != nil || len(token) == 0 {
		return "", false
	}
	d, err := crypto.WRPRCTokenContentDigest(string(token))
	if err != nil {
		return "", false
	}
	return d, true
}

// sameContentAsIssued reports whether the certificate with this identifier, as it was issued,
// certified exactly what the target would certify now. The digest recorded at issuance is compared
// (not the registered record: a record can differ from what an older certificate says). A
// certificate issued before digests were recorded has none; the caller has then already checked
// the registered record, which is all there is to compare. A certificate whose digest has another
// version and whose token cannot be read is not the same: nothing proves it.
func (s *Service) sameContentAsIssued(wrp *model.WalletRelyingParty, wrprcID string, t wrprcTarget) bool {
	now := contentDigestOf(wrp, t)
	if now == "" {
		return false
	}
	for _, c := range wrp.Certificates {
		if c.ID == wrprcID && c.Type == "WRPRC" {
			if c.ContentDigest == "" {
				return true
			}
			d, known := s.issuedDigest(wrp, c)
			return known && d == now
		}
	}
	return false
}

// resumedWithSameContent returns the keys of the targets whose most recent certificate in the
// history (revoked by the suspension) certified exactly what the target would certify now. A
// certificate without a recorded digest proves nothing: its key is not in the result.
func (s *Service) resumedWithSameContent(wrp *model.WalletRelyingParty, targets []wrprcTarget) map[certKey]bool {
	out := make(map[certKey]bool)
	for _, t := range targets {
		var last *model.CertificateHistoryEntry
		for i := range wrp.Certificates {
			c := &wrp.Certificates[i]
			if c.Type != "WRPRC" || c.OperatorHold || (certKey{c.ServiceID, c.IUseID, c.IntermediaryID}) != t.key {
				continue
			}
			if last == nil || !c.IssuedAt.Before(last.IssuedAt) {
				last = c
			}
		}
		if last == nil {
			continue
		}
		if d, known := s.issuedDigest(wrp, *last); known && d == contentDigestOf(wrp, t) {
			out[t.key] = true
		}
	}
	return out
}

// changedHeldContent returns the targets withheld by an operator measure whose content, as the
// updated state would certify it, is not the content the registered state gives it: the use is new
// or active again, its fields or its service's, the organisation fields that every certificate
// carries, or the intermediary changed. Nothing is issued for them, but lifting the measure would
// issue that content: it is held for an operator like a certificate that would be issued. A use that
// is removed has no target and is not listed (it issues nothing); the same use declared again
// later is new, and is listed then. Whether the withdrawn certificate recorded a digest does not
// matter: the registered record is what is compared.
func (s *Service) changedHeldContent(registered, updated *model.WalletRelyingParty, targets []wrprcTarget, held []certKey) ([]wrprcTarget, error) {
	if len(held) == 0 {
		return nil, nil
	}
	before := map[certKey]string{}
	if registered != nil {
		old, err := s.wrprcTargets(registered)
		if err != nil {
			return nil, err
		}
		for _, t := range old {
			before[t.key] = contentDigestOf(registered, t)
		}
	}
	heldKeys := make(map[certKey]bool, len(held))
	for _, k := range held {
		heldKeys[k] = true
	}
	var out []wrprcTarget
	for _, t := range targets {
		if !heldKeys[t.key] {
			continue
		}
		after := contentDigestOf(updated, t)
		if b, ok := before[t.key]; !ok || b == "" || after == "" || b != after {
			out = append(out, t)
		}
	}
	return out, nil
}

// MeasuredUse is a registration certificate that an application would issue while an operator
// withdrew a certificate of the organisation and the new certificate is not a pure renewal: the
// operator who accepts the application consents to it explicitly.
type MeasuredUse struct {
	ServiceID      string
	IntendedUseID  string
	IntermediaryID string
	// Changed is true when a certificate for this service and intended use already existed: the
	// new one would carry other content. It is false for a use that has no certificate history.
	Changed bool
	// Withheld is true when the certificate of this very use is itself withheld by a measure: an
	// acceptance then issues nothing for it (only the lift of the measure does), it only accepts
	// the content. It is false when the acceptance issues the certificate.
	Withheld bool
	// The certificate withdrawn on the service that the measure rests on.
	WithdrawnID        string
	WithdrawnServiceID string
	WithdrawnUseID     string
	WithdrawnAt        *time.Time
	WithdrawnBy        string
	Reason             string
	// ReasonCode is the reason code the operator chose when they withdrew the certificate.
	ReasonCode string
	// ContentDigest is the digest of the content the certificate would carry (see
	// crypto.WRPRCContentDigest).
	ContentDigest string
	// Content is what a wallet would read in the certificate, as the page of a lift shows it. It is
	// filled by UsesUnderMeasure, for the clients that confirm without a page (the JSON API).
	Content []LiftField
}

// ID identifies the confirmation: the same value is shown on the review page and sent back. It
// binds what the operator was shown: the use, whether it is new or changed, the certificate that
// was withdrawn, the reason recorded for it and the content that would be issued. A page shown for
// one state is not accepted as the confirmation of another.
func (m MeasuredUse) ID() string {
	h := sha256.New()
	for _, part := range []string{
		m.ServiceID, m.IntendedUseID, m.IntermediaryID,
		fmt.Sprintf("changed=%t", m.Changed),
		m.WithdrawnID, m.ReasonCode, m.Reason, m.ContentDigest,
	} {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

func (m MeasuredUse) describe() string {
	return certKey{m.ServiceID, m.IntendedUseID, m.IntermediaryID}.describe()
}

// measuredIssuances returns the certificates to issue that need an operator's confirmation: while
// the organisation has a registration certificate under an operator measure, every certificate to
// issue that is not a pure renewal (renewed holds the keys of those). A new use, a use whose
// content changed, a use that takes the content of a withdrawn one under another name, a change of
// any field the certificates carry: all of them are listed, whatever the identifiers. An
// organisation with no measure is not affected. The detail is the measure on the same service when
// there is one, otherwise the most recent one.
func measuredIssuances(wrp *model.WalletRelyingParty, issue []wrprcTarget, renewed map[certKey]bool) []MeasuredUse {
	var out []MeasuredUse
	for _, t := range issue {
		if renewed[t.key] {
			continue
		}
		withdrawn := organisationMeasure(wrp, t.key)
		if withdrawn == nil {
			continue
		}
		out = append(out, MeasuredUse{
			ServiceID:          t.key.ServiceID,
			IntendedUseID:      t.key.IntendedUseID,
			IntermediaryID:     t.key.IntermediaryID,
			Changed:            hasCertificateHistory(wrp, t.key),
			Withheld:           hasOperatorHold(wrp, "WRPRC", t.key),
			WithdrawnID:        withdrawn.ID,
			WithdrawnServiceID: withdrawn.ServiceID,
			WithdrawnUseID:     withdrawn.IUseID,
			WithdrawnAt:        withdrawn.RevokedAt,
			WithdrawnBy:        withdrawn.RevokedBy,
			Reason:             withdrawn.RevocationReason,
			ReasonCode:         withdrawn.RevocationReasonCode,
			ContentDigest:      contentDigestOf(wrp, t),
		})
	}
	return out
}

// organisationMeasure returns a registration certificate under an operator measure: one of the key's
// service when there is one, otherwise the most recently withdrawn of the organisation.
func organisationMeasure(wrp *model.WalletRelyingParty, key certKey) *model.CertificateHistoryEntry {
	var best *model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		c := &wrp.Certificates[i]
		if c.Type != "WRPRC" || !c.OperatorHold {
			continue
		}
		if c.ServiceID == key.ServiceID {
			return c
		}
		if best == nil || (c.RevokedAt != nil && (best.RevokedAt == nil || c.RevokedAt.After(*best.RevokedAt))) {
			best = c
		}
	}
	return best
}

// hasCertificateHistory reports whether the organisation was ever issued a registration certificate
// for the service and intended use of the key, through any intermediary.
func hasCertificateHistory(wrp *model.WalletRelyingParty, key certKey) bool {
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.ServiceID == key.ServiceID && c.IUseID == key.IntendedUseID {
			return true
		}
	}
	return false
}

// hasOperatorHold reports whether an operator revoked a certificate of this kind (and, for a
// registration certificate, for this service and intended use, through any intermediary) and has not
// lifted the measure.
func hasOperatorHold(wrp *model.WalletRelyingParty, certType string, key certKey) bool {
	for _, c := range wrp.Certificates {
		if c.Type != certType || !c.OperatorHold {
			continue
		}
		if certType == "WRPAC" || (c.ServiceID == key.ServiceID && c.IUseID == key.IntendedUseID) {
			return true
		}
	}
	return false
}

// sameUseHold reports whether two certificates under a measure are registration certificates of the
// same service and intended use (through intermediaries that may differ).
func sameUseHold(a, b *model.CertificateHistoryEntry) bool {
	return a.Type == "WRPRC" && b.Type == "WRPRC" && a.ServiceID == b.ServiceID && a.IUseID == b.IUseID
}

func markWRPRCRevokedInHistory(wrp *model.WalletRelyingParty, wrprcID string, now time.Time) {
	for i := range wrp.Certificates {
		if wrp.Certificates[i].ID == wrprcID && wrp.Certificates[i].Status != "REVOKED" {
			wrp.Certificates[i].Status = "REVOKED"
			wrp.Certificates[i].RevokedAt = &now
		}
	}
}

// configuredStatusListSize is the size, in entries, the status list is built with at least.
func (s *Service) configuredStatusListSize() int {
	size := 0
	if s.cfg != nil {
		size = s.cfg.WRPRC.StatusListSize
	}
	n, err := crypto.NormalizeStatusListSize(size)
	if err != nil {
		log.Printf("[ERROR] %v: using %d entries", err, crypto.DefaultStatusListSize)
		return crypto.DefaultStatusListSize
	}
	return n
}

// publishedStatusListSize is the size of the status list last published, 0 when there is none. A
// published list is never made smaller, so that indices already handed out stay valid.
func (s *Service) publishedStatusListSize() (int, error) {
	jwt, err := s.lastPublishedStatusListJWT()
	if err != nil || jwt == "" {
		return 0, err
	}
	_, size, err := crypto.ExtractStatusListFromJWT(jwt)
	if err != nil {
		return 0, fmt.Errorf("decoding last published status list: %w", err)
	}
	return size, nil
}

// lastPublishedStatusListJWT returns the last signed status list from the repository, or from the
// cache when there is no repository.
func (s *Service) lastPublishedStatusListJWT() (string, error) {
	if s.repo != nil {
		rec, err := s.repo.GetStatusList("wrprc")
		if err != nil && !errors.Is(err, repository.ErrNotFound) {
			return "", fmt.Errorf("reading last published status list from repository: %w", err)
		}
		if err == nil && rec != nil {
			return rec.CurrentJWT, nil
		}
		return "", nil
	}
	jwt, _ := s.cachedStatusList()
	return jwt, nil
}

// statusListSize is the size the status list is built with now: the configured size, or the size
// of the published list when that one is larger.
func (s *Service) statusListSize() (int, error) {
	size := s.configuredStatusListSize()
	published, err := s.publishedStatusListSize()
	if err != nil {
		return 0, err
	}
	if published > size {
		size = published
	}
	return size, nil
}

// allocateStatusIndex takes the next status list index from the repository's allocator, which is
// the only source of indices. It fails when the index does not fit in the list of listSize entries,
// and logs a warning once 80 % of the list is used.
func (s *Service) allocateStatusIndex(ctx context.Context, listSize int) (int, error) {
	// Positions given back by a change that did not reach the register come first.
	for len(s.freeStatusIdx) > 0 {
		idx := s.freeStatusIdx[0]
		s.freeStatusIdx = s.freeStatusIdx[1:]
		if idx < listSize {
			return idx, nil
		}
	}
	idx, err := s.repo.AllocateStatusListIndex(ctx, fmt.Sprintf("%s/status/wrprc.jwt", s.cfg.Server.PublicURL))
	if err != nil {
		return 0, fmt.Errorf("allocating status list index: %w", err)
	}
	if idx >= listSize {
		log.Printf("[ERROR] The status list is full: index %d does not fit in a list of %d entries. No registration certificate can be issued until wrprc.status_list_size (REGISTRAR_STATUS_LIST_SIZE) is raised", idx, listSize)
		return 0, fmt.Errorf("%w: index %d does not fit in a list of %d entries; raise wrprc.status_list_size", ErrStatusListFull, idx, listSize)
	}
	if (idx+1)*100 >= listSize*80 {
		log.Printf("[WARN] The status list is %d%% used (index %d of %d entries): raise wrprc.status_list_size (REGISTRAR_STATUS_LIST_SIZE) before it is full", (idx+1)*100/listSize, idx, listSize)
	}
	return idx, nil
}

// buildStatusList signs the status list from the revocations known (last published list, stored
// state, registry and the staged entries). The list is as large as statusListSize says, and an
// index that does not fit is an error.
func (s *Service) buildStatusList(ctx context.Context, staged []StatusListRecord) (string, error) {
	revoked, err := s.buildMonotonicStatusListIndices(ctx, staged)
	if err != nil {
		return "", err
	}
	size, err := s.statusListSize()
	if err != nil {
		return "", err
	}
	for _, idx := range revoked {
		if idx >= size {
			log.Printf("[ERROR] A revoked status list index (%d) does not fit in the status list (%d entries)", idx, size)
			return "", fmt.Errorf("%w: revoked index %d does not fit in a list of %d entries", ErrStatusListFull, idx, size)
		}
	}
	return s.issuer.SignStatusList(crypto.ContextWithStatusListSize(ctx, size), s.cfg.Server.PublicURL, revoked)
}

// issuedWithoutReviewCount is the number of registration certificates that changes applied without
// review issued for the organisation since the given time. Certificates issued by an operator's
// decision do not count: the limit protects the status list from changes nobody reviewed.
func issuedWithoutReviewCount(wrp *model.WalletRelyingParty, since time.Time) int {
	n := 0
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.IssuedWithoutReview && !c.IssuedAt.Before(since) {
			n++
		}
	}
	return n
}

func (s *Service) reissueBudget() int {
	if s.cfg != nil && s.cfg.WRPRC.ReissueBudget > 0 {
		return s.cfg.WRPRC.ReissueBudget
	}
	return defaultReissueBudget
}

// isAutoApplied reports whether a request is applied without review: a transparency change that
// the registrar accepted itself.
func isAutoApplied(req *model.Request) bool {
	return req != nil && req.Type == model.ReqTypeUpdateTransparency &&
		req.Decision != nil && req.Decision.DecidedBy == "system"
}

// statusListIssuedAt reads the "iat" claim of a status list token.
func statusListIssuedAt(jwt string) (time.Time, bool) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Iat int64 `json:"iat"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Iat <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Iat, 0).UTC(), true
}

func statusListIssuedAtText(jwt string) string {
	if iat, ok := statusListIssuedAt(jwt); ok {
		return iat.Format(time.RFC3339)
	}
	return "at an unknown time"
}

func (k certKey) describe() string {
	switch {
	case k.IntendedUseID == "" && k.IntermediaryID == "":
		return fmt.Sprintf("service %s", k.ServiceID)
	case k.IntermediaryID == "":
		return fmt.Sprintf("service %s, intended use %s", k.ServiceID, k.IntendedUseID)
	case k.IntendedUseID == "":
		return fmt.Sprintf("service %s, intermediary %s", k.ServiceID, k.IntermediaryID)
	default:
		return fmt.Sprintf("service %s, intended use %s, intermediary %s", k.ServiceID, k.IntendedUseID, k.IntermediaryID)
	}
}

// UsesUnderMeasure lists the registration certificates that accepting the request would issue
// although an operator withdrew a certificate of the organisation, and that are not pure renewals:
// new ones and ones with changed content. It works out the plan the application itself works out
// (same registered record, same status entries). The review page shows them, and the acceptance needs
// a confirmation of each (ConfirmUsesUnderMeasure). Nothing is issued or stored. A creation has none:
// there is no history yet.
func (s *Service) UsesUnderMeasure(req *model.Request) ([]MeasuredUse, error) {
	if req == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.repo.GetWRP(req.Proposed.Identifier)
	if errors.Is(err, repository.ErrNotFound) || (err == nil && existing == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the registered organisation: %w", err)
	}
	existing = s.certificateRecord(existing)
	if err := s.syncOrganisationEntries(existing); err != nil {
		return nil, err
	}
	// The state is prepared as the application prepares it.
	updated := *s.updatedCertificateRecord(existing, &req.Proposed)
	updated.Certificates = append([]model.CertificateHistoryEntry{}, existing.Certificates...)
	targets, err := s.wrprcTargets(&updated)
	if err != nil {
		return nil, fmt.Errorf("listing the registration certificates: %w", err)
	}
	entries := make([]StatusListRecord, len(s.statusRegistry.Entries))
	copy(entries, s.statusRegistry.Entries)
	now := time.Now().UTC()
	issue, held, renewed := s.reconcileWRPRCs(existing, &updated, targets, entries, now, s.now(), nil)
	changedHeld, err := s.changedHeldContent(existing, &updated, targets, held)
	if err != nil {
		return nil, err
	}
	measured := measuredIssuances(&updated, append(append([]wrprcTarget{}, issue...), changedHeld...), renewed)
	all := append(append([]wrprcTarget{}, issue...), changedHeld...)
	for i := range measured {
		for _, t := range all {
			if t.key == (certKey{measured[i].ServiceID, measured[i].IntendedUseID, measured[i].IntermediaryID}) {
				if payload, err := s.previewPayload(&updated, t); err == nil {
					measured[i].Content = liftFields(nil, payload)
				}
				break
			}
		}
	}
	return measured, nil
}

// AccessCertificateBeyondRecord reports whether the valid access certificate of the organisation
// certifies something that the record no longer holds (crypto.WRPACCertifiesBeyond): after a change
// that nobody reviewed, such as the removal of a service, which does not replace the certificate.
// An operator is told on the page of the organisation; a change that an operator accepts replaces it.
func (s *Service) AccessCertificateBeyondRecord(wrpID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return false, err
	}
	cert := s.usableAccessCertificate(wrp)
	if cert == nil {
		return false, nil
	}
	return crypto.WRPACCertifiesBeyond(cert, s.certificateRecord(wrp)), nil
}

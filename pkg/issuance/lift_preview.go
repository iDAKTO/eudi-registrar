// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// ErrLiftDigestRequired is returned when a measure on a registration certificate is lifted without
// the digest of the content the operator was shown.
var ErrLiftDigestRequired = errors.New("lifting a measure on a registration certificate needs the digest of the content to be issued")

// ErrLiftContentChanged is returned when the content that lifting the measure would sign is not the
// content the operator was shown (the record of the organisation changed since the page was
// built). Nothing is issued and the measure stays.
var ErrLiftContentChanged = errors.New("the content to be issued changed since it was shown: read it again before lifting the measure")

// ErrLiftMeasuresChanged is ErrLiftContentChanged for the case where the content to be signed is the
// one that was shown and the measures that the lift clears are not: another operator took or lifted
// a measure on the same use. It satisfies errors.Is(err, ErrLiftContentChanged).
var ErrLiftMeasuresChanged = fmt.Errorf("%w: the measures on this use changed", ErrLiftContentChanged)

// noContentDigest stands for "no certificate would be issued": the use or its service is no longer
// in the record, so lifting the measure issues nothing.
const noContentDigest = "none"

// LiftField is one field a wallet reads from a registration certificate, as the page of a lift
// shows it: what the withdrawn certificate says (when its token is still stored) and what the
// certificate to be signed would say.
type LiftField struct {
	// Key names the field (see LiftFieldKeyOfClaim): the page shows a name for it from the
	// catalogue, operator.wrp.lift_field.<key>.
	Key       string
	Withdrawn string
	ToSign    string
	Changed   bool
}

// LiftTarget is a certificate that lifting the measure would sign (one for each intermediary).
type LiftTarget struct {
	IntermediaryID string
	Fields         []LiftField
}

// LiftPreview is what lifting the measure on a certificate would sign.
type LiftPreview struct {
	CertificateID string
	Type          string
	// Digest is the value the lift must carry: it binds the lift to this content.
	Digest string
	// NothingToSign is true when the record no longer calls for the certificate (the use was
	// removed): lifting the measure issues nothing.
	NothingToSign bool
	// SameAsWithdrawn is true when the content is the one the withdrawn certificate certified.
	SameAsWithdrawn bool
	// WithdrawnShown is true when the withdrawn certificate's own content could be read, so that
	// the differences are known. False for a certificate whose token is not stored: the content to
	// sign is shown without a comparison.
	WithdrawnShown bool
	Targets        []LiftTarget
	// HeldThrough names every measure that the lift clears when the use is withheld through several
	// certificates (the other intermediaries, or an earlier withdrawal that was not lifted): the
	// intermediary of each, or the certificate identifier when it has none. A lift acts on all of
	// them together. It is empty when the measure on this certificate is the only one on the use.
	HeldThrough []string
	// Blocked says why the lift would be refused now (BlockedNoAccessCertificate,
	// BlockedNotRegistered); empty when it can be done. The digest is given all the same.
	Blocked string
}

// The reasons a lift cannot be done now.
const (
	BlockedNoAccessCertificate = "no_access_certificate"
	BlockedNotRegistered       = "not_registered"
)

// liftTargets returns what the lift of the measure on the certificate would issue.
func (s *Service) liftTargets(wrp *model.WalletRelyingParty, c model.CertificateHistoryEntry) ([]wrprcTarget, error) {
	targets, err := s.wrprcTargets(wrp)
	if err != nil {
		return nil, err
	}
	var out []wrprcTarget
	for _, t := range targets {
		if t.key.ServiceID == c.ServiceID && t.key.IntendedUseID == c.IUseID {
			out = append(out, t)
		}
	}
	return out, nil
}

// liftSet returns the measures that lifting the measure on a certificate clears: that one and, for a
// registration certificate, the measures on the same service and use through the other
// intermediaries (or from an earlier withdrawal that was not lifted).
func liftSet(wrp *model.WalletRelyingParty, c model.CertificateHistoryEntry) []model.CertificateHistoryEntry {
	var out []model.CertificateHistoryEntry
	for _, x := range wrp.Certificates {
		if x.OperatorHold && (x.ID == c.ID || sameUseHold(&x, &c)) {
			out = append(out, x)
		}
	}
	return out
}

// liftDigest is the digest that binds a lift to what the operator was shown: the digests of the
// certificates that the lift would issue, one for each intermediary, and the measures that it clears.
// A measure that another operator took on the use after the page was drawn changes the digest, so
// that the lift is refused instead of clearing a measure that nobody who lifts has seen.
func liftDigest(wrp *model.WalletRelyingParty, targets []wrprcTarget, cleared []model.CertificateHistoryEntry) (string, error) {
	content := noContentDigest
	if len(targets) > 0 {
		lines := make([]string, 0, len(targets))
		for _, t := range targets {
			d, err := crypto.WRPRCContentDigest(wrp, &t.service, t.use, t.intermediary)
			if err != nil {
				return "", err
			}
			lines = append(lines, fmt.Sprintf("%s\x00%s", t.key.IntermediaryID, d))
		}
		sort.Strings(lines)
		content = strings.Join(lines, "\n")
	}
	measures := make([]string, 0, len(cleared))
	for _, c := range cleared {
		measures = append(measures, c.ID)
	}
	sort.Strings(measures)
	// The two parts are kept apart in the digest, so that a refusal can say which one changed.
	contentSum := sha256.Sum256([]byte(content))
	measuresSum := sha256.Sum256([]byte(strings.Join(measures, "\n")))
	return base64.RawURLEncoding.EncodeToString(contentSum[:]) + "." + base64.RawURLEncoding.EncodeToString(measuresSum[:]), nil
}

// liftDigestChange is the error of a lift whose digest is not the current one: ErrLiftMeasuresChanged
// when the content to sign is the one that was shown and the measures that the lift clears are not,
// ErrLiftContentChanged otherwise.
func liftDigestChange(shown, current string) error {
	shownContent, _, _ := strings.Cut(shown, ".")
	currentContent, _, _ := strings.Cut(current, ".")
	if shownContent != "" && shownContent == currentContent {
		return ErrLiftMeasuresChanged
	}
	return ErrLiftContentChanged
}

// PreviewCertificateHoldLift works out what lifting the measure on a certificate would sign, for the
// page of the operator: the fields a wallet reads, and how they differ from the withdrawn
// certificate. The digest it returns is the one the lift has to carry.
func (s *Service) PreviewCertificateHoldLift(wrpID, certID string) (*LiftPreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	wrp, err := s.repo.GetWRP(wrpID)
	if err != nil {
		return nil, err
	}
	wrp = s.certificateRecord(wrp)
	var c *model.CertificateHistoryEntry
	for i := range wrp.Certificates {
		x := &wrp.Certificates[i]
		if x.ID == certID || (x.SerialHex != "" && x.SerialHex == certID) {
			c = x
			break
		}
	}
	if c == nil {
		return nil, fmt.Errorf("certificate %s not found for WRP %s: %w", certID, wrpID, repository.ErrNotFound)
	}
	if !c.OperatorHold {
		return nil, ErrNoHold
	}
	p := &LiftPreview{CertificateID: c.ID, Type: c.Type}
	if c.Type != "WRPRC" {
		return p, nil
	}
	cleared := liftSet(wrp, *c)
	var heldThrough []string
	for _, x := range cleared {
		label := x.IntermediaryID
		if label == "" {
			label = x.ID
		}
		heldThrough = append(heldThrough, label)
	}
	if len(heldThrough) > 1 {
		p.HeldThrough = heldThrough
	}
	targets, err := s.liftTargets(wrp, *c)
	if err != nil {
		return nil, err
	}
	if p.Digest, err = liftDigest(wrp, targets, cleared); err != nil {
		return nil, err
	}
	p.NothingToSign = len(targets) == 0
	switch {
	case model.CanonicalWRPStatus(wrp.Status) != model.WRPStatusRegistered:
		p.Blocked = BlockedNotRegistered
	case !p.NothingToSign && !s.hasUsableAccessCertificate(wrp):
		p.Blocked = BlockedNoAccessCertificate
	}

	var withdrawn *crypto.WRPRCPayload
	if raw, err := s.repo.GetWRPRCJWS(wrpID, c.ID); err == nil && len(raw) > 0 {
		withdrawn = tokenPayload(string(raw))
	}
	p.WithdrawnShown = withdrawn != nil
	noFieldChanged := len(targets) > 0
	for _, t := range targets {
		payload, err := s.previewPayload(wrp, t)
		if err != nil {
			return nil, err
		}
		lt := LiftTarget{IntermediaryID: t.key.IntermediaryID, Fields: liftFields(withdrawn, payload)}
		for _, f := range lt.Fields {
			if f.Changed {
				noFieldChanged = false
			}
		}
		p.Targets = append(p.Targets, lt)
	}
	// The recorded digest of the withdrawn certificate settles it when there is one; otherwise the
	// stored token does.
	if d, known := s.issuedDigest(wrp, *c); known {
		if len(targets) == 1 && c.IntermediaryID == targets[0].key.IntermediaryID {
			cd, derr := crypto.WRPRCContentDigest(wrp, &targets[0].service, targets[0].use, targets[0].intermediary)
			p.SameAsWithdrawn = derr == nil && cd == d
		}
	} else {
		p.SameAsWithdrawn = p.WithdrawnShown && noFieldChanged
	}
	return p, nil
}

// hasUsableAccessCertificate reports whether the organisation has a valid access certificate that
// can sign a registration certificate: the same test as an application makes before it issues. The
// subject of the certificate must name the organisation as it is named now (wrp is the record as
// certificates are made from it): a lift does not replace an access certificate.
func (s *Service) hasUsableAccessCertificate(wrp *model.WalletRelyingParty) bool {
	cert := s.usableAccessCertificate(wrp)
	return cert != nil && certificateOrganisationIdentifier(cert) == wrp.ComputeOrganizationIdentifier()
}

// previewPayload is the token that the target would be signed as, without the claims the registrar
// writes at signing.
func (s *Service) previewPayload(wrp *model.WalletRelyingParty, t wrprcTarget) (*crypto.WRPRCPayload, error) {
	w := *wrp
	w.RegistryURI = fmt.Sprintf("%s/wrp/%s", s.cfg.Server.PublicURL, wrp.Identifier)
	return crypto.BuildWRPRCPayload(&w, &t.service, t.use, 0, s.cfg.Server.PublicURL, "", t.intermediary, "preview", time.Now().UTC())
}

func tokenPayload(token string) *crypto.WRPRCPayload {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var p crypto.WRPRCPayload
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return &p
}

// registrarClaims are the claims of a registration certificate that the registrar writes itself, not
// the organisation: the identifier of the token, its dates, its status position, the addresses of the
// registrar's own pages and the policy identifier of the standard. They are not on the page of a lift.
var registrarClaims = map[string]bool{
	"id": true, "iat": true, "exp": true, "status": true,
	"registry_uri": true, "general_access_policy": true, "certificate_policy": true, "policy_id": true,
}

// liftClaimFields names the field that shows a claim when it is not the field of the claim's own
// name. A claim that is in neither list is shown by a field of its own name, with its value written
// as JSON: a claim added to the token is on the page without anybody remembering to add it.
var liftClaimFields = map[string]string{
	"name": "names", "sub_ln": "names",
	"intended_use_id": "intended_use", "srv_description": "service_description", "credentials": "attributes",
}

// liftCuratedClaims are the claims that have a field written for them (a readable value); the other
// claims of the token are shown as JSON.
var liftCuratedClaims = map[string]bool{
	"name": true, "sub_ln": true, "sub": true, "country": true, "public_body": true,
	"intended_use_id": true, "entitlements": true, "provides_attestations": true, "purpose": true,
	"privacy_policy": true, "credentials": true, "srv_description": true, "info_uri": true,
	"support_uri": true, "intermediary": true, "supervisory_authority": true,
}

// LiftFieldKeyOfClaim names the field of the lift page that shows a claim of a registration
// certificate, "" for a claim the registrar writes itself.
func LiftFieldKeyOfClaim(claim string) string {
	if registrarClaims[claim] {
		return ""
	}
	if k, ok := liftClaimFields[claim]; ok {
		return k
	}
	return claim
}

// claimsOf lists the claims of a payload as JSON, by name.
func claimsOf(p *crypto.WRPRCPayload) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	if p == nil {
		return out
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	return out
}

// liftFields lists everything the token says that the organisation declared, with the old value
// when the withdrawn payload is known: the fields written for the common claims, then one field for
// each other claim of the token, so that nothing is signed that the page does not show.
func liftFields(old, now *crypto.WRPRCPayload) []LiftField {
	fields := []struct {
		key string
		get func(*crypto.WRPRCPayload) string
	}{
		{"names", func(p *crypto.WRPRCPayload) string { return strings.TrimSpace(p.Name + " / " + p.SubLN) }},
		{"sub", func(p *crypto.WRPRCPayload) string { return p.Sub }},
		{"country", func(p *crypto.WRPRCPayload) string { return p.Country }},
		{"public_body", func(p *crypto.WRPRCPayload) string { return strconv.FormatBool(p.PublicBody) }},
		{"intended_use", func(p *crypto.WRPRCPayload) string { return p.IntendedUseID }},
		{"entitlements", func(p *crypto.WRPRCPayload) string { return strings.Join(p.Entitlements, ", ") }},
		{"provides_attestations", func(p *crypto.WRPRCPayload) string { return providedAttestationsOf(p) }},
		{"purpose", func(p *crypto.WRPRCPayload) string { return languageStrings(p.Purpose) }},
		{"privacy_policy", func(p *crypto.WRPRCPayload) string { return p.PrivacyPolicy }},
		{"attributes", func(p *crypto.WRPRCPayload) string { return attributesOf(p) }},
		{"service_description", func(p *crypto.WRPRCPayload) string {
			var parts []string
			for _, d := range p.SrvDescription {
				parts = append(parts, languageStrings(d))
			}
			return strings.Join(parts, " | ")
		}},
		{"info_uri", func(p *crypto.WRPRCPayload) string { return p.InfoURI }},
		{"support_uri", func(p *crypto.WRPRCPayload) string { return p.SupportURI }},
		{"intermediary", func(p *crypto.WRPRCPayload) string {
			if p.Intermediary == nil {
				return ""
			}
			return p.Intermediary.SName + " (" + p.Intermediary.Sub + ")"
		}},
		{"supervisory_authority", func(p *crypto.WRPRCPayload) string {
			if p.SupervisoryAuthority == nil {
				return ""
			}
			b, _ := json.Marshal(p.SupervisoryAuthority)
			return string(b)
		}},
	}
	var out []LiftField
	add := func(key, v, was string) {
		fld := LiftField{Key: key, ToSign: v}
		if old != nil {
			fld.Withdrawn = was
			fld.Changed = was != v
		}
		out = append(out, fld)
	}
	for _, f := range fields {
		var was string
		if old != nil {
			was = f.get(old)
		}
		add(f.key, f.get(now), was)
	}
	// The claims that have no field written for them: every one of the token, as JSON.
	nowClaims, oldClaims := claimsOf(now), claimsOf(old)
	var names []string
	seen := map[string]bool{}
	for _, m := range []map[string]json.RawMessage{nowClaims, oldClaims} {
		for n := range m {
			if !seen[n] && !registrarClaims[n] && !liftCuratedClaims[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	for _, n := range names {
		add(LiftFieldKeyOfClaim(n), string(nowClaims[n]), string(oldClaims[n]))
	}
	return out
}

func languageStrings(l []model.LanguageString) string {
	parts := make([]string, 0, len(l))
	for _, v := range l {
		parts = append(parts, v.Lang+": "+v.Value)
	}
	return strings.Join(parts, " | ")
}

func attributesOf(p *crypto.WRPRCPayload) string {
	var creds []string
	for _, c := range p.Credentials {
		var paths []string
		for _, cl := range c.Claims {
			b, _ := json.Marshal(cl.Path)
			if cl.ID != "" {
				paths = append(paths, cl.ID+"="+string(b))
			} else {
				paths = append(paths, string(b))
			}
		}
		raw, _ := json.Marshal(c.Meta)
		id := ""
		if c.ID != "" {
			id = c.ID + " "
		}
		creds = append(creds, fmt.Sprintf("%s%s %s [%s]", id, c.Format, string(raw), strings.Join(paths, ", ")))
	}
	return strings.Join(creds, " ; ")
}

// providedAttestationsOf writes what a provider certificate certifies: the formats and types of the
// attestations the service may issue.
func providedAttestationsOf(p *crypto.WRPRCPayload) string {
	var out []string
	for _, a := range p.ProvidesAttestations {
		raw, _ := json.Marshal(a.Meta)
		out = append(out, a.Format+" "+string(raw))
	}
	return strings.Join(out, " ; ")
}

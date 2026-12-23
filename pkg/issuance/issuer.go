// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// Issuer abstracts cryptographic issuance and signing of WRPAC, WRPRC, and Token Status List.
// Two implementations exist:
// - LocalIssuer: uses local CA certificates and private keys (pkg/crypto).
// - RemoteIssuer: uses HTTP API of the remote signer without retries.
type Issuer interface {
	IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error)
	SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, statusIndex int, publicURL string, validWRPACCert *x509.Certificate, intermediary *model.WalletRelyingParty, wrprcID string) (string, error)
	SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error)
}

// notSignedError marks an issuer failure after which it is certain that no token was signed: the
// request was never sent, or the signer answered with a definite refusal. Any other failure of a
// signing call is ambiguous (a timeout, a connection that broke, an answer that cannot be read or
// is refused after the call): the signer may have signed, so what the call was given stays used.
type notSignedError struct{ err error }

func (e *notSignedError) Error() string { return e.err.Error() }
func (e *notSignedError) Unwrap() error { return e.err }

// NotSigned marks the error of a signing call as certain not to have produced a token: an issuer
// returns it when the request was never sent or was definitely refused. Without it the failure is
// treated as ambiguous.
func NotSigned(err error) error {
	if err == nil {
		return nil
	}
	return &notSignedError{err: err}
}

// nothingSigned reports whether the error of a signing call is certain not to have produced a token.
func nothingSigned(err error) bool {
	var n *notSignedError
	return errors.As(err, &n)
}

// CSRIssuer is implemented by issuers that can certify a client-supplied key
// (PKCS#10 CSR) instead of generating the WRPAC key pair themselves.
type CSRIssuer interface {
	IssueWRPACFromCSR(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int, csrPEM string) (*crypto.WRPACCertificateResult, error)
}

// LocalIssuer performs all cryptographic operations in-process using local CA entities.
type LocalIssuer struct {
	caLoader     *crypto.CALoader
	statusFormat string
}

// NewLocalIssuer creates a LocalIssuer using the provided CALoader and optional statusFormat.
func NewLocalIssuer(caLoader *crypto.CALoader, statusFormat ...string) *LocalIssuer {
	sf := "flat"
	if len(statusFormat) > 0 && statusFormat[0] != "" {
		sf = statusFormat[0]
	}
	return &LocalIssuer{caLoader: caLoader, statusFormat: sf}
}

func (l *LocalIssuer) IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error) {
	if l.caLoader == nil || l.caLoader.WRPACCA == nil {
		return nil, errors.New("WRPAC CA is not loaded")
	}
	return crypto.IssueWRPAC(l.caLoader.WRPACCA, wrp, publicURL, durationDays)
}

func (l *LocalIssuer) IssueWRPACFromCSR(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int, csrPEM string) (*crypto.WRPACCertificateResult, error) {
	if l.caLoader == nil || l.caLoader.WRPACCA == nil {
		return nil, errors.New("WRPAC CA is not loaded")
	}
	return crypto.IssueWRPACFromCSR(l.caLoader.WRPACCA, wrp, publicURL, durationDays, csrPEM)
}

func (l *LocalIssuer) SignWRPRC(
	ctx context.Context,
	wrp *model.WalletRelyingParty,
	service *model.WalletRelyingPartyService,
	intendedUse *model.IntendedUse,
	statusIndex int,
	publicURL string,
	validWRPACCert *x509.Certificate,
	intermediary *model.WalletRelyingParty,
	wrprcID string,
) (string, error) {
	if l.caLoader == nil || l.caLoader.WRPRCSigner == nil {
		return "", NotSigned(errors.New("WRPRC Signer is not loaded"))
	}
	token, err := crypto.IssueWRPRC(l.caLoader.WRPRCSigner, wrp, service, intendedUse, statusIndex, publicURL, validWRPACCert, intermediary, wrprcID, l.statusFormat)
	if err != nil {
		// The key is in this process: a failure here produced no token.
		return "", NotSigned(err)
	}
	return token, nil
}

func (l *LocalIssuer) SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error) {
	if l.caLoader == nil || l.caLoader.WRPRCStatusSigner == nil {
		return "", errors.New("WRPRC Status Signer is not loaded")
	}
	return crypto.GenerateTokenStatusListSized(l.caLoader.WRPRCStatusSigner, publicURL, revokedIndices, crypto.StatusListSizeFromContext(ctx))
}

// RemoteIssuer delegates cryptographic operations to the remote signer via HTTP.
type RemoteIssuer struct {
	client       *http.Client
	baseURL      string
	statusFormat string
	wrpacCA      *x509.Certificate
	wrprcSigner  *x509.Certificate // certificate the WRPRC tokens must be signed with
	statusSigner *x509.Certificate // certificate the status list tokens must be signed with
	wrprcPolicy  string
	now          func() time.Time
}

// Limits on what the signer may send back: a certificate answer is small, a status list is not.
const (
	maxSignerAnswer     = 1 << 20  // 1 MiB: certificate, WRPRC token
	maxSignerStatusList = 16 << 20 // 16 MiB: status list token
)

// WithWRPRCSigner sets the certificate the WRPRC tokens returned by the signer must be signed with,
// and the policy identifier that goes into the claims. Without it every WRPRC is refused.
func (r *RemoteIssuer) WithWRPRCSigner(e *crypto.CAEntity) *RemoteIssuer {
	if e != nil {
		r.wrprcSigner = e.Certificate
		r.wrprcPolicy = e.PolicyID
	}
	return r
}

// WithStatusListSigner sets the certificate the status list tokens returned by the signer must be
// signed with. Without it every status list is refused.
func (r *RemoteIssuer) WithStatusListSigner(e *crypto.CAEntity) *RemoteIssuer {
	if e != nil {
		r.statusSigner = e.Certificate
	}
	return r
}

// WithWRPACCA sets the CA certificate the certificates returned by the signer must chain to. Without
// it every issuance is refused: a certificate from the signer is never trusted unchecked.
func (r *RemoteIssuer) WithWRPACCA(ca *crypto.CAEntity) *RemoteIssuer {
	if ca != nil {
		r.wrpacCA = ca.Certificate
	}
	return r
}

// NewRemoteIssuer creates a RemoteIssuer targeting the remote signer with the given timeout, optional statusFormat, and NO retries.
func NewRemoteIssuer(baseURL string, timeout time.Duration, statusFormat ...string) *RemoteIssuer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	sf := "flat"
	if len(statusFormat) > 0 && statusFormat[0] != "" {
		sf = statusFormat[0]
	}
	return &RemoteIssuer{
		client: &http.Client{
			Timeout: timeout,
			// The signer answers where it is configured to: an answer that sends the registrar
			// elsewhere is an answer that failed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		baseURL:      strings.TrimRight(baseURL, "/"),
		statusFormat: sf,
		now:          time.Now,
	}
}

// post sends a JSON request to the signer and returns the answer, read up to limit bytes. The body of
// an error answer is logged, never returned: it comes from outside and ends up in pages and audit rows.
func (r *RemoteIssuer) post(ctx context.Context, path string, payload any, accepted []int, limit int64) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, NotSigned(fmt.Errorf("marshaling the request for the remote signer %s: %w", path, err))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, NotSigned(fmt.Errorf("creating the request for the remote signer %s: %w", path, err))
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(httpReq)
	if err != nil {
		callErr := fmt.Errorf("calling the remote signer %s: %w", path, err)
		// A connection that was never made sent nothing; a timeout or a broken connection may have
		// come after the signer had the request.
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return nil, NotSigned(callErr)
		}
		return nil, callErr
	}
	defer resp.Body.Close()

	answer, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer of the remote signer %s: %w", path, err)
	}
	if int64(len(answer)) > limit {
		return nil, fmt.Errorf("the answer of the remote signer %s is longer than %d bytes", path, limit)
	}
	for _, code := range accepted {
		if resp.StatusCode == code {
			return answer, nil
		}
	}
	shown := answer
	if len(shown) > 512 {
		shown = shown[:512]
	}
	log.Printf("issuance: the remote signer %s answered status %d: %q", path, resp.StatusCode, shown)
	refusal := fmt.Errorf("the remote signer %s returned status %d", path, resp.StatusCode)
	// A client error is a definite refusal. A server error, or a request timeout, may come after
	// the signer signed.
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout {
		return nil, NotSigned(refusal)
	}
	return nil, refusal
}

func (r *RemoteIssuer) clock() time.Time {
	if r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func (r *RemoteIssuer) IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error) {
	return r.issueWRPAC(ctx, wrp, publicURL, durationDays, "")
}

// IssueWRPACFromCSR asks the remote signer to certify the CSR key (serverKeygen=false).
// The CSR is checked locally first (P-256, proof of possession).
func (r *RemoteIssuer) IssueWRPACFromCSR(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int, csrPEM string) (*crypto.WRPACCertificateResult, error) {
	if _, err := crypto.ParseWRPACCSR(csrPEM); err != nil {
		return nil, err
	}
	return r.issueWRPAC(ctx, wrp, publicURL, durationDays, csrPEM)
}

func (r *RemoteIssuer) issueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int, csrPEM string) (*crypto.WRPACCertificateResult, error) {
	if wrp == nil {
		return nil, errors.New("wrp is required")
	}
	if durationDays <= 0 {
		durationDays = 365
	}

	params := crypto.ExtractWRPACParams(wrp, publicURL)

	reqPayload := map[string]any{
		"serverKeygen": csrPEM == "",
		"validityDays": durationDays,
		"subject": map[string]string{
			"commonName":             params.CN,
			"organization":           params.Org,
			"country":                params.Country,
			"organizationIdentifier": params.OrgID,
		},
		"sanDns":                params.SANDNS,
		"sanUri":                params.SANURIs,
		"sanEmail":              params.SANEmails,
		"sanPhone":              params.SANPhones,
		"cpsUrl":                params.CPSURL,
		"aiaIssuers":            []string{params.CAIssuerURL},
		"crlDistributionPoints": []string{params.CRLDistributionPoint},
		"keyUsage":              []string{"digitalSignature"},
		"extKeyUsage":           []string{},
	}

	if csrPEM != "" {
		reqPayload["csr"] = csrPEM
	}

	respBytes, err := r.post(ctx, "/internal/v1/wrpac", reqPayload, []int{http.StatusCreated, http.StatusOK}, maxSignerAnswer)
	if err != nil {
		return nil, err
	}

	var res struct {
		SerialNumber     string   `json:"serialNumber"`
		Certificate      string   `json:"certificate"`
		CertificateChain []string `json:"certificateChain"`
		PrivateKey       string   `json:"privateKey"`
		ExpiresAt        string   `json:"expiresAt"`
	}
	if err := json.Unmarshal(respBytes, &res); err != nil {
		return nil, fmt.Errorf("unmarshaling WRPAC response: %w", err)
	}

	certBlock, _ := pem.Decode([]byte(res.Certificate))
	if certBlock == nil {
		return nil, errors.New("failed to decode WRPAC certificate PEM from the remote signer")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing WRPAC certificate: %w", err)
	}

	var privKey *ecdsa.PrivateKey
	var requestedKey *ecdsa.PublicKey
	if csrPEM == "" {
		keyBlock, _ := pem.Decode([]byte(res.PrivateKey))
		if keyBlock == nil {
			return nil, errors.New("failed to decode WRPAC private key PEM from the remote signer")
		}
		privKey, err = x509.ParseECPrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing WRPAC private key: %w", err)
		}
		if privKey.Curve != elliptic.P256() {
			return nil, errors.New("the key generated by the remote signer is not a P-256 key")
		}
		requestedKey = &privKey.PublicKey
	} else {
		if res.PrivateKey != "" {
			return nil, errors.New("the remote signer returned a private key for a CSR request")
		}
		requestedKey, err = crypto.ParseWRPACCSR(csrPEM)
		if err != nil {
			return nil, err
		}
	}

	// The signer is not trusted blindly: the certificate must chain to the configured CA,
	// certify the requested key and carry the requested subject and names. The serial is the
	// one of the certificate itself.
	if err := crypto.VerifyIssuedWRPAC(cert, r.wrpacCA, wrp, publicURL, requestedKey); err != nil {
		return nil, fmt.Errorf("refusing the certificate returned by the remote signer: %w", err)
	}

	if err := crypto.VerifyIssuedWRPACProfile(cert, r.wrpacCA, params, durationDays, r.clock()); err != nil {
		return nil, fmt.Errorf("refusing the certificate returned by the remote signer: %w", err)
	}

	// The chain that is stored and published is the verified path, built here: the certificate
	// and the configured CA. What the signer sent as a chain is only checked, never kept.
	for _, c := range res.CertificateChain {
		for rest := []byte(c); len(rest) > 0; {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if !bytes.Equal(blk.Bytes, cert.Raw) && !bytes.Equal(blk.Bytes, r.wrpacCA.Raw) {
				return nil, errors.New("refusing the certificate returned by the remote signer: its chain holds a certificate that is neither the issued one nor the configured CA")
			}
		}
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	chainPEM := append(append([]byte{}, certPEM...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.wrpacCA.Raw})...)

	return &crypto.WRPACCertificateResult{
		SerialHex:     crypto.WRPACSerialHex(cert),
		Certificate:   cert,
		PrivateKey:    privKey,
		CertPEM:       certPEM,
		ChainPEM:      chainPEM,
		PrivateKeyPEM: privKeyPEMOrNil(res.PrivateKey),
	}, nil
}

func (r *RemoteIssuer) SignWRPRC(
	ctx context.Context,
	wrp *model.WalletRelyingParty,
	service *model.WalletRelyingPartyService,
	intendedUse *model.IntendedUse,
	statusIndex int,
	publicURL string,
	validWRPACCert *x509.Certificate,
	intermediary *model.WalletRelyingParty,
	wrprcID string,
) (string, error) {
	if wrp == nil {
		return "", NotSigned(errors.New("wrp is required"))
	}
	if service == nil {
		return "", NotSigned(errors.New("service is required"))
	}
	if err := crypto.VerifyWRPACPrecondition(validWRPACCert, wrp); err != nil {
		return "", NotSigned(err)
	}

	now := time.Now().UTC()
	policyID := "0.4.0.19475.3.1"
	if r.wrprcPolicy != "" {
		policyID = r.wrprcPolicy
	}
	payload, err := crypto.BuildWRPRCPayload(wrp, service, intendedUse, statusIndex, publicURL, policyID, intermediary, wrprcID, now, r.statusFormat)
	if err != nil {
		return "", NotSigned(fmt.Errorf("building WRPRC payload: %w", err))
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", NotSigned(fmt.Errorf("marshaling WRPRC payload: %w", err))
	}

	var claimsMap map[string]any
	if err := json.Unmarshal(payloadBytes, &claimsMap); err != nil {
		return "", NotSigned(fmt.Errorf("converting WRPRC payload to claims map: %w", err))
	}

	reqPayload := map[string]any{
		"format": "jwt",
		"claims": claimsMap,
	}

	respBytes, err := r.post(ctx, "/internal/v1/wrprc/sign", reqPayload, []int{http.StatusOK}, maxSignerAnswer)
	if err != nil {
		return "", err
	}

	var signResp struct {
		Token  string `json:"token"`
		Format string `json:"format"`
		KeyID  string `json:"keyId"`
	}
	if err := json.Unmarshal(respBytes, &signResp); err != nil {
		return "", fmt.Errorf("unmarshaling WRPRC response: %w", err)
	}

	if signResp.Token == "" {
		return "", errors.New("empty token in the WRPRC response of the remote signer")
	}
	// The token is accepted only when it is signed by the configured WRPRC signer and says what was
	// sent: the signer is not trusted to sign anything else, or to be the one it should be.
	if err := crypto.VerifySignedToken(signResp.Token, r.wrprcSigner, "rc-wrp+jwt", claimsMap); err != nil {
		return "", fmt.Errorf("refusing the WRPRC returned by the remote signer: %w", err)
	}

	return signResp.Token, nil
}

func (r *RemoteIssuer) SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error) {
	now := time.Now().UTC()
	payload, err := crypto.BuildStatusListPayloadSized(publicURL, revokedIndices, now, crypto.StatusListSizeFromContext(ctx))
	if err != nil {
		return "", fmt.Errorf("building status list payload: %w", err)
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshaling status list payload: %w", err)
	}

	var slMap map[string]any
	if err := json.Unmarshal(payloadBytes, &slMap); err != nil {
		return "", fmt.Errorf("converting status list payload to map: %w", err)
	}

	reqPayload := map[string]any{
		"format":     "jwt",
		"statusList": slMap,
	}

	respBytes, err := r.post(ctx, "/internal/v1/wrprc/status-list/sign", reqPayload, []int{http.StatusOK}, maxSignerStatusList)
	if err != nil {
		return "", err
	}

	var slResp struct {
		Token string `json:"token"`
		KeyID string `json:"keyId"`
	}
	if err := json.Unmarshal(respBytes, &slResp); err != nil {
		return "", fmt.Errorf("unmarshaling status list response: %w", err)
	}

	if slResp.Token == "" {
		return "", errors.New("empty token in the status list response of the remote signer")
	}
	if err := crypto.VerifySignedToken(slResp.Token, r.statusSigner, "statuslist+jwt", slMap); err != nil {
		return "", fmt.Errorf("refusing the status list returned by the remote signer: %w", err)
	}

	return slResp.Token, nil
}

func privKeyPEMOrNil(s string) []byte {
	if s == "" {
		return nil
	}
	return []byte(s)
}

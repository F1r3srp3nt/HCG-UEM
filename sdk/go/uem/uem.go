// Package uem is the HCG UEM Go SDK. It serves two audiences:
//
//   - Endpoint clients (servers, VMs, tooling) that enroll, prove their
//     identity, report posture and rotate credentials. Signing goes through
//     the Signer interface so a TPM, HSM or secure element can be used; the
//     software signer is for development and tests.
//   - Relying HCG services, which call Introspect with the user's own HCG
//     Connect token before a privileged operation (authoritative online
//     check). A relying service must treat anything other than
//     Allowed == true as a denial.
package uem

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
)

// Signer signs hcg.uem.proof/1 canonical strings with a device key.
type Signer interface {
	// PublicKey returns the base64 DER SPKI of the P-256 public key.
	PublicKey() string
	// Sign returns the base64url DER ECDSA P-256/SHA-256 signature.
	Sign(canonical string) (string, error)
	// Protection is the honest description of where the key lives.
	Protection() c.KeyProtection
}

// SoftwareSigner is an in-memory software key (development/tests only).
type SoftwareSigner struct {
	Key *ecdsa.PrivateKey
	pub string
}

// NewSoftwareSigner wraps a key.
func NewSoftwareSigner(k *ecdsa.PrivateKey) (*SoftwareSigner, error) {
	p, err := devcrypto.EncodePublicKey(&k.PublicKey)
	return &SoftwareSigner{Key: k, pub: p}, err
}

// PublicKey implements Signer.
func (s *SoftwareSigner) PublicKey() string { return s.pub }

// Sign implements Signer.
func (s *SoftwareSigner) Sign(canonical string) (string, error) {
	return devcrypto.Sign(s.Key, canonical)
}

// Protection implements Signer.
func (s *SoftwareSigner) Protection() c.KeyProtection { return c.KeyProtectionSoftware }

// Client talks to the HCG UEM API.
type Client struct {
	BaseURL      string
	Token        string // HCG Connect access token ("" for person-less machines)
	Organization string
	HTTP         *http.Client
}

// New returns a client.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 20 * time.Second}}
}

// APIError is a non-2xx response.
type APIError struct {
	Status  int
	Code    string
	Message string
	Reasons []c.Reason
}

func (e *APIError) Error() string {
	return fmt.Sprintf("hcg-uem %d %s: %s", e.Status, e.Code, e.Message)
}

// Do performs a JSON request. contextID is sent as HCG-UEM-Context.
func (cl *Client) Do(ctx context.Context, method, path, contextID string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, cl.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cl.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cl.Token)
	}
	if cl.Organization != "" {
		req.Header.Set("HCG-UEM-Organization", cl.Organization)
	}
	if contextID != "" {
		req.Header.Set("HCG-UEM-Context", contextID)
	}
	resp, err := cl.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		// Decisions are returned with 403 when denied: decode them for the caller.
		if d, ok := out.(*c.Decision); ok && resp.StatusCode == http.StatusForbidden && json.Unmarshal(data, d) == nil && d.ID != "" {
			return nil
		}
		var e struct {
			Error   c.Error    `json:"error"`
			Reasons []c.Reason `json:"reasons"`
		}
		_ = json.Unmarshal(data, &e)
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message, Reasons: e.Reasons}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Challenge is a device challenge with its session binding.
type Challenge struct {
	c.Challenge
	SessionBinding string `json:"sessionBinding"`
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Fingerprint returns the SPKI SHA-256 fingerprint of a base64 public key.
func Fingerprint(publicKey string) (string, error) {
	_, der, err := devcrypto.ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	return devcrypto.Fingerprint(der), nil
}

// EnrollOptions describes an enrollment.
type EnrollOptions struct {
	Environment    c.Environment
	Code           string
	Method         c.EnrollmentMethod
	Organization   string
	RequestedClass string
	Profile        c.DeviceDescriptor
}

// Enroll requests a challenge, proves possession of the signer's key and
// submits the enrollment request.
func (cl *Client) Enroll(ctx context.Context, s Signer, o EnrollOptions) (c.EnrollmentResult, error) {
	var ch c.Challenge
	if err := cl.Do(ctx, http.MethodPost, "/v1/enrollment/challenges", "", c.EnrollmentChallengeRequest{Environment: o.Environment, PublicKey: s.PublicKey()}, &ch); err != nil {
		return c.EnrollmentResult{}, err
	}
	fp, err := Fingerprint(s.PublicKey())
	if err != nil {
		return c.EnrollmentResult{}, err
	}
	req := c.EnrollmentRequest{ChallengeID: ch.ID, Code: o.Code, Method: o.Method, Environment: o.Environment, PublicKey: s.PublicKey(),
		ClaimedProtection: s.Protection(), RequestedClass: o.RequestedClass, Organization: o.Organization, Profile: o.Profile}
	binding := strings.Join([]string{"hcg.uem.enroll-binding/1", string(req.Method), sha256Hex([]byte(req.Code)), req.RequestedClass,
		req.Organization, string(req.Profile.Category), req.Profile.Platform, string(req.ClaimedProtection)}, "\n")
	req.Signature, err = s.Sign(devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, CredentialID: fp, Audience: "hcg.uem",
		Operation: "uem.enroll", Environment: string(o.Environment), AccessToken: cl.Token, BodySHA256: sha256Hex([]byte(binding))}))
	if err != nil {
		return c.EnrollmentResult{}, err
	}
	var res c.EnrollmentResult
	err = cl.Do(ctx, http.MethodPost, "/v1/enrollment/requests", "", req, &res)
	return res, err
}

// Device is an enrolled device identity held by a client.
type Device struct {
	DeviceID     string
	CredentialID string
	Signer       Signer
}

// RequestChallenge asks for a challenge for op.
func (cl *Client) RequestChallenge(ctx context.Context, deviceID, op, audience string) (Challenge, error) {
	var ch Challenge
	err := cl.Do(ctx, http.MethodPost, "/v1/device-auth/challenges", "", c.ChallengeRequest{DeviceID: deviceID, Operation: op, Audience: audience}, &ch)
	return ch, err
}

// SignChallenge signs a challenge with the device key.
func (d Device) SignChallenge(ch Challenge, bodySHA256 string) (c.ProofSubmission, error) {
	sig, err := d.Signer.Sign(devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: d.DeviceID,
		CredentialID: d.CredentialID, Audience: ch.Audience, Operation: ch.Operation, Environment: string(ch.Environment),
		SessionHash: ch.SessionBinding, BodySHA256: bodySHA256}))
	return c.ProofSubmission{ChallengeID: ch.ID, CredentialID: d.CredentialID, BodySHA256: bodySHA256, Signature: sig}, err
}

// Prove performs challenge → sign → verify for op and returns the decision
// (and, when allowed, the authorization context).
func (cl *Client) Prove(ctx context.Context, d Device, op, audience string) (c.Decision, error) {
	ch, err := cl.RequestChallenge(ctx, d.DeviceID, op, audience)
	if err != nil {
		return c.Decision{}, err
	}
	p, err := d.SignChallenge(ch, "")
	if err != nil {
		return c.Decision{}, err
	}
	var dec c.Decision
	err = cl.Do(ctx, http.MethodPost, "/v1/device-auth/verify", "", p, &dec)
	return dec, err
}

// Confirm lets this device confirm a challenge requested by another session
// of the same person (e.g. the browser console).
func (cl *Client) Confirm(ctx context.Context, d Device, challengeID string) (c.Decision, error) {
	var ch Challenge
	if err := cl.Do(ctx, http.MethodGet, "/v1/device-auth/challenges/"+challengeID, "", nil, &ch); err != nil {
		return c.Decision{}, err
	}
	p, err := d.SignChallenge(ch, "")
	if err != nil {
		return c.Decision{}, err
	}
	var dec c.Decision
	err = cl.Do(ctx, http.MethodPost, "/v1/device-auth/verify", "", p, &dec)
	return dec, err
}

// Introspect re-validates a context (relying services). Only Allowed ==
// true authorizes; errors must be treated as denials.
func (cl *Client) Introspect(ctx context.Context, contextID, op string, consume bool) (c.Decision, error) {
	var dec c.Decision
	err := cl.Do(ctx, http.MethodPost, "/v1/contexts/introspect", "", c.IntrospectRequest{ContextID: contextID, Operation: op, Consume: consume}, &dec)
	if err != nil {
		return c.Decision{Allowed: false}, err
	}
	return dec, nil
}

// ReportPosture submits a posture report bound to a device proof.
func (cl *Client) ReportPosture(ctx context.Context, d Device, report c.PostureReport) (c.ComplianceStatus, error) {
	raw, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	ch, err := cl.RequestChallenge(ctx, d.DeviceID, "uem.posture.report", "")
	if err != nil {
		return "", err
	}
	p, err := d.SignChallenge(ch, sha256Hex(raw))
	if err != nil {
		return "", err
	}
	var out struct {
		Compliance c.ComplianceStatus `json:"compliance"`
	}
	err = cl.Do(ctx, http.MethodPost, "/v1/devices/self/posture", "", map[string]any{"proof": p, "report": json.RawMessage(raw)}, &out)
	return out.Compliance, err
}

// OwnerDeviceStatus reads the DRAFT hcg.uem.device-status/1 document of a
// device assigned to the token's person. The document is display evidence
// only: never derive trust or authorization from it, and treat it as
// unknown after ExpiresAt.
func (cl *Client) OwnerDeviceStatus(ctx context.Context, deviceID string) (c.DeviceStatusDocument, error) {
	var doc c.DeviceStatusDocument
	err := cl.Do(ctx, http.MethodGet, "/v1/me/devices/"+deviceID+"/device-status", "", nil, &doc)
	return doc, err
}

// SelfDeviceStatus proves the device (uem.device.status) and returns its status document.
func (cl *Client) SelfDeviceStatus(ctx context.Context, d Device) (c.DeviceStatusDocument, error) {
	ch, err := cl.RequestChallenge(ctx, d.DeviceID, "uem.device.status", "")
	if err != nil {
		return c.DeviceStatusDocument{}, err
	}
	p, err := d.SignChallenge(ch, "")
	if err != nil {
		return c.DeviceStatusDocument{}, err
	}
	var doc c.DeviceStatusDocument
	err = cl.Do(ctx, http.MethodPost, "/v1/devices/self/device-status", "", p, &doc)
	return doc, err
}

// Rotate replaces the device credential with newSigner's key.
func (cl *Client) Rotate(ctx context.Context, d Device, newSigner Signer) (Device, error) {
	binding := sha256Hex([]byte("hcg.uem.rotate-binding/1\n" + newSigner.PublicKey() + "\n" + string(newSigner.Protection())))
	ch, err := cl.RequestChallenge(ctx, d.DeviceID, "uem.credential.rotate", "")
	if err != nil {
		return Device{}, err
	}
	p, err := d.SignChallenge(ch, binding)
	if err != nil {
		return Device{}, err
	}
	fp, err := Fingerprint(newSigner.PublicKey())
	if err != nil {
		return Device{}, err
	}
	nd := Device{DeviceID: d.DeviceID, CredentialID: fp, Signer: newSigner}
	np, err := nd.SignChallenge(ch, binding)
	if err != nil {
		return Device{}, err
	}
	var cred c.Credential
	if err := cl.Do(ctx, http.MethodPost, "/v1/devices/self/credentials/rotate", "", map[string]any{"proof": p, "newPublicKey": newSigner.PublicKey(),
		"claimedProtection": newSigner.Protection(), "newKeySignature": np.Signature}, &cred); err != nil {
		return Device{}, err
	}
	return Device{DeviceID: d.DeviceID, CredentialID: cred.ID, Signer: newSigner}, nil
}

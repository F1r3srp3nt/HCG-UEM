// Package devcrypto holds HCG UEM's device-credential cryptography: the
// algorithm policy, public-key parsing, fingerprints and the
// hcg.uem.proof/1 canonical proof format.
//
// Only established primitives from the Go standard library are used
// (crypto/ecdsa, crypto/x509, crypto/sha256). No custom cryptography.
//
// Algorithm choice: ECDSA P-256 with SHA-256 ("ES256"). It is the only
// algorithm the Apple Secure Enclave generates, it is supported by Windows
// CNG/TPM 2.0, Android Keystore/StrongBox and common secure elements, and
// it is what HCG Server (hcg.devicelink/1) and HCG Connect's JWKS already
// use. Fingerprints follow the HCG Server rule: lowercase hex SHA-256 of
// the DER SubjectPublicKeyInfo.
package devcrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	contracts "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

// AlgES256 is ECDSA P-256 / SHA-256 with ASN.1 DER signatures.
const AlgES256 = "ES256"

// Policy is the explicit algorithm, expiration and rotation policy.
type Policy struct {
	// Algorithms accepted for new device credentials.
	Algorithms []string `json:"algorithms"`
	// Lifetime of a credential by key assurance. After expiry the device
	// enters credential_rotation_required and must rotate.
	SoftwareLifetime time.Duration `json:"softwareLifetime"`
	HardwareLifetime time.Duration `json:"hardwareLifetime"`
	// RotationWindow: rotation is recommended this long before expiry.
	RotationWindow time.Duration `json:"rotationWindow"`
}

// DefaultPolicy is the 0.1.0-dev algorithm policy.
func DefaultPolicy() Policy {
	return Policy{
		Algorithms:       []string{AlgES256},
		SoftwareLifetime: 90 * 24 * time.Hour,
		HardwareLifetime: 365 * 24 * time.Hour,
		RotationWindow:   14 * 24 * time.Hour,
	}
}

// Allows reports whether alg is permitted for new credentials.
func (p Policy) Allows(alg string) bool {
	for _, a := range p.Algorithms {
		if a == alg {
			return true
		}
	}
	return false
}

// Lifetime returns the credential lifetime for an assurance level.
func (p Policy) Lifetime(a contracts.KeyAssurance) time.Duration {
	if contracts.AssuranceRank(a) >= contracts.AssuranceRank(contracts.AssuranceHardwareClaimed) {
		return p.HardwareLifetime
	}
	return p.SoftwareLifetime
}

// ParsePublicKey decodes a base64 (std or url, padded or not) DER SPKI
// P-256 public key. It returns the key and its DER bytes.
func ParsePublicKey(b64 string) (*ecdsa.PublicKey, []byte, error) {
	if b64 == "" || len(b64) > 512 {
		return nil, nil, errors.New("public key is missing or too long")
	}
	var der []byte
	var err error
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if der, err = e.DecodeString(b64); err == nil {
			break
		}
	}
	if err != nil {
		return nil, nil, errors.New("public key is not base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, errors.New("public key is not a DER SubjectPublicKeyInfo")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, nil, errors.New("public key must be ECDSA P-256 (ES256)")
	}
	return ec, der, nil
}

// EncodePublicKey returns the base64 std DER SPKI of pub.
func EncodePublicKey(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// Fingerprint is the lowercase hex SHA-256 of the DER SPKI.
func Fingerprint(der []byte) string { return SHA256Hex(der) }

// SHA256Hex returns lowercase hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ProofInput is everything a device proof binds together.
type ProofInput struct {
	ChallengeID  string `json:"challengeId"`
	Nonce        string `json:"nonce"`
	DeviceID     string `json:"deviceId"`     // empty during enrollment (not yet assigned)
	CredentialID string `json:"credentialId"` // credential ID, or the key fingerprint during enrollment
	Audience     string `json:"audience"`     // the service the proof is for, e.g. "hcg.uem" or a product ID
	Operation    string `json:"operation"`
	Environment  string `json:"environment"`
	AccessToken  string `json:"accessToken"` // the HCG Connect access token presented with the proof ("" if none)
	// SessionHash, when set, replaces SHA-256(AccessToken). It lets a device
	// confirm an operation for another session of the same person (e.g. a
	// browser console) without ever seeing that session's token.
	SessionHash string `json:"sessionHash,omitempty"`
	BodySHA256  string `json:"bodySha256"` // lowercase hex; "" means SHA-256 of the empty body
}

// EmptyBodySHA256 is the SHA-256 of zero bytes.
var EmptyBodySHA256 = SHA256Hex(nil)

// Canonical returns the exact string that is signed: ten lines joined
// by "\n" with no trailing newline. The access token is included only as
// its SHA-256, binding the proof to one HCG Connect session without
// exposing the token.
func Canonical(in ProofInput) string {
	session := strings.ToLower(in.SessionHash)
	if session == "" {
		session = SHA256Hex([]byte(in.AccessToken))
	}
	body := strings.ToLower(in.BodySHA256)
	if body == "" {
		body = EmptyBodySHA256
	}
	return strings.Join([]string{
		contracts.ProofContext,
		in.ChallengeID,
		in.Nonce,
		in.DeviceID,
		in.CredentialID,
		in.Audience,
		in.Operation,
		in.Environment,
		session,
		body,
	}, "\n")
}

// Verify checks a base64url (unpadded or padded) DER ECDSA signature over
// the canonical string.
func Verify(pub *ecdsa.PublicKey, canonical, sigB64 string) bool {
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(sigB64, "="))
	if err != nil || len(sig) < 8 || len(sig) > 80 {
		return false
	}
	sum := sha256.Sum256([]byte(canonical))
	return ecdsa.VerifyASN1(pub, sum[:], sig)
}

// Sign signs the canonical string with a software key. It exists for the
// Go SDK, tests and development tools; production endpoint clients sign
// with their platform keystore (Secure Enclave, TPM, Android Keystore).
func Sign(priv *ecdsa.PrivateKey, canonical string) (string, error) {
	sum := sha256.Sum256([]byte(canonical))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// GenerateSoftwareKey creates a software P-256 key (tests/dev tooling only).
func GenerateSoftwareKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// Package ids generates and validates HCG UEM identifiers.
//
// The HCG Device ID is a public, immutable, globally unique identifier. It
// is random (128 bits) and NOT derived from any key, serial number or
// hardware property, so it survives credential replacement and reveals
// nothing about the device. Possessing a Device ID proves nothing.
package ids

import (
	"crypto/rand"
	"encoding/base32"
	"regexp"
	"strings"
)

// Prefixes for each identifier kind.
const (
	DevicePrefix     = "hcgd_"
	CredentialPrefix = "cred_"
	ChallengePrefix  = "chl_"
	ContextPrefix    = "ctx_"
	ApprovalPrefix   = "apr_"
	DecisionPrefix   = "dec_"
	EnrollCodePrefix = "ecd_"
	EnrollReqPrefix  = "enr_"
	RestrictPrefix   = "rst_"
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// Random returns 26 lowercase base32 characters encoding 128 random bits.
func Random() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("hcg-uem: system random source failed: " + err.Error())
	}
	return strings.ToLower(enc.EncodeToString(b[:]))
}

// RandomBytes returns n random bytes.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("hcg-uem: system random source failed: " + err.Error())
	}
	return b
}

// New returns prefix + Random().
func New(prefix string) string { return prefix + Random() }

// NewDeviceID returns a new HCG Device ID.
func NewDeviceID() string { return New(DevicePrefix) }

var idRe = regexp.MustCompile(`^[a-z]{3,4}_[a-z2-7]{26}$`)

// Valid reports whether s is a well-formed identifier with the given prefix.
func Valid(prefix, s string) bool {
	return strings.HasPrefix(s, prefix) && idRe.MatchString(s)
}

// ValidDeviceID reports whether s is a well-formed HCG Device ID.
func ValidDeviceID(s string) bool { return Valid(DevicePrefix, s) }

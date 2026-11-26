// Package connect integrates HCG UEM with HCG Connect (human identity) and
// central ERP App Access (human authorization). HCG UEM never authenticates
// people itself and never decides human permissions itself.
//
// Human identity: HCG Connect access tokens issued by HCG's managed GoTrue
// (Supabase Auth) OAuth server, verified here exactly as HCG Server's
// internal/hcgconnect verifier does: ES256 over the issuer's JWKS, issuer,
// aud "authenticated", role "authenticated", UUID subject, expiry, and a
// client_id that is on this deployment's trusted-client list.
//
// Human authorization: POST {api}/api/public/ecosystem/v1/check with the
// caller's OWN access token (eco_check_access). Only {"allowed": true}
// authorizes; every other response, error or timeout denies.
package connect

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Identity is a verified HCG Connect human identity.
type Identity struct {
	Subject   string    `json:"subject"`
	Email     string    `json:"email,omitempty"`
	ClientID  string    `json:"clientId"`
	App       string    `json:"app"`
	SessionID string    `json:"sessionId,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
	// AAL is the authenticator assurance level claim if present. HCG
	// Connect does not currently issue aal/amr (no MFA is configured), so
	// step-up requirements cannot be satisfied and fail closed.
	AAL   string `json:"aal,omitempty"`
	Token string `json:"-"`
}

// StepUpSatisfied reports whether the identity carries a second factor.
func (i Identity) StepUpSatisfied() bool { return i.AAL == "aal2" || i.AAL == "aal3" }

// Verifier verifies a bearer token.
type Verifier interface {
	Verify(ctx context.Context, token string) (Identity, error)
}

// Feature is an ERP App Access product + feature key.
type Feature struct {
	ProductID  string `json:"productId"`
	FeatureKey string `json:"featureKey"`
}

// Authority answers "may this person use this feature in this organisation?"
type Authority interface {
	// Check returns nil only when the central authority explicitly allowed.
	// fresh=true bypasses any cache (authoritative online check).
	Check(ctx context.Context, id Identity, org string, f Feature, fresh bool) error
}

// DenyError is a refusal with an HTTP status and stable code.
type DenyError struct {
	Status int    `json:"-"`
	Code   string `json:"code"`
	Msg    string `json:"message"`
	Layer  string `json:"layer,omitempty"`
}

func (e *DenyError) Error() string { return e.Code + ": " + e.Msg }

func tokenErr(code, msg string) error {
	return &DenyError{Status: http.StatusUnauthorized, Code: code, Msg: msg}
}

// AsDeny converts any error to a DenyError (fail closed).
func AsDeny(err error) *DenyError {
	var de *DenyError
	if errors.As(err, &de) {
		return de
	}
	return &DenyError{Status: http.StatusServiceUnavailable, Code: "authority_unavailable", Msg: "authorization could not be established; nothing was allowed"}
}

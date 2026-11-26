package connect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Defaults observed in HCG's repositories (hakmicapitalgroup docs and HCG
// Server internal/hcgconnect/config.go). They are public endpoints, not
// credentials.
const (
	DefaultIssuer       = "https://qggdyzoydveafkmjgkpq.supabase.co/auth/v1"
	DefaultJWKSURL      = DefaultIssuer + "/.well-known/jwks.json"
	DefaultAPIBaseURL   = "https://beta.hakmicapitalgroup.com"
	DefaultEcosystemAPI = "/api/public/ecosystem/v1"
	JWKSCacheTTL        = 10 * time.Minute
)

// TrustedClient is an HCG Connect OAuth client issued to an HCG app whose
// tokens HCG UEM accepts. NO client has been issued for HCG UEM yet.
type TrustedClient struct {
	ClientID string `json:"clientId"`
	App      string `json:"app"`
}

// JWKSVerifier verifies HCG Connect ES256 access tokens.
type JWKSVerifier struct {
	Issuer  string
	JWKSURL string
	Clients []TrustedClient
	HTTP    *http.Client
	now     func() time.Time

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
	tried   time.Time // last refresh attempt (bounds refetches for unknown key IDs)
}

// JWKSMinRefetch bounds how often an unknown key ID can trigger a refetch,
// so forged tokens with random "kid" values cannot amplify traffic.
const JWKSMinRefetch = 30 * time.Second

// NewJWKSVerifier returns a verifier.
func NewJWKSVerifier(issuer, jwksURL string, clients []TrustedClient) *JWKSVerifier {
	return &JWKSVerifier{Issuer: issuer, JWKSURL: jwksURL, Clients: clients,
		HTTP: &http.Client{Timeout: 10 * time.Second}, now: time.Now}
}

// SetClock overrides the clock (tests).
func (v *JWKSVerifier) SetClock(f func() time.Time) { v.now = f }

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (v *JWKSVerifier) refresh(ctx context.Context) error {
	v.tried = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kty, Crv, X, Y, Kid, Use, Alg string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return err
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		xb, e1 := b64(k.X)
		yb, e2 := b64(k.Y)
		if e1 != nil || e2 != nil || len(xb) != 32 || len(yb) != 32 {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) { //nolint:staticcheck // explicit on-curve check of external key material
			continue
		}
		keys[k.Kid] = pub
	}
	v.keys, v.fetched = keys, v.now()
	return nil
}

func (v *JWKSVerifier) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil || v.now().Sub(v.fetched) > JWKSCacheTTL {
		if err := v.refresh(ctx); err != nil {
			return nil, &DenyError{Status: http.StatusServiceUnavailable, Code: "hcg_connect_unavailable", Msg: "HCG Connect signing keys could not be loaded; nothing was allowed"}
		}
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if v.now().Sub(v.tried) >= JWKSMinRefetch { // one re-fetch for key rotation, rate-limited
		if err := v.refresh(ctx); err == nil {
			if k, ok := v.keys[kid]; ok {
				return k, nil
			}
		}
	}
	return nil, tokenErr("token_invalid", "the token was signed with an unknown key")
}

func audienceContains(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

// Verify checks a bearer token and returns the verified identity.
func (v *JWKSVerifier) Verify(ctx context.Context, token string) (Identity, error) {
	if len(v.Clients) == 0 {
		return Identity{}, &DenyError{Status: http.StatusServiceUnavailable, Code: "hcg_connect_not_configured",
			Msg: "no HCG Connect client is trusted by this HCG UEM deployment; an HCG UEM client registration has not been issued"}
	}
	if token == "" {
		return Identity{}, tokenErr("token_missing", "an HCG Connect access token is required")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 8192 {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token is malformed")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token is malformed")
	}
	var hdr struct{ Alg, Kid string }
	if json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "ES256" {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token must be signed with ES256")
	}
	sig, err := b64(parts[2])
	if err != nil || len(sig) != 64 {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token signature is malformed")
	}
	pub, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return Identity{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token signature is not valid")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token is malformed")
	}
	var cl struct {
		Iss       string          `json:"iss"`
		Sub       string          `json:"sub"`
		Aud       json.RawMessage `json:"aud"`
		Exp       *float64        `json:"exp"`
		Nbf       *float64        `json:"nbf"`
		Iat       *float64        `json:"iat"`
		Role      string          `json:"role"`
		ClientID  string          `json:"client_id"`
		SessionID string          `json:"session_id"`
		Email     string          `json:"email"`
		AAL       string          `json:"aal"`
	}
	if err := json.Unmarshal(pb, &cl); err != nil {
		return Identity{}, tokenErr("token_invalid", "the HCG Connect token claims are malformed")
	}
	now := v.now()
	const leeway = 60 * time.Second
	switch {
	case cl.Iss != v.Issuer:
		return Identity{}, tokenErr("token_invalid", "the token was not issued by HCG Connect")
	case !audienceContains(cl.Aud, "authenticated") || cl.Role != "authenticated":
		return Identity{}, tokenErr("token_invalid", "the token is not an HCG Connect user access token")
	case !uuidRe.MatchString(cl.Sub):
		return Identity{}, tokenErr("token_invalid", "the token has no valid account subject")
	case cl.Exp == nil:
		return Identity{}, tokenErr("token_invalid", "the token has no expiry")
	case now.After(time.Unix(int64(*cl.Exp), 0).Add(leeway)):
		return Identity{}, tokenErr("token_expired", "the HCG Connect access token has expired; refresh it and retry")
	case cl.Nbf != nil && now.Add(leeway).Before(time.Unix(int64(*cl.Nbf), 0)):
		return Identity{}, tokenErr("token_invalid", "the token is not valid yet")
	case cl.Iat != nil && now.Add(leeway).Before(time.Unix(int64(*cl.Iat), 0)):
		return Identity{}, tokenErr("token_invalid", "the token was issued in the future")
	}
	app := ""
	for _, c := range v.Clients {
		if c.ClientID != "" && c.ClientID == cl.ClientID {
			app = c.App
		}
	}
	if app == "" {
		return Identity{}, tokenErr("untrusted_client", "this token was issued to an application HCG UEM does not accept")
	}
	return Identity{Subject: strings.ToLower(cl.Sub), Email: cl.Email, ClientID: cl.ClientID, App: app,
		SessionID: cl.SessionID, AAL: cl.AAL, ExpiresAt: time.Unix(int64(*cl.Exp), 0).UTC(), Token: token}, nil
}

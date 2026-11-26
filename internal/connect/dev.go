package connect

import (
	"context"
	"crypto/subtle"
	"net/http"
	"sync"
	"time"
)

// DevVerifier accepts statically configured development tokens. It is
// refused by the service in the production environment. It exists so the
// whole system can be exercised before an HCG UEM client is issued.
type DevVerifier struct {
	Tokens map[string]Identity // token → identity
}

// Verify implements Verifier.
func (d *DevVerifier) Verify(_ context.Context, token string) (Identity, error) {
	if token == "" {
		return Identity{}, tokenErr("token_missing", "an HCG Connect access token is required")
	}
	for t, id := range d.Tokens {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			id.Token = token
			if id.ExpiresAt.IsZero() {
				id.ExpiresAt = time.Now().Add(time.Hour)
			}
			return id, nil
		}
	}
	return Identity{}, tokenErr("token_invalid", "unknown development token")
}

// DevGrant is one development permission grant.
type DevGrant struct {
	Subject      string `json:"subject"`
	Organization string `json:"organization"`
	ProductID    string `json:"productId"`
	FeatureKey   string `json:"featureKey"`
}

// DevAuthority is a static development stand-in for central App Access.
// Like the real authority it requires an organisation and an explicit grant.
type DevAuthority struct {
	mu     sync.Mutex
	Grants []DevGrant
	Calls  int // number of checks performed (tests)
}

// Check implements Authority.
func (d *DevAuthority) Check(_ context.Context, id Identity, org string, f Feature, _ bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Calls++
	if f.ProductID == "" || f.FeatureKey == "" {
		return &DenyError{Status: http.StatusForbidden, Code: "permission_not_configured", Msg: "no feature mapped for this operation"}
	}
	if org == "" {
		return &DenyError{Status: http.StatusForbidden, Code: "organization_required", Msg: "central authorization requires an organisation"}
	}
	for _, g := range d.Grants {
		if g.Subject == id.Subject && g.Organization == org && g.ProductID == f.ProductID && g.FeatureKey == f.FeatureKey {
			return nil
		}
	}
	return &DenyError{Status: http.StatusForbidden, Code: "permission_denied", Msg: "development authority: no grant for " + f.ProductID + "/" + f.FeatureKey}
}

// Revoke removes all grants for subject (tests).
func (d *DevAuthority) Revoke(subject string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.Grants[:0]
	for _, g := range d.Grants {
		if g.Subject != subject {
			out = append(out, g)
		}
	}
	d.Grants = out
}

// Grant adds a grant (tests/dev).
func (d *DevAuthority) Grant(g DevGrant) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Grants = append(d.Grants, g)
}

package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Cache TTLs for non-fresh checks. Fresh (authoritative) checks bypass the
// cache entirely. Outages are never cached.
const (
	AllowCacheTTL = 60 * time.Second
	DenyCacheTTL  = 10 * time.Second
)

// EcosystemAuthority calls HCG's Ecosystem API /check with the caller's own
// HCG Connect token. eco_check_access requires a UUID org_id; without an
// organisation no check can pass, so the request is refused locally.
type EcosystemAuthority struct {
	BaseURL string // e.g. https://beta.hakmicapitalgroup.com/api/public/ecosystem/v1
	HTTP    *http.Client
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	err     error
	expires time.Time
}

// NewEcosystemAuthority returns an authority client.
func NewEcosystemAuthority(baseURL string) *EcosystemAuthority {
	return &EcosystemAuthority{BaseURL: strings.TrimRight(baseURL, "/"), HTTP: &http.Client{Timeout: 10 * time.Second},
		now: time.Now, cache: map[string]cacheEntry{}}
}

var orgRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

// Check implements Authority.
func (a *EcosystemAuthority) Check(ctx context.Context, id Identity, org string, f Feature, fresh bool) error {
	if f.ProductID == "" || f.FeatureKey == "" {
		return &DenyError{Status: http.StatusForbidden, Code: "permission_not_configured",
			Msg: "no central App Access feature is mapped for this operation; nothing is allowed without one"}
	}
	if !orgRe.MatchString(org) {
		return &DenyError{Status: http.StatusForbidden, Code: "organization_required",
			Msg: "central authorization requires an HCG organisation; none is associated with this request"}
	}
	key := strings.Join([]string{id.Subject, id.SessionID, org, f.ProductID, f.FeatureKey}, "|")
	now := a.now()
	if !fresh {
		a.mu.Lock()
		if e, ok := a.cache[key]; ok && now.Before(e.expires) {
			a.mu.Unlock()
			return e.err
		}
		a.mu.Unlock()
	}
	body, _ := json.Marshal(map[string]string{"org_id": org, "product_id": f.ProductID, "feature_key": f.FeatureKey})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BaseURL+"/check", bytes.NewReader(body))
	if err != nil {
		return AsDeny(err)
	}
	req.Header.Set("Authorization", "Bearer "+id.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return &DenyError{Status: http.StatusServiceUnavailable, Code: "hcg_unavailable", Msg: "HCG could not be reached to check this permission; nothing was allowed"}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var result error
	switch {
	case resp.StatusCode == http.StatusOK:
		var r struct {
			Allowed *bool  `json:"allowed"`
			Layer   string `json:"layer"`
			Reason  string `json:"reason"`
		}
		if json.Unmarshal(data, &r) != nil || r.Allowed == nil {
			result = &DenyError{Status: http.StatusServiceUnavailable, Code: "hcg_unavailable", Msg: "HCG returned a malformed permission response; nothing was allowed"}
		} else if !*r.Allowed {
			code := "permission_denied"
			if r.Reason == "revoked" {
				code = "access_revoked"
			}
			result = &DenyError{Status: http.StatusForbidden, Code: code, Layer: r.Layer,
				Msg: fmt.Sprintf("HCG App Access denied %s/%s (%s)", f.ProductID, f.FeatureKey, r.Reason)}
		}
	case resp.StatusCode == http.StatusUnauthorized:
		result = &DenyError{Status: http.StatusUnauthorized, Code: "hcg_session_ended", Msg: "HCG no longer accepts this sign-in; sign in to HCG Connect again"}
	default:
		return &DenyError{Status: http.StatusServiceUnavailable, Code: "hcg_unavailable", Msg: fmt.Sprintf("HCG could not check this permission (HTTP %d); nothing was allowed", resp.StatusCode)}
	}
	ttl := AllowCacheTTL
	if result != nil {
		ttl = DenyCacheTTL
	}
	a.mu.Lock()
	a.cache[key] = cacheEntry{err: result, expires: now.Add(ttl)}
	a.mu.Unlock()
	return result
}

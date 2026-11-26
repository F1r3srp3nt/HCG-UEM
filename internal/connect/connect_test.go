package connect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func mint(t *testing.T, k *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	d := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func jwksServer(k *ecdsa.PrivateKey, kid string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		x := make([]byte, 32)
		y := make([]byte, 32)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}}})
	}))
}

func TestJWKSVerifier(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := jwksServer(k, "k1")
	defer srv.Close()
	iss := "https://issuer.example/auth/v1"
	v := NewJWKSVerifier(iss, srv.URL, []TrustedClient{{ClientID: "client-uem", App: "hcg.uem.client.macos"}})
	ok := map[string]any{"iss": iss, "sub": "11111111-1111-4111-8111-111111111111", "aud": "authenticated", "role": "authenticated",
		"exp": time.Now().Add(time.Hour).Unix(), "client_id": "client-uem", "session_id": "s1"}
	id, err := v.Verify(context.Background(), mint(t, k, "k1", ok))
	if err != nil || id.App != "hcg.uem.client.macos" || id.SessionID != "s1" || id.StepUpSatisfied() {
		t.Fatalf("%+v %v", id, err)
	}
	bad := []func(map[string]any){
		func(m map[string]any) { m["iss"] = "https://evil" },
		func(m map[string]any) { m["aud"] = "other" },
		func(m map[string]any) { m["client_id"] = "another-app" },
		func(m map[string]any) { m["exp"] = time.Now().Add(-time.Hour).Unix() },
		func(m map[string]any) { m["sub"] = "not-a-uuid" },
		func(m map[string]any) { delete(m, "exp") },
	}
	for i, mut := range bad {
		c := map[string]any{}
		for k2, v2 := range ok {
			c[k2] = v2
		}
		mut(c)
		if _, err := v.Verify(context.Background(), mint(t, k, "k1", c)); err == nil {
			t.Fatalf("mutation %d accepted", i)
		}
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := v.Verify(context.Background(), mint(t, other, "k1", ok)); err == nil {
		t.Fatal("wrong signing key accepted")
	}
	none := NewJWKSVerifier(iss, srv.URL, nil)
	if _, err := none.Verify(context.Background(), mint(t, k, "k1", ok)); AsDeny(err).Code != "hcg_connect_not_configured" {
		t.Fatalf("unconfigured verifier: %v", err)
	}
}

func TestEcosystemAuthorityFailsClosed(t *testing.T) {
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	a := NewEcosystemAuthority(srv.URL)
	id := Identity{Subject: "u", Token: "tok"}
	org := "22222222-2222-4222-8222-222222222222"
	f := Feature{ProductID: "hcg.uem", FeatureKey: "uem.devices.read"}
	status, body = 200, `{"allowed":true,"layer":"licence"}`
	if err := a.Check(context.Background(), id, org, f, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		s int
		b string
	}{{200, `{"allowed":false,"reason":"revoked"}`}, {200, `{}`}, {200, `not json`}, {500, ``}, {503, `{}`}, {429, ``}, {200, `{"allowed":"true"}`}} {
		status, body = tc.s, tc.b
		if err := a.Check(context.Background(), id, org, f, true); err == nil {
			t.Fatalf("allowed on %d %s", tc.s, tc.b)
		}
	}
	if err := a.Check(context.Background(), id, "", f, true); AsDeny(err).Code != "organization_required" {
		t.Fatal("check without org not refused")
	}
	if err := a.Check(context.Background(), id, org, Feature{}, true); AsDeny(err).Code != "permission_not_configured" {
		t.Fatal("unmapped feature not refused")
	}
	srv.Close()
	if err := a.Check(context.Background(), id, org, f, true); AsDeny(err).Code != "hcg_unavailable" {
		t.Fatalf("outage: %v", err)
	}
}

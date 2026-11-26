package devcrypto

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSignVerifyRoundTripAndBinding(t *testing.T) {
	k, err := GenerateSoftwareKey()
	if err != nil {
		t.Fatal(err)
	}
	in := ProofInput{ChallengeID: "chl_x", Nonce: "n", DeviceID: "hcgd_x", CredentialID: "cred_x",
		Audience: "hcg.uem", Operation: "uem.authenticate", Environment: "development", AccessToken: "tok"}
	sig, err := Sign(k, Canonical(in))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(&k.PublicKey, Canonical(in), sig) {
		t.Fatal("valid signature rejected")
	}
	// Every bound field must change the canonical string.
	mut := []func(*ProofInput){
		func(p *ProofInput) { p.ChallengeID = "chl_y" },
		func(p *ProofInput) { p.Nonce = "m" },
		func(p *ProofInput) { p.DeviceID = "hcgd_y" },
		func(p *ProofInput) { p.CredentialID = "cred_y" },
		func(p *ProofInput) { p.Audience = "hcg-erp" },
		func(p *ProofInput) { p.Operation = "uem.other" },
		func(p *ProofInput) { p.Environment = "production" },
		func(p *ProofInput) { p.AccessToken = "other" },
		func(p *ProofInput) { p.BodySHA256 = SHA256Hex([]byte("x")) },
	}
	for i, m := range mut {
		c := in
		m(&c)
		if Verify(&k.PublicKey, Canonical(c), sig) {
			t.Fatalf("mutation %d still verified", i)
		}
	}
}

func TestParsePublicKeyRejectsOtherCurves(t *testing.T) {
	if _, _, err := ParsePublicKey("bm90IGEga2V5"); err == nil {
		t.Fatal("accepted garbage")
	}
	k, _ := GenerateSoftwareKey()
	b64, _ := EncodePublicKey(&k.PublicKey)
	pub, der, err := ParsePublicKey(b64)
	if err != nil || !pub.Equal(&k.PublicKey) || len(Fingerprint(der)) != 64 {
		t.Fatalf("round trip failed: %v", err)
	}
}

// vector is the cross-language test vector shared with the Swift client.
type vector struct {
	Description string     `json:"description"`
	PrivateKeyD string     `json:"privateKeyPkcs8"`
	PublicKey   string     `json:"publicKey"`
	Fingerprint string     `json:"fingerprint"`
	Input       ProofInput `json:"input"`
	Canonical   string     `json:"canonical"`
	Signature   string     `json:"signature"`
}

// TestVectors checks testdata/vectors/proof-v1.json. Set
// HCG_UEM_WRITE_VECTORS=1 to regenerate it.
func TestVectors(t *testing.T) {
	path := "../../testdata/vectors/proof-v1.json"
	if os.Getenv("HCG_UEM_WRITE_VECTORS") == "1" {
		k, _ := GenerateSoftwareKey()
		p8, _ := x509.MarshalPKCS8PrivateKey(k)
		pub, _ := EncodePublicKey(&k.PublicKey)
		_, der, _ := ParsePublicKey(pub)
		in := ProofInput{ChallengeID: "chl_aaaaaaaaaaaaaaaaaaaaaaaaaa", Nonce: "Zm9vYmFyYmF6cXV4cXV1eA",
			DeviceID: "hcgd_bbbbbbbbbbbbbbbbbbbbbbbbbb", CredentialID: "cred_cccccccccccccccccccccccccc",
			Audience: "hcg.uem", Operation: "uem.authenticate", Environment: "development",
			AccessToken: "example.access.token", BodySHA256: SHA256Hex([]byte(`{"hello":"world"}`))}
		sig, _ := Sign(k, Canonical(in))
		v := vector{Description: "hcg.uem.proof/1 test vector (test key only; never use in production)",
			PrivateKeyD: base64.StdEncoding.EncodeToString(p8), PublicKey: pub, Fingerprint: Fingerprint(der),
			Input: in, Canonical: Canonical(in), Signature: sig}
		b, _ := json.MarshalIndent([]vector{v}, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(b, &vs); err != nil || len(vs) == 0 {
		t.Fatalf("bad vectors: %v", err)
	}
	for _, v := range vs {
		pub, der, err := ParsePublicKey(v.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if Fingerprint(der) != v.Fingerprint {
			t.Fatal("fingerprint mismatch")
		}
		if Canonical(v.Input) != v.Canonical {
			t.Fatalf("canonical mismatch:\n%s\nvs\n%s", Canonical(v.Input), v.Canonical)
		}
		if strings.Count(v.Canonical, "\n") != 9 {
			t.Fatal("canonical must have exactly ten lines")
		}
		if !Verify(pub, v.Canonical, v.Signature) {
			t.Fatal("vector signature rejected")
		}
		p8, _ := base64.StdEncoding.DecodeString(v.PrivateKeyD)
		k, err := x509.ParsePKCS8PrivateKey(p8)
		if err != nil || !k.(*ecdsa.PrivateKey).PublicKey.Equal(pub) {
			t.Fatal("vector private key does not match public key")
		}
	}
}

// Command hcg-uem-devkey is a DEVELOPMENT tool that acts as an HCG UEM
// endpoint with a software key stored in a local file. It exists to drive
// the API (and to confirm administrative operations requested by the
// console) before native clients are released. It refuses production.
//
//	hcg-uem-devkey enroll  -server http://127.0.0.1:7700 -token dev-admin-a -name "Admin A" -out admin-a.json
//	hcg-uem-devkey prove   -device admin-a.json -token dev-admin-a -op uem.device.authenticate
//	hcg-uem-devkey confirm -device admin-a.json -token dev-admin-a -challenge chl_…
//	hcg-uem-devkey posture -device admin-a.json -token dev-admin-a
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/sdk/go/uem"
)

type deviceFile struct {
	Warning      string        `json:"warning"`
	Server       string        `json:"server"`
	Environment  c.Environment `json:"environment"`
	DeviceID     string        `json:"deviceId"`
	CredentialID string        `json:"credentialId"`
	PrivateKey   string        `json:"privateKeyPkcs8"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "enroll":
		err = enroll(args)
	case "prove", "confirm", "posture":
		err = withDevice(cmd, args)
	default:
		usage()
	}
	if err != nil {
		var ae *uem.APIError
		if errors.As(err, &ae) {
			b, _ := json.MarshalIndent(ae, "", "  ")
			fmt.Fprintln(os.Stderr, string(b))
		}
		fmt.Fprintln(os.Stderr, "hcg-uem-devkey:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: hcg-uem-devkey enroll|prove|confirm|posture [flags]  (development only)")
	os.Exit(2)
}

func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "http://127.0.0.1:7700", "HCG UEM base URL")
	token := fs.String("token", "", "HCG Connect access token (development token)")
	name := fs.String("name", "", "display name")
	code := fs.String("code", "", "one-time enrollment code")
	category := fs.String("category", "computer", "device category")
	platform := fs.String("platform", runtime.GOOS, "platform key (see /v1/capabilities/platforms)")
	out := fs.String("out", "device.dev.json", "device file to write (contains a private key)")
	class := fs.String("class", "", "requested classification (e.g. administrative; approval-gated classes wait for approval)")
	claimHW := fs.Bool("dev-claim-hardware", false, "DEVELOPMENT ONLY: falsely claim hardware key protection so approval-gated classes can be exercised")
	_ = fs.Parse(args)
	cl := uem.New(*server, *token)
	var h struct {
		Environment c.Environment `json:"environment"`
	}
	if err := cl.Do(context.Background(), "GET", "/v1/health", "", nil, &h); err != nil {
		return err
	}
	if h.Environment != c.EnvDevelopment {
		return errors.New("refusing: this development tool stores a software key in a file and only works against a development deployment")
	}
	k, err := devcrypto.GenerateSoftwareKey()
	if err != nil {
		return err
	}
	sw, _ := uem.NewSoftwareSigner(k)
	var s uem.Signer = sw
	if *claimHW {
		fmt.Fprintln(os.Stderr, "WARNING: claiming hardware protection for a SOFTWARE key (development only)")
		s = devHardwareClaim{sw}
	}
	method := c.EnrollNativeClient
	if *code != "" {
		method = c.EnrollOneTimeCode
	}
	plat := *platform
	if plat == "darwin" {
		plat = "macos"
	}
	res, err := cl.Enroll(context.Background(), s, uem.EnrollOptions{Environment: h.Environment, Code: *code, Method: method, RequestedClass: *class,
		Profile: c.DeviceDescriptor{DisplayName: *name, Category: c.DeviceCategory(*category), Platform: plat, Architecture: runtime.GOARCH}})
	if err != nil {
		return err
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	b, _ := json.MarshalIndent(deviceFile{Warning: "DEVELOPMENT ONLY: software private key", Server: *server, Environment: h.Environment,
		DeviceID: res.DeviceID, CredentialID: res.CredentialID, PrivateKey: base64.StdEncoding.EncodeToString(p8)}, "", "  ")
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		return err
	}
	return printJSON(res)
}

func withDevice(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	path := fs.String("device", "device.dev.json", "device file")
	token := fs.String("token", "", "HCG Connect access token")
	op := fs.String("op", "uem.device.authenticate", "operation (prove)")
	challenge := fs.String("challenge", "", "challenge ID to confirm (confirm)")
	baseline := fs.Bool("dev-baseline", false, "posture: self-report the default compliance baseline as passing (development only)")
	_ = fs.Parse(args)
	b, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var f deviceFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	raw, _ := base64.StdEncoding.DecodeString(f.PrivateKey)
	k, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return err
	}
	s, _ := uem.NewSoftwareSigner(k.(*ecdsa.PrivateKey))
	d := uem.Device{DeviceID: f.DeviceID, CredentialID: f.CredentialID, Signer: s}
	cl := uem.New(f.Server, *token)
	ctx := context.Background()
	switch cmd {
	case "prove":
		dec, err := cl.Prove(ctx, d, *op, "")
		if err != nil {
			return err
		}
		return printJSON(dec)
	case "confirm":
		dec, err := cl.Confirm(ctx, d, *challenge)
		if err != nil {
			return err
		}
		return printJSON(dec)
	default:
		now := time.Now().UTC()
		st, err := cl.ReportPosture(ctx, d, c.PostureReport{Schema: c.PostureSchema, DeviceID: d.DeviceID, CollectedAt: now,
			Collector:    c.Collector{Product: "hcg-uem-devkey", Version: c.Version, Platform: runtime.GOOS},
			Observations: devObservations(*baseline)})
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"compliance": st})
	}
}

// devHardwareClaim misreports a software key as hardware-backed. It exists
// only so approval-gated classifications can be exercised in development.
type devHardwareClaim struct{ *uem.SoftwareSigner }

func (devHardwareClaim) Protection() c.KeyProtection { return c.KeyProtectionHardware }

func devObservations(baseline bool) []c.Observation {
	obs := []c.Observation{{Key: "os.name", Value: runtime.GOOS, Status: c.ObsInfo}, {Key: "keystore.hardware", Value: "software key (development)", Status: c.ObsWarning}}
	if baseline {
		for _, k := range []string{"disk.encryption", "system.integrity_protection", "gatekeeper.enabled", "passcode.set", "jailbreak.indicators"} {
			obs = append(obs, c.Observation{Key: k, Value: "development baseline (self-reported)", Status: c.ObsPass})
		}
	}
	return obs
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

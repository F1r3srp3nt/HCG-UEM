package api_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/f1r3srp3nt/hcg-uem/console"
	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/api"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/core"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/sdk/go/uem"
)

const (
	org    = "00000000-0000-4000-8000-0000000000c0"
	adminA = "00000000-0000-4000-8000-00000000a001"
	adminB = "00000000-0000-4000-8000-00000000b001"
	user   = "00000000-0000-4000-8000-00000000e001"
)

func setup(t *testing.T) *httptest.Server {
	srv, _ := setupSvc(t)
	return srv
}

func setupSvc(t *testing.T) (*httptest.Server, *core.Service) {
	t.Helper()
	cfg := core.DefaultConfig(c.EnvDevelopment)
	cfg.AdminOrganization = org
	cfg.DeviceStatus.Enabled = true
	auth := &connect.DevAuthority{}
	for _, op := range policy.AdminOperations {
		cfg.Features[op] = connect.Feature{ProductID: "hcg.uem", FeatureKey: "proposed." + op}
		for _, who := range []string{adminA, adminB} {
			auth.Grant(connect.DevGrant{Subject: who, Organization: org, ProductID: "hcg.uem", FeatureKey: "proposed." + op})
		}
	}
	v := &connect.DevVerifier{Tokens: map[string]connect.Identity{
		"tok-a": {Subject: adminA}, "tok-b": {Subject: adminB}, "tok-u": {Subject: user}, "tok-u-console": {Subject: user},
		"tok-a-console": {Subject: adminA}}}
	svc, err := core.New(cfg, &registry.MemStore{}, audit.NewMemory(), v, auth)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.New(svc, console.FS(), false).Handler())
	t.Cleanup(srv.Close)
	return srv, svc
}

// hardwareClaim is a TEST signer that claims hardware protection, standing
// in for a Secure Enclave key so admin-device flows can run in CI.
type hardwareClaim struct{ *uem.SoftwareSigner }

func (hardwareClaim) Protection() c.KeyProtection { return c.KeyProtectionHardware }

func compliantPosture(id string) c.PostureReport {
	return c.PostureReport{Schema: c.PostureSchema, DeviceID: id, CollectedAt: time.Now().UTC(), Collector: c.Collector{Product: "api-test", Platform: "linux"},
		Observations: []c.Observation{{Key: "disk.encryption", Status: c.ObsPass}}}
}

// enrollAdmin enrolls an Administrative Device: bootstrapped when approver is nil.
func enrollAdmin(t *testing.T, svc *core.Service, cl *uem.Client, name string, approver *uem.Client, approverDev *uem.Device) uem.Device {
	t.Helper()
	ctx := context.Background()
	s := hardwareClaim{signer(t)}
	res, err := cl.Enroll(ctx, s, uem.EnrollOptions{Environment: c.EnvDevelopment, Method: c.EnrollNativeClient, RequestedClass: "administrative",
		Profile: c.DeviceDescriptor{DisplayName: name, Category: c.CategoryComputer, Platform: "linux"}})
	if err != nil || res.State != c.StatePendingApproval {
		t.Fatalf("admin enroll: %+v %v", res, err)
	}
	if approver == nil {
		if _, err := svc.BootstrapApprove(res.ApprovalID, "test operator", "first administrator"); err != nil {
			t.Fatal(err)
		}
	} else {
		p, err := approver.Prove(ctx, *approverDev, policy.OpAdminApprovals, "")
		if err != nil || !p.Allowed {
			t.Fatalf("approver proof: %+v %v", p, err)
		}
		if err := approver.Do(ctx, http.MethodPost, "/v1/admin/approvals/"+res.ApprovalID+"/decision", p.ContextID, map[string]string{"decision": "approve"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	d := uem.Device{DeviceID: res.DeviceID, CredentialID: res.CredentialID, Signer: s}
	if st, err := cl.ReportPosture(ctx, d, compliantPosture(d.DeviceID)); err != nil || st != c.ComplianceCompliant {
		t.Fatalf("admin posture: %s %v", st, err)
	}
	return d
}

func signer(t *testing.T) *uem.SoftwareSigner {
	k, _ := devcrypto.GenerateSoftwareKey()
	s, _ := uem.NewSoftwareSigner(k)
	return s
}

func enrollSelf(t *testing.T, cl *uem.Client, name string) uem.Device {
	t.Helper()
	s := signer(t)
	res, err := cl.Enroll(context.Background(), s, uem.EnrollOptions{Environment: c.EnvDevelopment, Method: c.EnrollNativeClient,
		Profile: c.DeviceDescriptor{DisplayName: name, Category: c.CategoryComputer, Platform: "linux"}})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if res.State != c.StateEnrolled {
		t.Fatalf("state %s", res.State)
	}
	return uem.Device{DeviceID: res.DeviceID, CredentialID: res.CredentialID, Signer: s}
}

func TestAPIEndToEnd(t *testing.T) {
	srv, svc := setupSvc(t)
	ctx := context.Background()
	a := uem.New(srv.URL, "tok-a")
	b := uem.New(srv.URL, "tok-b")
	u := uem.New(srv.URL, "tok-u")
	devA := enrollAdmin(t, svc, a, "Admin A workstation", nil, nil)
	devB := enrollAdmin(t, svc, b, "Admin B workstation", a, &devA)
	devU := enrollSelf(t, u, "User laptop")

	// Device authentication → context → relying-service introspection.
	dec, err := u.Prove(ctx, devU, policy.OpAuthenticate, "")
	if err != nil || !dec.Allowed || dec.ContextID == "" {
		t.Fatalf("prove: %+v %v", dec, err)
	}
	in, err := u.Introspect(ctx, dec.ContextID, policy.OpAuthenticate, false)
	if err != nil || !in.Allowed {
		t.Fatalf("introspect: %+v %v", in, err)
	}
	// Posture (self-reported) and compliance.
	now := time.Now().UTC()
	st, err := u.ReportPosture(ctx, devU, c.PostureReport{Schema: c.PostureSchema, DeviceID: devU.DeviceID, CollectedAt: now,
		Collector: c.Collector{Product: "sdk-test", Platform: "linux"}, Observations: []c.Observation{
			{Key: "disk.encryption", Status: c.ObsPass}, {Key: "screenlock.enabled", Status: c.ObsPass},
			{Key: "jailbreak.indicators", Status: c.ObsPass}, {Key: "os.patch_level", Status: c.ObsInfo}}})
	if err != nil || st != c.ComplianceCompliant {
		t.Fatalf("posture: %s %v", st, err)
	}
	// Rotation keeps the Device ID.
	devU2, err := u.Rotate(ctx, devU, signer(t))
	if err != nil || devU2.DeviceID != devU.DeviceID || devU2.CredentialID == devU.CredentialID {
		t.Fatalf("rotate: %+v %v", devU2, err)
	}
	if d, _ := u.Prove(ctx, devU, policy.OpAuthenticate, ""); d.Allowed {
		t.Fatal("old credential still valid after rotation")
	}

	// Admin reads need central permission; the user has none.
	var out map[string]any
	if err := u.Do(ctx, http.MethodGet, "/v1/admin/devices", "", nil, &out); err == nil {
		t.Fatal("non-admin listed devices")
	}
	if err := a.Do(ctx, http.MethodGet, "/v1/admin/devices", "", nil, &out); err != nil {
		t.Fatal(err)
	}
	// Admin mutation without device proof is refused with a clear code.
	err = a.Do(ctx, http.MethodPost, "/v1/admin/devices/"+devU.DeviceID+"/transition", "", core.TransitionRequest{To: c.StateSuspended, Reason: "check"}, nil)
	var ae *uem.APIError
	if !errors.As(err, &ae) || ae.Code != "device_proof_required" {
		t.Fatalf("mutation without device proof: %v", err)
	}
	// Browser-console flow: the console session requests a challenge, the admin's device confirms it from another session.
	console := uem.New(srv.URL, "tok-a-console")
	ch, err := console.RequestChallenge(ctx, devA.DeviceID, policy.OpAdminLifecycle, "")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := a.Confirm(ctx, devA, ch.ID)
	if err != nil || !conf.Allowed {
		t.Fatalf("confirm: %+v %v", conf, err)
	}
	if err := console.Do(ctx, http.MethodPost, "/v1/admin/devices/"+devU.DeviceID+"/transition", conf.ContextID,
		core.TransitionRequest{To: c.StateSuspended, Reason: "investigation"}, nil); err != nil {
		t.Fatal(err)
	}
	if d, _ := u.Prove(ctx, devU2, policy.OpAuthenticate, ""); d.Allowed {
		t.Fatal("suspended device authenticated for an operational action")
	}
	// The earlier context is no longer valid (authoritative online check).
	if in, _ := u.Introspect(ctx, dec.ContextID, "", false); in.Allowed {
		t.Fatal("context survived suspension")
	}
	// Reactivation by admin B.
	pb, _ := b.Prove(ctx, devB, policy.OpAdminLifecycle, "")
	if err := b.Do(ctx, http.MethodPost, "/v1/admin/devices/"+devU.DeviceID+"/transition", pb.ContextID,
		core.TransitionRequest{To: c.StateActive, Reason: "cleared"}, nil); err != nil {
		t.Fatal(err)
	}
	if d, _ := u.Prove(ctx, devU2, policy.OpAuthenticate, ""); !d.Allowed {
		t.Fatalf("reactivated device refused: %+v", d.Reasons)
	}
	// Audit verification endpoint.
	var v core.AuditVerification
	if err := a.Do(ctx, http.MethodGet, "/v1/admin/audit/verify", "", nil, &v); err != nil || !v.Valid || v.Records < 10 {
		t.Fatalf("audit: %+v %v", v, err)
	}
}

func TestAPIHardening(t *testing.T) {
	srv := setup(t)
	// Unknown fields are rejected.
	resp, err := http.Post(srv.URL+"/v1/enrollment/challenges", "application/json", strings.NewReader(`{"environment":"development","publicKey":"x","isAdmin":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field accepted: %d", resp.StatusCode)
	}
	// Security headers.
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing security headers")
	}
	// Oversized body.
	big := strings.NewReader(`{"environment":"` + strings.Repeat("a", api.MaxBody+10) + `"}`)
	resp, _ = http.Post(srv.URL+"/v1/enrollment/challenges", "application/json", big)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
	// Invalid token is refused, not treated as anonymous.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/me/devices", nil)
	req.Header.Set("Authorization", "Bearer nope")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("invalid token: %d", resp.StatusCode)
	}
	// Console is served.
	resp, _ = http.Get(srv.URL + "/console/")
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "HCG UEM") {
		t.Fatalf("console: %d", resp.StatusCode)
	}
	// Platforms are public.
	resp, _ = http.Get(srv.URL + "/v1/capabilities/platforms")
	if resp.StatusCode != 200 {
		t.Fatal("platforms")
	}
}

func TestAPIDeviceStatus(t *testing.T) {
	srv := setup(t)
	ctx := context.Background()
	u := uem.New(srv.URL, "tok-u")
	dev := enrollSelf(t, u, "User laptop")
	doc, err := u.OwnerDeviceStatus(ctx, dev.DeviceID)
	if err != nil || doc.Schema != c.DeviceStatusSchema || doc.Device.Standing != c.StandingGood || doc.Authority.ConsumerMayAuthorize {
		t.Fatalf("%+v %v", doc, err)
	}
	self, err := u.SelfDeviceStatus(ctx, dev)
	if err != nil || self.Device.DeviceID != dev.DeviceID {
		t.Fatalf("%+v %v", self, err)
	}
	// Someone else's device is not found; no token is refused.
	if _, err := uem.New(srv.URL, "tok-a").OwnerDeviceStatus(ctx, dev.DeviceID); err == nil {
		t.Fatal("another person read the status")
	}
	if _, err := uem.New(srv.URL, "").OwnerDeviceStatus(ctx, dev.DeviceID); err == nil {
		t.Fatal("anonymous status read")
	}
}

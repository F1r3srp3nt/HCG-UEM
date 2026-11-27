package core

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

const (
	org      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	founder  = "f0f0f0f0-0000-4000-8000-000000000001"
	adminA   = "a0a0a0a0-0000-4000-8000-000000000002"
	adminB   = "b0b0b0b0-0000-4000-8000-000000000003"
	employee = "e0e0e0e0-0000-4000-8000-000000000004"
)

type harness struct {
	t     *testing.T
	svc   *Service
	auth  *connect.DevAuthority
	now   time.Time
	ctx   context.Context
	store *registry.MemStore
	log   *audit.Log
}

func caller(subject string) *Caller {
	return &Caller{Identity: &connect.Identity{Subject: subject, Token: "tok-" + subject, ExpiresAt: time.Now().Add(time.Hour)}, Organization: org, IP: "10.0.0." + subject[:1]}
}

func newHarness(t *testing.T, env c.Environment) *harness {
	t.Helper()
	h := &harness{t: t, auth: &connect.DevAuthority{}, now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), ctx: context.Background(),
		store: &registry.MemStore{}, log: audit.NewMemory()}
	cfg := DefaultConfig(env)
	cfg.AdminOrganization = org
	cfg.DeviceStatus.Enabled = env != c.EnvProduction // draft interface: never in production
	for _, op := range policy.AdminOperations {
		cfg.Features[op] = connect.Feature{ProductID: "hcg.uem", FeatureKey: "proposed." + op}
	}
	cfg.Features["example.erp.governance.critical"] = connect.Feature{ProductID: "hcg-erp", FeatureKey: "proposed.governance.critical"}
	svc, err := New(cfg, h.store, h.log, &connect.DevVerifier{}, h.auth)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return h.now })
	h.svc = svc
	for _, who := range []string{adminA, adminB} {
		for _, op := range policy.AdminOperations {
			h.auth.Grant(connect.DevGrant{Subject: who, Organization: org, ProductID: "hcg.uem", FeatureKey: "proposed." + op})
		}
	}
	return h
}

func (h *harness) advance(d time.Duration) { h.now = h.now.Add(d) }

type device struct {
	id, cred string
	key      *ecdsa.PrivateKey
	pub      string
}

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	k, err := devcrypto.GenerateSoftwareKey()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := devcrypto.EncodePublicKey(&k.PublicKey)
	return k, p
}

func (h *harness) enroll(cl *Caller, req c.EnrollmentRequest) (device, c.EnrollmentResult, error) {
	k, pub := newKey(h.t)
	req.PublicKey = pub
	if req.Environment == "" {
		req.Environment = h.svc.cfg.Environment
	}
	ch, err := h.svc.EnrollmentChallenge(h.ctx, cl, c.EnrollmentChallengeRequest{Environment: req.Environment, PublicKey: pub})
	if err != nil {
		return device{}, c.EnrollmentResult{}, err
	}
	_, der, _ := devcrypto.ParsePublicKey(pub)
	req.ChallengeID = ch.ID
	sig, _ := devcrypto.Sign(k, devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, CredentialID: devcrypto.Fingerprint(der),
		Audience: Audience, Operation: OpEnroll, Environment: string(req.Environment), AccessToken: cl.token(),
		BodySHA256: devcrypto.SHA256Hex([]byte(EnrollmentBinding(req)))}))
	req.Signature = sig
	res, err := h.svc.Enroll(h.ctx, cl, req)
	return device{id: res.DeviceID, cred: res.CredentialID, key: k, pub: pub}, res, err
}

func profile(name string, cat c.DeviceCategory) c.DeviceDescriptor {
	return c.DeviceDescriptor{DisplayName: name, Category: cat, Platform: "macos", OS: "macOS", OSVersion: "15.1", Architecture: "arm64"}
}

// selfEnroll enrolls a personal device for subject (no approval needed).
func (h *harness) selfEnroll(subject, name string) device {
	d, res, err := h.enroll(caller(subject), c.EnrollmentRequest{Method: c.EnrollNativeClient, ClaimedProtection: c.KeyProtectionHardware,
		Profile: profile(name, c.CategoryComputer)})
	if err != nil {
		h.t.Fatalf("self enroll: %v", err)
	}
	if res.State != c.StateEnrolled {
		h.t.Fatalf("personal enrollment state %s", res.State)
	}
	return d
}

// adminDevice enrolls an Administrative Device for subject: the first one
// through the host bootstrap ceremony, later ones approved by approver.
func (h *harness) adminDevice(subject, name, approver string, approverDev *device) device {
	h.t.Helper()
	d, res, err := h.enroll(caller(subject), c.EnrollmentRequest{Method: c.EnrollNativeClient, ClaimedProtection: c.KeyProtectionHardware,
		RequestedClass: "administrative", Profile: profile(name, c.CategoryComputer)})
	if err != nil || res.State != c.StatePendingApproval {
		h.t.Fatalf("admin enroll: %+v %v", res, err)
	}
	if approverDev == nil {
		if _, err := h.svc.BootstrapApprove(res.ApprovalID, "test operator", "first administrator"); err != nil {
			h.t.Fatalf("bootstrap: %v", err)
		}
	} else if _, err := h.svc.DecideApproval(h.ctx, caller(approver), res.ApprovalID, "approve", "", h.adminCtx(approver, *approverDev, policy.OpAdminApprovals)); err != nil {
		h.t.Fatalf("approve admin device: %v", err)
	}
	h.reportPosture(d, caller(subject), goodPosture(h.now))
	return d
}

// admins returns Administrative Devices for admin A (bootstrapped) and admin B (approved by A).
func (h *harness) admins() (device, device) {
	a := h.adminDevice(adminA, "Admin A workstation", "", nil)
	b := h.adminDevice(adminB, "Admin B workstation", adminA, &a)
	return a, b
}

func (h *harness) proof(cl *Caller, d device, op string, body string) c.ProofSubmission {
	ch, err := h.svc.IssueChallenge(h.ctx, cl, c.ChallengeRequest{DeviceID: d.id, Operation: op})
	if err != nil {
		h.t.Fatalf("challenge: %v", err)
	}
	bodySHA := ""
	if body != "" {
		bodySHA = body
	}
	sig, _ := devcrypto.Sign(d.key, devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: d.id,
		CredentialID: d.cred, Audience: ch.Audience, Operation: op, Environment: string(ch.Environment), SessionHash: ch.SessionBinding, BodySHA256: bodySHA}))
	return c.ProofSubmission{ChallengeID: ch.ID, CredentialID: d.cred, Signature: sig, BodySHA256: bodySHA}
}

// adminCtx performs a device proof for an admin operation and returns the context.
func (h *harness) adminCtx(subject string, d device, op string) string {
	cl := caller(subject)
	dec := h.svc.VerifyProof(h.ctx, cl, h.proof(cl, d, op, ""))
	if !dec.Allowed {
		h.t.Fatalf("admin proof for %s denied: %+v", op, dec.Reasons)
	}
	return dec.ContextID
}

func (h *harness) reportPosture(d device, cl *Caller, obs []c.Observation) c.ComplianceStatus {
	rep := c.PostureReport{Schema: c.PostureSchema, DeviceID: d.id, CollectedAt: h.now, Collector: c.Collector{Product: "test"}, Observations: obs}
	raw, _ := json.Marshal(rep)
	sum := devcrypto.SHA256Hex(raw)
	st, err := h.svc.SubmitPosture(h.ctx, cl, h.proof(cl, d, policy.OpPostureReport, sum), rep, sum)
	if err != nil {
		h.t.Fatalf("posture: %v", err)
	}
	return st
}

func goodPosture(now time.Time) []c.Observation {
	return []c.Observation{{Key: "disk.encryption", Status: c.ObsPass, ObservedAt: now}, {Key: "system.integrity_protection", Status: c.ObsPass, ObservedAt: now},
		{Key: "gatekeeper.enabled", Status: c.ObsPass, ObservedAt: now}, {Key: "os.version", Status: c.ObsInfo, Value: "15.1", ObservedAt: now}}
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestEndToEndFounderSovereignScenario(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()

	// Admin A issues a Sovereign enrollment code for the founder.
	ctxA := h.adminCtx(adminA, devA, policy.OpAdminEnrollment)
	code1, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvProduction,
		IntendedUser: founder, Organization: org, Category: c.CategoryComputer, RequestedClass: "sovereign"}, ctxA)
	if err != nil {
		t.Fatal(err)
	}
	// The context was single-use.
	if _, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryComputer}, ctxA); err == nil {
		t.Fatal("single-use admin context reused")
	}
	// Someone else cannot use the founder's code.
	if _, _, err := h.enroll(caller(employee), c.EnrollmentRequest{Code: code1.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
		Profile: profile("Not the founder", c.CategoryComputer)}); code(t, err) != "code_user_mismatch" {
		t.Fatalf("code used by another person: %v", err)
	}
	// The device cannot classify itself: requested classification in the request is ignored in favour of the code.
	fdev, res, err := h.enroll(caller(founder), c.EnrollmentRequest{Code: code1.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
		RequestedClass: "personal", Profile: profile("Founder MacBook", c.CategoryComputer)})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != c.StatePendingApproval || res.ApprovalID == "" {
		t.Fatalf("sovereign enrollment must await approval: %+v", res)
	}
	// Code is single-use.
	if _, _, err := h.enroll(caller(founder), c.EnrollmentRequest{Code: code1.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
		Profile: profile("Again", c.CategoryComputer)}); err == nil {
		t.Fatal("enrollment code reused")
	}
	// The founder's device cannot authenticate while pending.
	fc := caller(founder)
	if d := h.svc.VerifyProof(h.ctx, fc, h.proof(fc, fdev, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("pending device authenticated")
	}

	// Requester (admin A) cannot approve; the owner (founder) cannot approve.
	h.auth.Grant(connect.DevGrant{Subject: founder, Organization: org, ProductID: "hcg.uem", FeatureKey: "proposed." + policy.OpAdminApprovals})
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminA), res.ApprovalID, "approve", "", h.adminCtx(adminA, devA, policy.OpAdminApprovals)); code(t, err) != "self_approval" {
		t.Fatalf("self approval: %v", err)
	}
	// Admin B approving before hardware confirmation fails eligibility (key assurance).
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), res.ApprovalID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); code(t, err) != "classification_not_eligible" {
		t.Fatalf("approval without hardware confirmation: %v", err)
	}
	// Admin B confirms the Secure Enclave key in person, then approves.
	if _, err := h.svc.ManageCredential(h.ctx, caller(adminB), fdev.id, fdev.cred, CredentialAction{Action: "confirm_hardware", Reason: "verified in person"},
		h.adminCtx(adminB, devB, policy.OpAdminCredentials)); err != nil {
		t.Fatal(err)
	}
	ap, err := h.svc.DecideApproval(h.ctx, caller(adminB), res.ApprovalID, "approve", "ok", h.adminCtx(adminB, devB, policy.OpAdminApprovals))
	if err != nil || ap.Status != c.ApprovalApplied {
		t.Fatalf("approval: %+v %v", ap, err)
	}

	// Product rule: critical governance needs a Sovereign Device.
	h.addRule(t, adminA, devA, adminB, devB, policy.Rule{Operation: "example.erp.governance.critical", Product: "hcg-erp", RequireHuman: true,
		RequireCentral: true, RequireDevice: true, RequireOwnDevice: true, AllowedClassifications: []string{"sovereign"}, OnlineCheck: true,
		RequireCompliance: true, ContextTTL: trust.Duration(time.Minute), SingleUse: true})

	// Founder on the sovereign device, but WITHOUT the central human permission: denied (no founder bypass).
	if d := h.svc.VerifyProof(h.ctx, fc, h.proof(fc, fdev, "example.erp.governance.critical", "")); d.Allowed {
		t.Fatal("founder bypassed central permission")
	}
	h.auth.Grant(connect.DevGrant{Subject: founder, Organization: org, ProductID: "hcg-erp", FeatureKey: "proposed.governance.critical"})
	// Permission granted, but no fresh compliant posture yet: denied.
	if d := h.svc.VerifyProof(h.ctx, fc, h.proof(fc, fdev, "example.erp.governance.critical", "")); d.Allowed {
		t.Fatal("sovereign operation allowed without posture")
	}
	if st := h.reportPosture(fdev, fc, goodPosture(h.now)); st != c.ComplianceCompliant {
		t.Fatalf("compliance %s", st)
	}
	d := h.svc.VerifyProof(h.ctx, fc, h.proof(fc, fdev, "example.erp.governance.critical", ""))
	if !d.Allowed || d.ContextID == "" {
		t.Fatalf("sovereign operation refused: %+v", d.Reasons)
	}
	// The relying product introspects (authoritative online check) and consumes it.
	if in := h.svc.Introspect(h.ctx, fc, c.IntrospectRequest{ContextID: d.ContextID, Operation: "example.erp.governance.critical"}); !in.Allowed {
		t.Fatalf("introspection refused: %+v", in.Reasons)
	}
	if in := h.svc.Introspect(h.ctx, fc, c.IntrospectRequest{ContextID: d.ContextID}); in.Allowed {
		t.Fatal("single-use context reused")
	}
	// Founder from an unregistered computer: there is no device to prove, so nothing is allowed.
	other := device{id: fdev.id, cred: fdev.cred}
	other.key, _ = newKey(t)
	if d := h.svc.VerifyProof(h.ctx, fc, h.proof(fc, other, "example.erp.governance.critical", "")); d.Allowed {
		t.Fatal("knowing the Device ID was enough")
	}
	// Audit chain intact and contains the decisions.
	if err := h.log.VerifyAll(); err != nil {
		t.Fatal(err)
	}
}

// addRule adds a product policy rule via the governed approval path.
func (h *harness) addRule(t *testing.T, proposer string, pdev device, approver string, adev device, r policy.Rule) {
	t.Helper()
	gov, err := h.svc.Governance(h.ctx, caller(proposer))
	if err != nil {
		t.Fatal(err)
	}
	set := gov["policies"].(policy.Set)
	set.Revision++
	set.Rules = append(set.Rules, r)
	doc, _ := json.Marshal(set)
	ap, err := h.svc.ProposeGovernanceChange(h.ctx, caller(proposer), c.ApprovalPolicyChange, doc, "add product rule", h.adminCtx(proposer, pdev, policy.OpAdminPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(proposer), ap.ID, "approve", "", h.adminCtx(proposer, pdev, policy.OpAdminApprovals)); code(t, err) != "self_approval" {
		t.Fatalf("policy self-approval: %v", err)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(approver), ap.ID, "approve", "", h.adminCtx(approver, adev, policy.OpAdminApprovals)); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationIsImmediateForOnlineChecks(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	emp := h.selfEnroll(employee, "Employee laptop")
	ec := caller(employee)
	d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, emp, policy.OpAuthenticate, ""))
	if !d.Allowed || d.ContextID == "" {
		t.Fatalf("%+v", d.Reasons)
	}
	if in := h.svc.Introspect(h.ctx, ec, c.IntrospectRequest{ContextID: d.ContextID}); !in.Allowed {
		t.Fatalf("%+v", in.Reasons)
	}
	start := time.Now()
	if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), emp.id, TransitionRequest{To: c.StateRevoked, Reason: "lost", Confirm: emp.id},
		h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); err != nil {
		t.Fatal(err)
	}
	in := h.svc.Introspect(h.ctx, ec, c.IntrospectRequest{ContextID: d.ContextID})
	latency := time.Since(start)
	if in.Allowed {
		t.Fatal("revoked device's context still valid")
	}
	t.Logf("revocation → authoritative denial latency (in-process): %s", latency)
	// The revoked credential never authenticates again.
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, emp, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("revoked device authenticated")
	}
	// Revocation without confirmation is refused.
	if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), devB.id, TransitionRequest{To: c.StateRevoked, Reason: "x y z"},
		h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); code(t, err) != "invalid_transition" {
		t.Fatalf("unconfirmed revoke: %v", err)
	}
}

func TestReplayAndBindingProtection(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	dev := h.selfEnroll(employee, "Laptop")
	ec := caller(employee)
	p := h.proof(ec, dev, policy.OpAuthenticate, "")
	if d := h.svc.VerifyProof(h.ctx, ec, p); !d.Allowed {
		t.Fatalf("%+v", d.Reasons)
	}
	if d := h.svc.VerifyProof(h.ctx, ec, p); d.Allowed || d.Reasons[0].Code != "challenge_unknown" {
		t.Fatalf("replay accepted: %+v", d)
	}
	// Expired challenge.
	p2 := h.proof(ec, dev, policy.OpAuthenticate, "")
	h.advance(2 * time.Minute)
	if d := h.svc.VerifyProof(h.ctx, ec, p2); d.Allowed {
		t.Fatal("expired challenge accepted")
	}
	// A different person's session cannot use the challenge.
	p3 := h.proof(ec, dev, policy.OpAuthenticate, "")
	if d := h.svc.VerifyProof(h.ctx, caller(adminA), p3); d.Allowed {
		t.Fatal("challenge used by another person")
	}
	// Another person cannot use someone else's device even with a valid proof.
	ac := caller(adminA)
	if d := h.svc.VerifyProof(h.ctx, ac, h.proof(ac, dev, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("device used by a person it is not assigned to")
	}
	// Context bound to session: another session of the same person can't introspect it.
	d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, dev, policy.OpAuthenticate, ""))
	other := caller(employee)
	other.Identity.Token = "different-session"
	if in := h.svc.Introspect(h.ctx, other, c.IntrospectRequest{ContextID: d.ContextID}); in.Allowed {
		t.Fatal("context used from another session")
	}
}

func TestCrossSessionConfirmation(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	devA, _ := h.admins()
	console := caller(adminA)
	console.Identity.Token = "console-session"
	native := caller(adminA) // the native client's own session
	ch, err := h.svc.IssueChallenge(h.ctx, console, c.ChallengeRequest{DeviceID: devA.id, Operation: policy.OpAdminLifecycle})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.svc.GetChallenge(h.ctx, native, ch.ID)
	if err != nil || got.SessionBinding != ch.SessionBinding {
		t.Fatalf("native client cannot read own pending challenge: %v", err)
	}
	if _, err := h.svc.GetChallenge(h.ctx, caller(adminB), ch.ID); err == nil {
		t.Fatal("another person read the challenge")
	}
	sig, _ := devcrypto.Sign(devA.key, devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: got.ID, Nonce: got.Nonce, DeviceID: devA.id,
		CredentialID: devA.cred, Audience: got.Audience, Operation: got.Operation, Environment: string(got.Environment), SessionHash: got.SessionBinding}))
	d := h.svc.VerifyProof(h.ctx, native, c.ProofSubmission{ChallengeID: ch.ID, CredentialID: devA.cred, Signature: sig})
	if !d.Allowed {
		t.Fatalf("%+v", d.Reasons)
	}
	// The context belongs to the console session, not the native one.
	if in := h.svc.Introspect(h.ctx, native, c.IntrospectRequest{ContextID: d.ContextID}); in.Allowed {
		t.Fatal("context bound to the wrong session")
	}
	devE := h.selfEnroll(employee, "E")
	if _, err := h.svc.TransitionDevice(h.ctx, console, devE.id, TransitionRequest{To: c.StateSuspended, Reason: "investigation"}, d.ContextID); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentCodeSafeguards(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, _ := h.admins()
	mk := func(req c.EnrollmentCodeRequest) c.EnrollmentCode {
		cd, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), req, h.adminCtx(adminA, devA, policy.OpAdminEnrollment))
		if err != nil {
			t.Fatal(err)
		}
		return cd
	}
	if _, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvDevelopment, Category: c.CategoryServer},
		h.adminCtx(adminA, devA, policy.OpAdminEnrollment)); code(t, err) != "environment_mismatch" {
		t.Fatalf("env-bound: %v", err)
	}
	cd := mk(c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryServer, RequestedClass: "managed",
		AllowWithoutHumanToken: true, Method: c.EnrollServer, Organization: org})
	// Five wrong secrets revoke the code.
	bad := cd.Code[:len(cd.Code)-4] + "aaaa"
	if bad == cd.Code {
		bad = cd.Code[:len(cd.Code)-4] + "bbbb"
	}
	for i := 0; i < 5; i++ {
		if _, _, err := h.enroll(&Caller{IP: "192.0.2." + string(rune('1'+i))}, c.EnrollmentRequest{Code: bad, Method: c.EnrollServer,
			ClaimedProtection: c.KeyProtectionSoftware, Profile: profile("srv", c.CategoryServer)}); code(t, err) != "code_invalid" {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, _, err := h.enroll(&Caller{IP: "192.0.2.99"}, c.EnrollmentRequest{Code: cd.Code, Method: c.EnrollServer,
		ClaimedProtection: c.KeyProtectionSoftware, Profile: profile("srv", c.CategoryServer)}); code(t, err) != "code_invalid" {
		t.Fatalf("code survived brute force: %v", err)
	}
	// Expiry.
	cd2 := mk(c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryServer, AllowWithoutHumanToken: true, Method: c.EnrollServer, TTLSeconds: 60})
	h.advance(2 * time.Minute)
	if _, _, err := h.enroll(&Caller{}, c.EnrollmentRequest{Code: cd2.Code, Method: c.EnrollServer, ClaimedProtection: c.KeyProtectionSoftware,
		Profile: profile("srv", c.CategoryServer)}); code(t, err) != "code_expired" {
		t.Fatalf("expired code: %v", err)
	}
	// Revocation.
	cd3 := mk(c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryServer, AllowWithoutHumanToken: true, Method: c.EnrollServer})
	if err := h.svc.RevokeEnrollmentCode(h.ctx, caller(adminA), cd3.ID, h.adminCtx(adminA, devA, policy.OpAdminEnrollment)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.enroll(&Caller{}, c.EnrollmentRequest{Code: cd3.Code, Method: c.EnrollServer, ClaimedProtection: c.KeyProtectionSoftware,
		Profile: profile("srv", c.CategoryServer)}); code(t, err) != "code_invalid" {
		t.Fatalf("revoked code: %v", err)
	}
	// A server code works without a person and the server gets a managed classification (after approval).
	cd4 := mk(c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryServer, RequestedClass: "managed", AllowWithoutHumanToken: true, Method: c.EnrollServer, Organization: org})
	_, res, err := h.enroll(&Caller{}, c.EnrollmentRequest{Code: cd4.Code, Method: c.EnrollServer, ClaimedProtection: c.KeyProtectionSoftware,
		Profile: profile("srv-1", c.CategoryServer)})
	if err != nil || res.State != c.StatePendingApproval {
		t.Fatalf("%+v %v", res, err)
	}
	// Human devices cannot use person-less codes.
	if _, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: c.CategoryComputer,
		AllowWithoutHumanToken: true}, h.adminCtx(adminA, devA, policy.OpAdminEnrollment)); code(t, err) != "human_session_required" {
		t.Fatalf("%v", err)
	}
	// Invalid proof of possession (signature by another key) is refused.
	k2, _ := newKey(t)
	_, pub := newKey(t)
	ch, _ := h.svc.EnrollmentChallenge(h.ctx, caller(employee), c.EnrollmentChallengeRequest{Environment: c.EnvProduction, PublicKey: pub})
	req := c.EnrollmentRequest{ChallengeID: ch.ID, Method: c.EnrollNativeClient, Environment: c.EnvProduction, PublicKey: pub,
		ClaimedProtection: c.KeyProtectionSoftware, Profile: profile("x", c.CategoryComputer)}
	req.Signature, _ = devcrypto.Sign(k2, "anything")
	if _, err := h.svc.Enroll(h.ctx, caller(employee), req); code(t, err) != "proof_invalid" {
		t.Fatalf("enrollment without possession: %v", err)
	}
}

func TestVMAndJailbrokenNeverAdministrative(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, _ := h.admins()
	for _, p := range []c.DeviceDescriptor{
		{DisplayName: "VM", Category: c.CategoryVirtualMachine, Platform: "virtual_machine"},
		{DisplayName: "JB phone", Category: c.CategoryMobile, Platform: "ios_jailbroken"},
	} {
		cd, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvProduction, Category: p.Category,
			IntendedUser: employee, RequestedClass: "administrative"}, h.adminCtx(adminA, devA, policy.OpAdminEnrollment))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := h.enroll(caller(employee), c.EnrollmentRequest{Code: cd.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
			Profile: p}); code(t, err) != "classification_not_eligible" {
			t.Fatalf("%s accepted for administrative: %v", p.DisplayName, err)
		}
	}
}

func TestRotationAndRecovery(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	devA, devB := h.admins()
	dev := h.selfEnroll(employee, "E")
	ec := caller(employee)
	// Rotate.
	newK, newPub := newKey(t)
	binding := devcrypto.SHA256Hex([]byte(RotationBinding(newPub, c.KeyProtectionHardware)))
	p := h.proof(ec, dev, policy.OpCredentialRotate, binding)
	ch, _ := h.svc.GetChallenge(h.ctx, ec, p.ChallengeID)
	_, der, _ := devcrypto.ParsePublicKey(newPub)
	nsig, _ := devcrypto.Sign(newK, devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: dev.id,
		CredentialID: devcrypto.Fingerprint(der), Audience: ch.Audience, Operation: ch.Operation, Environment: string(ch.Environment),
		SessionHash: ch.SessionBinding, BodySHA256: binding}))
	cred, err := h.svc.RotateCredential(h.ctx, ec, RotateRequest{Proof: p, NewPublicKey: newPub, ClaimedProtection: c.KeyProtectionHardware, NewKeySignature: nsig})
	if err != nil {
		t.Fatal(err)
	}
	oldDev := dev
	dev.cred, dev.key = cred.ID, newK
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, oldDev, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("retired credential still authenticates")
	}
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, dev, policy.OpAuthenticate, "")); !d.Allowed {
		t.Fatalf("rotated credential refused: %+v", d.Reasons)
	}
	// Lose the device: revoke, then approved recovery with a new credential, same Device ID.
	if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), dev.id, TransitionRequest{To: c.StateRevoked, Reason: "stolen", Confirm: dev.id},
		h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); err != nil {
		t.Fatal(err)
	}
	ap, err := h.svc.StartRecovery(h.ctx, caller(adminA), dev.id, "replacement after theft", h.adminCtx(adminA, devA, policy.OpAdminRecovery))
	if err != nil {
		t.Fatal(err)
	}
	// Recovery code before approval is refused.
	if _, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Purpose: "recover", IntendedDeviceID: dev.id, IntendedUser: employee,
		Environment: c.EnvDevelopment, Category: c.CategoryComputer}, h.adminCtx(adminA, devA, policy.OpAdminEnrollment)); code(t, err) != "recovery_not_approved" {
		t.Fatalf("%v", err)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), ap.ID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); err != nil {
		t.Fatal(err)
	}
	rc, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Purpose: "recover", IntendedDeviceID: dev.id, IntendedUser: employee,
		Environment: c.EnvDevelopment, Category: c.CategoryComputer}, h.adminCtx(adminA, devA, policy.OpAdminEnrollment))
	if err != nil {
		t.Fatal(err)
	}
	nd, res, err := h.enroll(ec, c.EnrollmentRequest{Code: rc.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
		Profile: profile("E (replacement)", c.CategoryComputer)})
	if err != nil || res.DeviceID != dev.id || res.State != c.StateEnrolled {
		t.Fatalf("recovery enrollment: %+v %v", res, err)
	}
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, dev, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("pre-recovery credential valid again")
	}
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, nd, policy.OpAuthenticate, "")); !d.Allowed {
		t.Fatalf("recovered device refused: %+v", d.Reasons)
	}
	full, _ := h.svc.GetDevice(h.ctx, caller(adminA), dev.id)
	revoked := 0
	for _, cr := range full.Credentials {
		if cr.Status == c.CredentialRevoked || cr.Status == c.CredentialRetired {
			revoked++
		}
	}
	if revoked != 2 || len(full.History) < 6 {
		t.Fatalf("history not preserved: %d ended credentials, %d transitions", revoked, len(full.History))
	}
}

func TestFailClosedAndEmergency(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, _ := h.admins()
	// Central authority outage/denial: admin operations denied.
	h.auth.Revoke(adminA)
	if _, err := h.svc.ListDevices(h.ctx, caller(adminA)); err == nil {
		t.Fatal("admin read allowed without central permission")
	}
	if d := h.svc.VerifyProof(h.ctx, caller(adminA), h.proof(caller(adminA), devA, policy.OpAdminLifecycle, "")); d.Allowed {
		t.Fatal("admin context issued without central permission")
	}
	// Unmapped central feature → permission_not_configured.
	h2 := newHarness(t, c.EnvProduction)
	delete(h2.svc.cfg.Features, policy.OpAdminRead)
	if _, err := h2.svc.ListDevices(h2.ctx, caller(adminA)); err == nil {
		t.Fatal("unmapped admin operation allowed")
	}
	// Emergency: restrict everything for the product; the employee loses access immediately.
	h3 := newHarness(t, c.EnvProduction)
	emp := h3.selfEnroll(employee, "E")
	ec := caller(employee)
	d := h3.svc.VerifyProof(h3.ctx, ec, h3.proof(ec, emp, policy.OpAuthenticate, ""))
	if _, err := h3.svc.ActivateRestriction(h3.ctx, caller(adminA), RestrictionRequest{Scope: c.ScopeProduct, Target: "hcg.uem", Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	if in := h3.svc.Introspect(h3.ctx, ec, c.IntrospectRequest{ContextID: d.ContextID}); in.Allowed {
		t.Fatal("context survived emergency restriction")
	}
	if d := h3.svc.VerifyProof(h3.ctx, ec, h3.proof(ec, emp, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("authentication allowed during emergency restriction")
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	dev := h.selfEnroll(employee, "E")
	svc2, err := New(h.svc.cfg, h.store, h.log, &connect.DevVerifier{}, h.auth)
	if err != nil {
		t.Fatal(err)
	}
	svc2.SetClock(func() time.Time { return h.now })
	devs, _ := svc2.MyDevices(h.ctx, caller(employee))
	if len(devs) != 1 || devs[0].DeviceID != dev.id {
		t.Fatalf("%+v", devs)
	}
}

package core

// Regression tests for findings from the independent security review of
// 0.1.0-dev. Each test reproduced a real bypass before it was fixed.

import (
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
)

func TestRegressionRevokedPendingCredentialNeverActivates(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	ed, res, err := h.enroll(caller(employee), c.EnrollmentRequest{Method: c.EnrollNativeClient, ClaimedProtection: c.KeyProtectionSoftware,
		RequestedClass: "managed", Profile: profile("Emp", c.CategoryComputer)})
	if err != nil || res.State != c.StatePendingApproval {
		t.Fatalf("%v %+v", err, res)
	}
	if _, err := h.svc.ManageCredential(h.ctx, caller(adminA), ed.id, ed.cred, CredentialAction{Action: "revoke", Reason: "key leaked", Confirm: ed.cred},
		h.adminCtx(adminA, devA, policy.OpAdminCredentials)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), res.ApprovalID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); err == nil {
		t.Fatal("approval of an enrollment whose credential was revoked succeeded")
	}
	ec := caller(employee)
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, ed, policy.OpAuthenticate, "")); d.Allowed {
		t.Fatal("revoked credential authenticated")
	}
	dv, _ := h.svc.GetDevice(h.ctx, caller(adminA), ed.id)
	if dv.State != c.StateRevoked {
		t.Fatalf("device state %s", dv.State)
	}
}

func TestRegressionQuarantineReleaseAlwaysNeedsApproval(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	emp := h.selfEnroll(employee, "E")
	tr := func(to c.LifecycleState) (c.Device, error) {
		return h.svc.TransitionDevice(h.ctx, caller(adminA), emp.id, TransitionRequest{To: to, Reason: "step"}, h.adminCtx(adminA, devA, policy.OpAdminLifecycle))
	}
	if _, err := tr(c.StateQuarantined); err != nil {
		t.Fatal(err)
	}
	if _, err := tr(c.StateSuspended); err != nil {
		t.Fatal(err)
	}
	d, err := tr(c.StateActive)
	if err != nil || d.State != c.StateSuspended {
		t.Fatalf("suspended→active after quarantine must create an approval, got %s %v", d.State, err)
	}
	aps, _ := h.svc.ListApprovals(h.ctx, caller(adminA), c.ApprovalPending)
	if len(aps) != 1 || aps[0].Kind != c.ApprovalReactivation {
		t.Fatalf("%+v", aps)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), aps[0].ID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); err != nil {
		t.Fatal(err)
	}
	dv, _ := h.svc.GetDevice(h.ctx, caller(adminA), emp.id)
	if dv.State != c.StateActive || dv.QuarantineHold {
		t.Fatalf("%s hold=%v", dv.State, dv.QuarantineHold)
	}
}

func TestRegressionStaleReactivationApproval(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	emp := h.selfEnroll(employee, "E")
	tr := func(to c.LifecycleState) {
		if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), emp.id, TransitionRequest{To: to, Reason: "step"}, h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); err != nil {
			t.Fatal(err)
		}
	}
	tr(c.StateQuarantined)
	tr(c.StateActive) // approval #1 for incident 1
	aps, _ := h.svc.ListApprovals(h.ctx, caller(adminA), c.ApprovalPending)
	tr(c.StateSuspended)
	tr(c.StateQuarantined) // incident 2
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), aps[0].ID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); code(t, err) != "approval_stale" {
		t.Fatalf("stale approval: %v", err)
	}
}

func TestRegressionTokenAloneCannotMakeAdminDevice(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	h.admins()
	victim := h.selfEnroll(employee, "E")
	attacker := h.selfEnroll(adminA, "attacker box") // personal: needs only the token
	cl := caller(adminA)
	if d := h.svc.VerifyProof(h.ctx, cl, h.proof(cl, attacker, policy.OpAdminLifecycle, "")); d.Allowed {
		t.Fatal("a self-enrolled personal device satisfied an administrative device proof")
	}
	_ = victim
}

func TestRegressionAdminOperationsPinnedToAdminOrganization(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	h.admins()
	const org2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	const adminC = "c0c0c0c0-0000-4000-8000-000000000005"
	for _, op := range policy.AdminOperations {
		h.auth.Grant(connect.DevGrant{Subject: adminC, Organization: org2, ProductID: "hcg.uem", FeatureKey: "proposed." + op})
	}
	cc := caller(adminC)
	cc.Organization = org2 // the header must not move administrative authorization to org2
	if _, err := h.svc.ListDevices(h.ctx, cc); err == nil {
		t.Fatal("an admin of another organisation read the registry")
	}
}

func TestRegressionOwnerCannotApproveAfterUnassigning(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	cd, err := h.svc.CreateEnrollmentCode(h.ctx, caller(adminA), c.EnrollmentCodeRequest{Environment: c.EnvProduction, IntendedUser: adminB,
		Organization: org, Category: c.CategoryComputer, RequestedClass: "sovereign"}, h.adminCtx(adminA, devA, policy.OpAdminEnrollment))
	if err != nil {
		t.Fatal(err)
	}
	x, res, err := h.enroll(caller(adminB), c.EnrollmentRequest{Code: cd.Code, Method: c.EnrollOneTimeCode, ClaimedProtection: c.KeyProtectionHardware,
		Profile: profile("B sovereign", c.CategoryComputer)})
	if err != nil || res.State != c.StatePendingApproval {
		t.Fatalf("%v %+v", err, res)
	}
	b := caller(adminB)
	empty := ""
	if _, err := h.svc.AssignDevice(h.ctx, b, x.id, AssignRequest{Owner: &empty, Reason: "tmp"}, h.adminCtx(adminB, devB, policy.OpAdminAssign)); code(t, err) != "approval_pending" {
		t.Fatalf("ownership changed during a pending approval: %v", err)
	}
	if _, err := h.svc.ManageCredential(h.ctx, b, x.id, x.cred, CredentialAction{Action: "confirm_hardware", Reason: "trust me"},
		h.adminCtx(adminB, devB, policy.OpAdminCredentials)); code(t, err) != "owner_confirmation" {
		t.Fatalf("owner confirmed own key: %v", err)
	}
}

func TestRegressionPastOwnerCannotApprove(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, devB := h.admins()
	emp := h.selfEnroll(adminB, "B personal") // owned by B, no pending approval
	empty := ""
	if _, err := h.svc.AssignDevice(h.ctx, caller(adminB), emp.id, AssignRequest{Owner: &empty, Reason: "tmp"}, h.adminCtx(adminB, devB, policy.OpAdminAssign)); err != nil {
		t.Fatal(err)
	}
	ap, err := h.svc.ProposeClassification(h.ctx, caller(adminA), emp.id, "managed", "promote", h.adminCtx(adminA, devA, policy.OpAdminClassification))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.DecideApproval(h.ctx, caller(adminB), ap.ID, "approve", "", h.adminCtx(adminB, devB, policy.OpAdminApprovals)); code(t, err) != "owner_approval" {
		t.Fatalf("past owner approved: %v", err)
	}
}

func TestRegressionChallengeFloodCannotLockOutOwner(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	devA, _ := h.admins()
	for i := 0; i < 50; i++ {
		_, _ = h.svc.IssueChallenge(h.ctx, &Caller{IP: "198.51.100.7"}, c.ChallengeRequest{DeviceID: devA.id, Operation: policy.OpPostureReport})
	}
	if _, err := h.svc.IssueChallenge(h.ctx, caller(adminA), c.ChallengeRequest{DeviceID: devA.id, Operation: policy.OpAdminLifecycle}); err != nil {
		t.Fatalf("owner locked out: %v", err)
	}
	// Operations that need a person cannot be challenged anonymously.
	if _, err := h.svc.IssueChallenge(h.ctx, &Caller{IP: "198.51.100.8"}, c.ChallengeRequest{DeviceID: devA.id, Operation: policy.OpAdminLifecycle}); code(t, err) != "token_missing" {
		t.Fatalf("anonymous challenge for a human operation: %v", err)
	}
}

func TestRegressionRestrictionCanAlwaysBeLifted(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	_, devB := h.admins()
	r, err := h.svc.ActivateRestriction(h.ctx, caller(adminA), RestrictionRequest{Scope: c.ScopeAll, Reason: "lockdown"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ListDevices(h.ctx, caller(adminB)); err != nil {
		t.Fatalf("registry unreadable during lockdown: %v", err)
	}
	b := caller(adminB)
	if _, err := h.svc.LiftRestriction(h.ctx, b, r.ID, "all clear", h.adminCtx(adminB, devB, policy.OpAdminEmergencyOff)); err != nil {
		t.Fatalf("restriction could not be lifted: %v", err)
	}
	// Everything else is still denied while a restriction is active.
	r2, _ := h.svc.ActivateRestriction(h.ctx, caller(adminA), RestrictionRequest{Scope: c.ScopeAll, Reason: "again"})
	if d := h.svc.VerifyProof(h.ctx, b, h.proof(b, devB, policy.OpAdminLifecycle, "")); d.Allowed {
		t.Fatal("restricted operation allowed")
	}
	_ = r2
}

func TestBootstrapIsOneTimeAndAdministrativeOnly(t *testing.T) {
	h := newHarness(t, c.EnvProduction)
	// Sovereign cannot be bootstrapped.
	_, res, err := h.enroll(caller(founder), c.EnrollmentRequest{Method: c.EnrollNativeClient, ClaimedProtection: c.KeyProtectionHardware,
		RequestedClass: "sovereign", Profile: profile("F", c.CategoryComputer)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.BootstrapApprove(res.ApprovalID, "operator", "try sovereign"); code(t, err) != "bootstrap_scope" {
		t.Fatalf("%v", err)
	}
	h.adminDevice(adminA, "A", "", nil)
	_, res2, _ := h.enroll(caller(adminB), c.EnrollmentRequest{Method: c.EnrollNativeClient, ClaimedProtection: c.KeyProtectionHardware,
		RequestedClass: "administrative", Profile: profile("B", c.CategoryComputer)})
	if _, err := h.svc.BootstrapApprove(res2.ApprovalID, "operator", "second"); code(t, err) != "bootstrap_closed" {
		t.Fatalf("bootstrap usable twice: %v", err)
	}
	h.advance(time.Second)
}

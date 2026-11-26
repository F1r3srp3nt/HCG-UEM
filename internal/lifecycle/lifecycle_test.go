package lifecycle

import (
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

var admin = c.Actor{Kind: c.ActorHuman, ID: "00000000-0000-4000-8000-000000000001"}
var sys = c.Actor{Kind: c.ActorSystem, ID: "hcg.uem"}

func TestRevokedNeverSilentlyReactivates(t *testing.T) {
	for _, to := range []c.LifecycleState{c.StateActive, c.StateEnrolled, c.StateSuspended, c.StateQuarantined, c.StateCredentialRotationRequired} {
		for _, actor := range []c.Actor{admin, sys} {
			_, err := Check(c.StateRevoked, Request{To: to, Actor: actor, Reason: "try", Confirmed: true,
				Evidence: c.Evidence{DecisionID: "dec", ApprovalID: "apr"}})
			if err == nil {
				t.Fatalf("revoked → %s allowed for %s", to, actor.Kind)
			}
		}
	}
	// Recovery requires approval evidence.
	if _, err := Check(c.StateRevoked, Request{To: c.StatePendingVerification, Actor: sys, Reason: "recovery"}); err == nil {
		t.Fatal("recovery without approval allowed")
	}
	if _, err := Check(c.StateRevoked, Request{To: c.StatePendingVerification, Actor: sys, Reason: "recovery", Evidence: c.Evidence{ApprovalID: "apr_x"}}); err != nil {
		t.Fatal(err)
	}
}

func TestAdministrativeTransitionsNeedReasonEvidenceConfirmation(t *testing.T) {
	base := Request{To: c.StateRevoked, Actor: admin, Reason: "lost device", At: time.Now(), Evidence: c.Evidence{DecisionID: "dec_x"}}
	if _, err := Check(c.StateActive, base); err == nil {
		t.Fatal("revocation without confirmation allowed")
	}
	base.Confirmed = true
	if _, err := Check(c.StateActive, base); err != nil {
		t.Fatal(err)
	}
	noReason := base
	noReason.Reason = ""
	if _, err := Check(c.StateActive, noReason); err == nil {
		t.Fatal("transition without reason allowed")
	}
	noEvidence := base
	noEvidence.Evidence = c.Evidence{}
	if _, err := Check(c.StateActive, noEvidence); err == nil {
		t.Fatal("human transition without decision evidence allowed")
	}
	// Devices can never change their own lifecycle.
	dev := base
	dev.Actor = c.Actor{Kind: c.ActorDevice, ID: "hcgd_x"}
	if _, err := Check(c.StateActive, dev); err == nil {
		t.Fatal("device actor allowed")
	}
}

func TestQuarantineExitNeedsApproval(t *testing.T) {
	r := Request{To: c.StateActive, Actor: admin, Reason: "cleared", Evidence: c.Evidence{DecisionID: "dec"}}
	if _, err := Check(c.StateQuarantined, r); err == nil {
		t.Fatal("quarantine exit without approval")
	}
	r.Evidence.ApprovalID = "apr"
	if _, err := Check(c.StateQuarantined, r); err != nil {
		t.Fatal(err)
	}
}

func TestApplyRecordsHistory(t *testing.T) {
	s, h, err := Apply(c.StateEnrolled, nil, Request{To: c.StateActive, Actor: sys, Reason: "first proof", At: time.Now(), Evidence: c.Evidence{ChallengeID: "chl"}})
	if err != nil || s != c.StateActive || len(h) != 1 || h[0].From != c.StateEnrolled || h[0].Evidence.ChallengeID != "chl" {
		t.Fatalf("%v %v %v", s, h, err)
	}
}

func TestEveryStateIsReachableOrInitial(t *testing.T) {
	all := []c.LifecycleState{c.StateUnregistered, c.StateEnrollmentRequested, c.StatePendingVerification, c.StatePendingApproval,
		c.StateEnrolled, c.StateActive, c.StateSuspended, c.StateQuarantined, c.StateCredentialRotationRequired, c.StateRetired, c.StateRevoked}
	to := map[c.LifecycleState]bool{}
	for _, r := range Rules {
		to[r.To] = true
	}
	for _, s := range all[1:] {
		if !to[s] {
			t.Fatalf("state %s unreachable", s)
		}
	}
}

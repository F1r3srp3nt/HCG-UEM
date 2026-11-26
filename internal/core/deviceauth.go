package core

import (
	"context"
	"net/http"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/ids"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
)

// ChallengeView is a challenge plus the session binding a device must sign.
type ChallengeView struct {
	c.Challenge
	// SessionBinding is the hex SHA-256 of the requesting session's access
	// token (the proof's session line). A device of the same person may
	// sign it to confirm the operation for that session.
	SessionBinding string `json:"sessionBinding"`
}

// IssueChallenge issues a short-lived, single-use device challenge bound to
// the device, audience, operation, environment and the caller's session.
func (s *Service) IssueChallenge(_ context.Context, caller *Caller, req c.ChallengeRequest) (ChallengeView, error) {
	now := s.now()
	if req.Environment == "" {
		req.Environment = s.cfg.Environment
	}
	if req.Environment != s.cfg.Environment {
		return ChallengeView{}, errf(http.StatusBadRequest, "environment_mismatch", "this HCG UEM deployment serves the %s environment", s.cfg.Environment)
	}
	if !ids.ValidDeviceID(req.DeviceID) {
		return ChallengeView{}, errf(http.StatusBadRequest, "invalid_device_id", "deviceId is not an HCG Device ID")
	}
	// Per-device limits are keyed by the requester too, so nobody can lock a
	// device out by flooding challenges for its (public) ID.
	who := caller.subject()
	if who == "" && caller != nil {
		who = "ip:" + caller.IP
	}
	if !s.deviceLimiter.Allow("challenge|" + req.DeviceID + "|" + who) {
		return ChallengeView{}, errf(http.StatusTooManyRequests, "rate_limited", "too many challenges for this device")
	}
	if caller != nil && caller.IP != "" && !s.challengeIP.Allow(caller.IP) {
		return ChallengeView{}, errf(http.StatusTooManyRequests, "rate_limited", "too many challenges from this address")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rule, ok := s.st.Policies.Get(req.Operation)
	if !ok {
		return ChallengeView{}, errf(http.StatusBadRequest, "unknown_operation", "no policy exists for %s", req.Operation)
	}
	if req.Audience == "" {
		req.Audience = Audience
	}
	if rule.RequireHuman && caller.subject() == "" {
		return ChallengeView{}, errf(http.StatusUnauthorized, "token_missing", "%s requires an HCG Connect session", req.Operation)
	}
	if req.Audience != Audience && req.Audience != rule.Product {
		return ChallengeView{}, errf(http.StatusBadRequest, "invalid_audience", "the audience must be %s or the operation's product", Audience)
	}
	// A challenge is issued even for an unknown device ID so that the API
	// does not reveal registry membership; verification simply fails.
	s.gcLocked(now)
	if len(s.challenges) >= MaxPendingChallenges {
		return ChallengeView{}, errf(http.StatusServiceUnavailable, "busy", "too many outstanding challenges; try again shortly")
	}
	ch := &challenge{Challenge: c.Challenge{ID: ids.New(ids.ChallengePrefix), Nonce: nonce(), DeviceID: req.DeviceID, Audience: req.Audience,
		Operation: req.Operation, Environment: req.Environment, IssuedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.ChallengeTTL).UTC()},
		Subject: caller.subject(), TokenHash: devcrypto.SHA256Hex([]byte(caller.token()))}
	s.challenges[ch.ID] = ch
	return ChallengeView{Challenge: ch.Challenge, SessionBinding: ch.TokenHash}, nil
}

// GetChallenge lets another signed-in session of the SAME person read a
// pending challenge (e.g. the native client confirming an operation the
// browser console requested). It never reveals other people's challenges.
func (s *Service) GetChallenge(_ context.Context, caller *Caller, id string) (ChallengeView, error) {
	if caller == nil || caller.Identity == nil {
		return ChallengeView{}, errf(http.StatusUnauthorized, "token_missing", "sign in to HCG Connect")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.challenges[id]
	if ch == nil || ch.Enroll || ch.Subject == "" || ch.Subject != caller.Identity.Subject || !s.now().Before(ch.ExpiresAt) {
		return ChallengeView{}, errf(http.StatusNotFound, "not_found", "no such pending challenge")
	}
	return ChallengeView{Challenge: ch.Challenge, SessionBinding: ch.TokenHash}, nil
}

// checkProof consumes the challenge and verifies the device's signature.
// It returns the verified device or a denial reason.
func (s *Service) checkProof(caller *Caller, sub c.ProofSubmission, expectOp string) (*verified, *challenge, *c.Reason) {
	now := s.now()
	s.mu.Lock()
	ch := s.challenges[sub.ChallengeID]
	delete(s.challenges, sub.ChallengeID) // single use, even on failure
	var d *c.Device
	var cred c.Credential
	if ch != nil && !ch.Enroll {
		if dd := s.st.Devices[ch.DeviceID]; dd != nil {
			d = dd
			cred, _ = findCredential(dd, sub.CredentialID)
		}
	}
	s.mu.Unlock()
	r := func(code, msg string) *c.Reason { return &c.Reason{Layer: "device", Code: code, Message: msg} }
	switch {
	case ch == nil || ch.Enroll:
		return nil, nil, r("challenge_unknown", "the challenge is unknown or already used")
	case !now.Before(ch.ExpiresAt):
		return nil, ch, r("challenge_expired", "the challenge has expired")
	case expectOp != "" && ch.Operation != expectOp:
		return nil, ch, r("challenge_operation_mismatch", "the challenge was issued for "+ch.Operation)
	}
	sameSession := ch.TokenHash == devcrypto.SHA256Hex([]byte(caller.token()))
	crossSession := !sameSession && ch.Subject != "" && caller.subject() == ch.Subject
	if !sameSession && !crossSession {
		return nil, ch, r("challenge_session_mismatch", "the challenge was issued to a different person or session")
	}
	if d == nil || cred.ID == "" || cred.PublicKey == "" {
		return nil, ch, r("device_proof_invalid", "the device proof is not valid")
	}
	if cred.Status == c.CredentialRevoked || cred.Status == c.CredentialRetired || cred.Status == c.CredentialPending {
		return nil, ch, r("credential_"+string(cred.Status), "the credential is "+string(cred.Status)+" and can never authenticate")
	}
	pub, _, err := devcrypto.ParsePublicKey(cred.PublicKey)
	if err != nil {
		return nil, ch, r("device_proof_invalid", "the device proof is not valid")
	}
	canon := devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: ch.DeviceID, CredentialID: cred.ID,
		Audience: ch.Audience, Operation: ch.Operation, Environment: string(ch.Environment), SessionHash: ch.TokenHash, BodySHA256: sub.BodySHA256})
	if !devcrypto.Verify(pub, canon, sub.Signature) {
		return nil, ch, r("device_proof_invalid", "the device proof is not valid")
	}
	return &verified{DeviceID: ch.DeviceID, CredentialID: cred.ID, ChallengeID: ch.ID}, ch, nil
}

// markSeen records a successful proof and applies automatic, system-driven
// lifecycle effects (first proof activates an enrolled device; an expired
// credential requires rotation).
func (s *Service) markSeen(v *verified, op string) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.mutateLocked(func(st *registry.State) error {
		d := st.Devices[v.DeviceID]
		if d == nil {
			return nil
		}
		t := now.UTC()
		d.LastSeenAt, d.LastAuthAt = &t, &t
		cred, i := findCredential(d, v.CredentialID)
		if i >= 0 {
			d.Credentials[i].LastUsedAt = &t
		}
		sys := c.Actor{Kind: c.ActorSystem, ID: Audience}
		ev := c.Evidence{ChallengeID: v.ChallengeID}
		if i >= 0 && cred.Status == c.CredentialActive && !cred.ExpiresAt.IsZero() && !now.Before(cred.ExpiresAt) &&
			(d.State == c.StateActive || d.State == c.StateEnrolled) {
			var err error
			if d.State, d.History, err = lifecycle.Apply(d.State, d.History, lifecycle.Request{To: c.StateCredentialRotationRequired,
				Actor: sys, Reason: "device credential expired", At: now, Evidence: ev}); err == nil {
				s.bumpDeviceLocked(d)
			}
			return nil
		}
		if d.State == c.StateEnrolled && op != policy.OpPostureReport {
			var err error
			if d.State, d.History, err = lifecycle.Apply(d.State, d.History, lifecycle.Request{To: c.StateActive,
				Actor: sys, Reason: "first successful device proof", At: now, Evidence: ev}); err == nil {
				d.Revision++ // activation never invalidates the context being issued for this proof
			}
		}
		return nil
	})
}

// VerifyProof answers a challenge. On success the operation is evaluated
// with the verified device, and a narrowly scoped, short-lived
// authorization context is issued when the policy allows it.
func (s *Service) VerifyProof(ctx context.Context, caller *Caller, sub c.ProofSubmission) c.Decision {
	v, ch, reason := s.checkProof(caller, sub, "")
	if reason != nil {
		return s.proofDenied(caller, ch, sub, reason)
	}
	s.markSeen(v, ch.Operation)
	return s.decide(ctx, caller, ch.Operation, v, decideOpts{bindSubject: ch.Subject, bindTokenHash: ch.TokenHash})
}

func (s *Service) proofDenied(caller *Caller, ch *challenge, sub c.ProofSubmission, reason *c.Reason) c.Decision {
	op, target := "", ""
	if ch != nil {
		op, target = ch.Operation, ch.DeviceID
	}
	d := c.Decision{ID: ids.New(ids.DecisionPrefix), Operation: op, Reasons: []c.Reason{*reason}, EvaluatedAt: s.now().UTC()}
	s.record(audit.Record{Actor: caller.actor(), Action: "device.proof", Target: target, Outcome: "denied",
		Evidence: c.Evidence{DecisionID: d.ID, ChallengeID: sub.ChallengeID}, Details: map[string]string{"code": reason.Code, "credentialId": sub.CredentialID}})
	return d
}

// RotationBinding is the canonical string whose SHA-256 is the body hash
// of both rotation proofs.
func RotationBinding(newPublicKey string, protection c.KeyProtection) string {
	return "hcg.uem.rotate-binding/1\n" + newPublicKey + "\n" + string(protection)
}

// RotateRequest rotates a device credential. The CURRENT key proves the
// device (ProofSubmission, operation uem.credential.rotate) and the NEW key
// signs the same canonical string with its own fingerprint as credential.
type RotateRequest struct {
	Proof             c.ProofSubmission `json:"proof"`
	NewPublicKey      string            `json:"newPublicKey"`
	ClaimedProtection c.KeyProtection   `json:"claimedProtection"`
	NewKeySignature   string            `json:"newKeySignature"`
}

// RotateCredential replaces the device credential without changing the
// HCG Device ID. The old credential is retired (never valid again); an
// administrator confirmation of hardware protection does NOT carry over.
func (s *Service) RotateCredential(ctx context.Context, caller *Caller, req RotateRequest) (c.Credential, error) {
	binding := devcrypto.SHA256Hex([]byte(RotationBinding(req.NewPublicKey, req.ClaimedProtection)))
	if req.Proof.BodySHA256 != binding {
		return c.Credential{}, errf(http.StatusBadRequest, "binding_mismatch", "the proof must bind the new key (bodySha256 = SHA-256 of the rotation binding)")
	}
	newPub, der, err := devcrypto.ParsePublicKey(req.NewPublicKey)
	if err != nil {
		return c.Credential{}, errf(http.StatusBadRequest, "invalid_public_key", "%v", err)
	}
	v, ch, reason := s.checkProof(caller, req.Proof, policy.OpCredentialRotate)
	if reason != nil {
		d := s.proofDenied(caller, ch, req.Proof, reason)
		return c.Credential{}, denied(d)
	}
	newFP := devcrypto.Fingerprint(der)
	canonNew := devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: ch.DeviceID, CredentialID: newFP,
		Audience: ch.Audience, Operation: ch.Operation, Environment: string(ch.Environment), SessionHash: ch.TokenHash, BodySHA256: binding})
	if !devcrypto.Verify(newPub, canonNew, req.NewKeySignature) {
		return c.Credential{}, errf(http.StatusUnauthorized, "new_key_proof_invalid", "the new key did not prove possession")
	}
	d := s.decide(ctx, caller, policy.OpCredentialRotate, v, decideOpts{noContext: true})
	if !d.Allowed {
		return c.Credential{}, denied(d)
	}
	now := s.now()
	var out c.Credential
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.mutateLocked(func(st *registry.State) error {
		if _, used := st.Fingerprints[newFP]; used {
			return errf(http.StatusConflict, "key_already_enrolled", "this key is (or was) enrolled; keys are never reused")
		}
		dev := st.Devices[v.DeviceID]
		old, i := findCredential(dev, v.CredentialID)
		if i < 0 || (old.Status != c.CredentialActive && old.Status != c.CredentialExpired) {
			return errf(http.StatusConflict, "credential_inactive", "the current credential can no longer be rotated")
		}
		assurance := c.AssuranceSoftware
		if req.ClaimedProtection == c.KeyProtectionHardware {
			assurance = c.AssuranceHardwareClaimed
		}
		out = c.Credential{ID: ids.New(ids.CredentialPrefix), Algorithm: devcrypto.AlgES256, PublicKey: req.NewPublicKey, Fingerprint: newFP,
			ClaimedProtection: req.ClaimedProtection, Assurance: assurance, Attestation: c.AttestationNone, Status: c.CredentialActive,
			CreatedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.Algorithms.Lifetime(assurance)).UTC()}
		t := now.UTC()
		dev.Credentials[i].Status, dev.Credentials[i].ReplacedBy, dev.Credentials[i].EndedAt, dev.Credentials[i].EndedReason =
			c.CredentialRetired, out.ID, &t, "rotated"
		dev.Credentials = append(dev.Credentials, out)
		st.Fingerprints[newFP] = dev.DeviceID
		if dev.State == c.StateCredentialRotationRequired {
			var err error
			if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateActive,
				Actor: c.Actor{Kind: c.ActorSystem, ID: Audience}, Reason: "credential rotated", At: now,
				Evidence: c.Evidence{ChallengeID: v.ChallengeID, DecisionID: d.ID}}); err != nil {
				return err
			}
		}
		s.bumpDeviceLocked(dev)
		return nil
	})
	if err != nil {
		return c.Credential{}, err
	}
	s.record(audit.Record{Actor: c.Actor{Kind: c.ActorDevice, ID: v.DeviceID}, Action: "credential.rotate", Target: v.DeviceID,
		Evidence: c.Evidence{DecisionID: d.ID, ChallengeID: v.ChallengeID},
		Details:  map[string]string{"retired": v.CredentialID, "new": out.ID, "fingerprint": newFP}})
	return out, nil
}

// SubmitPosture accepts a proof-bound posture report. bodySHA is the
// SHA-256 of the exact report bytes received, which the proof must bind.
func (s *Service) SubmitPosture(ctx context.Context, caller *Caller, sub c.ProofSubmission, report c.PostureReport, bodySHA string) (c.ComplianceStatus, error) {
	if sub.BodySHA256 != bodySHA {
		return "", errf(http.StatusBadRequest, "binding_mismatch", "the proof must bind the exact posture report bytes")
	}
	v, ch, reason := s.checkProof(caller, sub, policy.OpPostureReport)
	if reason != nil {
		return "", denied(s.proofDenied(caller, ch, sub, reason))
	}
	d := s.decide(ctx, caller, policy.OpPostureReport, v, decideOpts{noContext: true})
	if !d.Allowed {
		return "", denied(d)
	}
	s.markSeen(v, policy.OpPostureReport)
	return s.applyPosture(v.DeviceID, report, d, c.Actor{Kind: c.ActorDevice, ID: v.DeviceID})
}

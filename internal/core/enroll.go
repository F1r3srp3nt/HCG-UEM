package core

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/capabilities"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/ids"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

// Operation names used in enrollment proofs.
const (
	OpEnroll = "uem.enroll"
)

// codeSecretContext domain-separates enrollment code hashes.
const codeSecretContext = "hcg.uem.enrollment-code/1:"

func hashCodeSecret(secret string) string {
	return devcrypto.SHA256Hex([]byte(codeSecretContext + secret))
}

var (
	codeRe    = regexp.MustCompile(`^hcgu1-([a-z2-7]{26})-([a-z2-7]{32})$`)
	subjectRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	nameRe    = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,80}$`)
)

// EnrollmentBinding is the canonical string whose SHA-256 is the proof
// body hash for an enrollment: it binds the signature to the method, the
// exact code, the requested classification, organisation and descriptor.
func EnrollmentBinding(req c.EnrollmentRequest) string {
	return strings.Join([]string{
		"hcg.uem.enroll-binding/1",
		string(req.Method),
		devcrypto.SHA256Hex([]byte(req.Code)),
		req.RequestedClass,
		req.Organization,
		string(req.Profile.Category),
		req.Profile.Platform,
		string(req.ClaimedProtection),
	}, "\n")
}

// CreateEnrollmentCode issues a one-time enrollment code (admin). The
// plaintext code is returned once; only its hash is stored.
func (s *Service) CreateEnrollmentCode(ctx context.Context, caller *Caller, req c.EnrollmentCodeRequest, contextID string) (c.EnrollmentCode, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminEnrollment, contextID)
	if aerr != nil {
		return c.EnrollmentCode{}, aerr
	}
	now := s.now()
	if req.Purpose == "" {
		req.Purpose = "enroll"
	}
	if req.Purpose != "enroll" && req.Purpose != "recover" {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "invalid_purpose", "purpose must be enroll or recover")
	}
	if req.Environment != s.cfg.Environment {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "environment_mismatch", "codes can only be issued for this deployment's environment (%s)", s.cfg.Environment)
	}
	if !validCategory(req.Category) {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "invalid_category", "unknown device category")
	}
	if req.IntendedUser != "" && !subjectRe.MatchString(req.IntendedUser) {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "invalid_user", "intendedUser must be an HCG Connect subject UUID")
	}
	if req.AllowWithoutHumanToken && !(req.Category == c.CategoryServer || req.Category == c.CategoryVirtualMachine ||
		req.Category == c.CategoryEmbedded || req.Category == c.CategoryMicrocontrol || req.Category == c.CategoryIoT ||
		req.Category == c.CategoryRobotics || req.Category == c.CategoryIndustrial || req.Category == c.CategoryHCGHardware) {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "human_session_required", "only machines without a person (servers, VMs, embedded) may enroll without an HCG Connect session")
	}
	if req.Method == "" {
		req.Method = c.EnrollOneTimeCode
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = s.cfg.CodeDefaultTTL
	}
	if ttl > s.cfg.CodeMaxTTL {
		return c.EnrollmentCode{}, errf(http.StatusBadRequest, "ttl_too_long", "enrollment codes live at most %s", s.cfg.CodeMaxTTL)
	}
	idPart := ids.Random()
	secret := strings.ToLower(base32NoPad(ids.RandomBytes(20)))
	code := c.EnrollmentCodePrefix + idPart + "-" + secret
	rec := &registry.EnrollmentCodeRecord{ID: ids.EnrollCodePrefix + idPart, SecretHash: hashCodeSecret(secret), Request: req,
		CreatedBy: caller.subject(), CreatedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC()}

	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		if req.RequestedClass == "" {
			req.RequestedClass = "personal"
			rec.Request.RequestedClass = "personal"
		}
		cl, ok := st.Catalog.Get(req.RequestedClass)
		if !ok || !cl.Assignable {
			return errf(http.StatusBadRequest, "invalid_classification", "classification %q cannot be requested", req.RequestedClass)
		}
		if req.Purpose == "recover" {
			dev := st.Devices[req.IntendedDeviceID]
			if dev == nil || dev.State != c.StatePendingVerification || !recoveryApproved(st, dev.DeviceID) {
				return errf(http.StatusConflict, "recovery_not_approved", "a recovery code needs an approved recovery for a device awaiting verification")
			}
			rec.Request.RequestedClass = dev.Classification
		}
		st.Codes[rec.ID] = rec
		return nil
	})
	if err != nil {
		return c.EnrollmentCode{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "enrollment.code.create", Target: rec.ID,
		Evidence: c.Evidence{DecisionID: d.ID, ContextID: d.ContextID},
		Details: map[string]string{"purpose": req.Purpose, "environment": string(req.Environment), "classification": rec.Request.RequestedClass,
			"category": string(req.Category), "expiresAt": rec.ExpiresAt.Format(time.RFC3339)}})
	qr, _ := json.Marshal(map[string]any{"v": 1, "t": "hcg.uem.enroll", "env": req.Environment, "code": code})
	return c.EnrollmentCode{ID: rec.ID, Code: code, QRPayload: string(qr), ExpiresAt: rec.ExpiresAt}, nil
}

func recoveryApproved(st *registry.State, deviceID string) bool {
	for _, a := range st.Approvals {
		if a.Kind == c.ApprovalRecovery && a.DeviceID == deviceID && a.Status == c.ApprovalApplied && a.Payload["recoveryUsed"] != "true" {
			return true
		}
	}
	return false
}

// RevokeEnrollmentCode revokes an unused code (admin).
func (s *Service) RevokeEnrollmentCode(ctx context.Context, caller *Caller, codeID, contextID string) error {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminEnrollment, contextID)
	if aerr != nil {
		return aerr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		rec := st.Codes[codeID]
		if rec == nil {
			return errf(http.StatusNotFound, "not_found", "unknown enrollment code")
		}
		if rec.UsedAt != nil || rec.RevokedAt != nil {
			return errf(http.StatusConflict, "code_inactive", "the code is already used or revoked")
		}
		now := s.now().UTC()
		rec.RevokedAt, rec.RevokedBy = &now, caller.subject()
		return nil
	})
	if err == nil {
		s.record(audit.Record{Actor: caller.actor(), Action: "enrollment.code.revoke", Target: codeID, Evidence: c.Evidence{DecisionID: d.ID}})
	}
	return err
}

// EnrollmentCodeView is a code record without its secret hash.
type EnrollmentCodeView struct {
	ID        string                  `json:"id"`
	Request   c.EnrollmentCodeRequest `json:"request"`
	CreatedBy string                  `json:"createdBy"`
	CreatedAt time.Time               `json:"createdAt"`
	ExpiresAt time.Time               `json:"expiresAt"`
	Status    string                  `json:"status"`
	UsedBy    string                  `json:"usedByDevice,omitempty"`
}

// ListEnrollmentCodes lists codes (admin).
func (s *Service) ListEnrollmentCodes(ctx context.Context, caller *Caller) ([]EnrollmentCodeView, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []EnrollmentCodeView{}
	for _, r := range s.st.Codes {
		st := "active"
		switch {
		case r.RevokedAt != nil:
			st = "revoked"
		case r.UsedAt != nil:
			st = "used"
		case !now.Before(r.ExpiresAt):
			st = "expired"
		}
		out = append(out, EnrollmentCodeView{ID: r.ID, Request: r.Request, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Status: st, UsedBy: r.UsedBy})
	}
	return out, nil
}

// EnrollmentChallenge issues a proof-of-possession challenge for a key that
// is about to be enrolled.
func (s *Service) EnrollmentChallenge(_ context.Context, caller *Caller, req c.EnrollmentChallengeRequest) (c.Challenge, error) {
	if caller != nil && caller.IP != "" && !s.ipLimiter.Allow("enroll-challenge|"+caller.IP) {
		return c.Challenge{}, errf(http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts; try again later")
	}
	if req.Environment != s.cfg.Environment {
		return c.Challenge{}, errf(http.StatusBadRequest, "environment_mismatch", "this HCG UEM deployment serves the %s environment", s.cfg.Environment)
	}
	_, der, err := devcrypto.ParsePublicKey(req.PublicKey)
	if err != nil {
		return c.Challenge{}, errf(http.StatusBadRequest, "invalid_public_key", "%v", err)
	}
	now := s.now()
	ch := &challenge{Challenge: c.Challenge{ID: ids.New(ids.ChallengePrefix), Nonce: nonce(), Audience: Audience, Operation: OpEnroll,
		Environment: s.cfg.Environment, IssuedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.EnrollChallengeTTL).UTC()},
		Subject: caller.subject(), TokenHash: devcrypto.SHA256Hex([]byte(caller.token())), Enroll: true, KeyFP: devcrypto.Fingerprint(der)}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	if len(s.challenges) >= MaxPendingChallenges {
		return c.Challenge{}, errf(http.StatusServiceUnavailable, "busy", "too many outstanding challenges; try again shortly")
	}
	s.challenges[ch.ID] = ch
	return ch.Challenge, nil
}

// Enroll processes a device enrollment request with proof of possession.
func (s *Service) Enroll(ctx context.Context, caller *Caller, req c.EnrollmentRequest) (c.EnrollmentResult, error) {
	if caller != nil && caller.IP != "" && !s.ipLimiter.Allow("enroll|"+caller.IP) {
		return c.EnrollmentResult{}, errf(http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts; try again later")
	}
	now := s.now()
	fail := func(code, msg string, status int) (c.EnrollmentResult, error) {
		s.record(audit.Record{Actor: caller.actor(), Action: "enrollment.request", Outcome: "denied", Target: req.ChallengeID,
			Details: map[string]string{"code": code, "method": string(req.Method)}})
		return c.EnrollmentResult{}, errf(status, code, "%s", msg)
	}
	if req.Environment != s.cfg.Environment {
		return fail("environment_mismatch", "this HCG UEM deployment serves the "+string(s.cfg.Environment)+" environment", http.StatusBadRequest)
	}
	if !s.cfg.Algorithms.Allows(devcrypto.AlgES256) {
		return fail("algorithm_not_permitted", "the algorithm policy does not permit ES256", http.StatusBadRequest)
	}
	pub, der, err := devcrypto.ParsePublicKey(req.PublicKey)
	if err != nil {
		return fail("invalid_public_key", err.Error(), http.StatusBadRequest)
	}
	fp := devcrypto.Fingerprint(der)
	if !validCategory(req.Profile.Category) {
		return fail("invalid_category", "unknown device category", http.StatusBadRequest)
	}
	if req.Profile.Platform != "" && !capabilities.Known(req.Profile.Platform) {
		return fail("unknown_platform", "unknown platform; see /v1/capabilities/platforms", http.StatusBadRequest)
	}
	if !nameRe.MatchString(req.Profile.DisplayName) {
		return fail("invalid_display_name", "a display name of 1–80 printable characters is required", http.StatusBadRequest)
	}
	switch req.ClaimedProtection {
	case c.KeyProtectionHardware, c.KeyProtectionSoftware, c.KeyProtectionUnknown:
	default:
		return fail("invalid_key_protection", "claimedProtection must be hardware, software or unknown", http.StatusBadRequest)
	}

	// 1. Proof of possession: consume the challenge and verify the signature.
	s.mu.Lock()
	ch := s.challenges[req.ChallengeID]
	delete(s.challenges, req.ChallengeID) // single use, even on failure
	s.mu.Unlock()
	switch {
	case ch == nil || !ch.Enroll:
		return fail("challenge_unknown", "the enrollment challenge is unknown or already used", http.StatusBadRequest)
	case !now.Before(ch.ExpiresAt):
		return fail("challenge_expired", "the enrollment challenge has expired", http.StatusBadRequest)
	case ch.KeyFP != fp:
		return fail("challenge_key_mismatch", "the challenge was issued for a different key", http.StatusBadRequest)
	case ch.TokenHash != devcrypto.SHA256Hex([]byte(caller.token())):
		return fail("challenge_session_mismatch", "the challenge was issued to a different session", http.StatusBadRequest)
	}
	canon := devcrypto.Canonical(devcrypto.ProofInput{ChallengeID: ch.ID, Nonce: ch.Nonce, DeviceID: "", CredentialID: fp,
		Audience: Audience, Operation: OpEnroll, Environment: string(s.cfg.Environment), AccessToken: caller.token(),
		BodySHA256: devcrypto.SHA256Hex([]byte(EnrollmentBinding(req)))})
	if !devcrypto.Verify(pub, canon, req.Signature) {
		return fail("proof_invalid", "the proof of possession is not valid for this key", http.StatusUnauthorized)
	}

	// 2. Establish who is enrolling and with what authority.
	var codeRec *registry.EnrollmentCodeRecord
	var codeSecret string
	if req.Code != "" {
		m := codeRe.FindStringSubmatch(req.Code)
		if m == nil {
			return fail("code_invalid", "the enrollment code is malformed", http.StatusBadRequest)
		}
		codeSecret = m[2]
		s.mu.Lock()
		codeRec = s.st.Codes[ids.EnrollCodePrefix+m[1]]
		s.mu.Unlock()
		if codeRec == nil {
			return fail("code_invalid", "the enrollment code is not valid", http.StatusUnauthorized)
		}
		if subtle.ConstantTimeCompare([]byte(codeRec.SecretHash), []byte(hashCodeSecret(codeSecret))) != 1 {
			// Record the strike in its own committed change; enough strikes revoke the code.
			s.mu.Lock()
			_ = s.mutateLocked(func(st *registry.State) error {
				rec := st.Codes[codeRec.ID]
				rec.BadAttempts++
				if rec.BadAttempts >= s.cfg.CodeMaxBadAttempts && rec.RevokedAt == nil {
					t := now.UTC()
					rec.RevokedAt, rec.RevokedBy = &t, Audience
				}
				return nil
			})
			s.mu.Unlock()
			return fail("code_invalid", "the enrollment code is not valid", http.StatusUnauthorized)
		}
	}
	var selfDecision c.Decision
	if codeRec == nil {
		if caller == nil || caller.Identity == nil {
			return fail("human_session_required", "enrollment without a code requires an HCG Connect sign-in", http.StatusUnauthorized)
		}
		if req.Method != c.EnrollHCGConnect && req.Method != c.EnrollNativeClient {
			return fail("code_required", "this enrollment method requires an enrollment code", http.StatusBadRequest)
		}
		selfDecision = s.decide(ctx, caller, policy.OpEnrollSelf, nil, decideOpts{noContext: true})
		if !selfDecision.Allowed {
			return c.EnrollmentResult{}, denied(selfDecision)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var result c.EnrollmentResult
	var approvalNeeded bool
	err = s.mutateLocked(func(st *registry.State) error {
		if _, used := st.Fingerprints[fp]; used {
			return errf(http.StatusConflict, "key_already_enrolled", "this key is (or was) enrolled; keys are never reused, even after revocation")
		}
		method := req.Method
		org, owner, class := "", caller.subject(), req.RequestedClass
		var recoverDevice *c.Device
		requester := caller.actor()
		if codeRec != nil {
			rec := st.Codes[codeRec.ID]
			switch {
			case rec.RevokedAt != nil, rec.UsedAt != nil:
				return errf(http.StatusUnauthorized, "code_invalid", "the enrollment code is not valid")
			case !now.Before(rec.ExpiresAt):
				return errf(http.StatusUnauthorized, "code_expired", "the enrollment code has expired")
			case rec.Request.Environment != s.cfg.Environment:
				return errf(http.StatusUnauthorized, "code_environment_mismatch", "the code was issued for another environment")
			case !rec.Request.AllowWithoutHumanToken && caller.subject() == "":
				return errf(http.StatusUnauthorized, "human_session_required", "this enrollment code requires the intended person to be signed in to HCG Connect")
			case rec.Request.IntendedUser != "" && rec.Request.IntendedUser != caller.subject():
				return errf(http.StatusForbidden, "code_user_mismatch", "the enrollment code was issued for a different person")
			case rec.Request.Category != req.Profile.Category:
				return errf(http.StatusForbidden, "code_category_mismatch", "the enrollment code was issued for a different device category")
			}
			t := now.UTC()
			rec.UsedAt = &t
			org, class = rec.Request.Organization, rec.Request.RequestedClass // the code, not the device, decides
			if rec.Request.IntendedUser != "" {
				owner = rec.Request.IntendedUser
			}
			method = rec.Request.Method
			requester = c.Actor{Kind: c.ActorHuman, ID: rec.CreatedBy}
			if rec.Request.Purpose == "recover" {
				recoverDevice = st.Devices[rec.Request.IntendedDeviceID]
				if recoverDevice == nil || recoverDevice.State != c.StatePendingVerification || !recoveryApproved(st, recoverDevice.DeviceID) {
					return errf(http.StatusConflict, "recovery_not_approved", "no approved recovery is pending for this device")
				}
			}
		} else {
			// Organisation comes from the caller only if central authorization ran for it; otherwise an
			// administrator assigns it later. The device's own claim is never used.
			if _, mapped := s.cfg.Features[policy.OpEnrollSelf]; mapped {
				org = caller.Organization
			}
			if class == "" {
				class = "personal"
			}
		}
		cl, ok := st.Catalog.Get(class)
		if !ok || !cl.Assignable {
			return errf(http.StatusBadRequest, "invalid_classification", "classification %q cannot be requested", class)
		}
		assurance := c.AssuranceSoftware
		att := c.AttestationNone
		if req.ClaimedProtection == c.KeyProtectionHardware {
			assurance = c.AssuranceHardwareClaimed // a claim, not evidence
			if req.Attestation != "" {
				att = c.AttestationUnverified // no attestation verifier is implemented; never treated as verified
			}
		}
		attRef := ""
		if req.Attestation != "" {
			raw, _ := base64.StdEncoding.DecodeString(req.Attestation)
			attRef = "sha256:" + devcrypto.SHA256Hex(raw)
		}
		virtual := req.Profile.Virtual || req.Profile.Category == c.CategoryVirtualMachine || req.Profile.Platform == "virtual_machine"
		jail := req.Profile.Platform == "ios_jailbroken"
		facts := trust.Facts{Category: req.Profile.Category, Environment: s.cfg.Environment, Virtual: virtual, Jailbroken: jail,
			KeyAssurance: assurance, Compliance: c.ComplianceUnknown, Now: now}
		if unmet := staticUnmet(st.Catalog, class, facts); len(unmet) > 0 && !(cl.RequiresApproval && assuranceOnly(unmet)) {
			return &Error{Status: http.StatusForbidden, Code: "classification_not_eligible", Message: unmet[0].Message, Reasons: unmet}
		}
		cred := c.Credential{ID: ids.New(ids.CredentialPrefix), Algorithm: devcrypto.AlgES256, PublicKey: req.PublicKey,
			Fingerprint: fp, ClaimedProtection: req.ClaimedProtection, Assurance: assurance, Attestation: att, AttestationRef: attRef,
			Status: c.CredentialPending, CreatedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.Algorithms.Lifetime(assurance)).UTC()}
		sys := c.Actor{Kind: c.ActorSystem, ID: Audience}
		var dev *c.Device
		if recoverDevice != nil {
			dev = recoverDevice
		} else {
			dev = &c.Device{DeviceID: ids.NewDeviceID(), DisplayName: req.Profile.DisplayName, Classification: trust.Unregistered,
				Category: req.Profile.Category, Manufacturer: clip(req.Profile.Manufacturer), Model: clip(req.Profile.Model),
				HardwareRevision: clip(req.Profile.HardwareRevision), OS: clip(req.Profile.OS), OSVersion: clip(req.Profile.OSVersion),
				Architecture: clip(req.Profile.Architecture), Platform: req.Profile.Platform, Virtual: virtual, Jailbroken: jail,
				Owner: owner, Organization: org, Environment: s.cfg.Environment, EnrollmentMethod: method, CreatedAt: now.UTC(),
				State: c.StateUnregistered, Compliance: c.ComplianceUnknown, Supporting: clipMap(req.Profile.Supporting)}
			for _, to := range []c.LifecycleState{c.StateEnrollmentRequested, c.StatePendingVerification} {
				if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: to, Actor: sys,
					Reason: "enrollment request with verified proof of possession", At: now, Evidence: c.Evidence{ChallengeID: ch.ID}}); err != nil {
					return err
				}
			}
		}
		dev.Credentials = append(dev.Credentials, cred)
		st.Fingerprints[fp] = dev.DeviceID
		enr := &registry.EnrollmentRecord{ID: ids.New(ids.EnrollReqPrefix), DeviceID: dev.DeviceID, Method: method,
			RequestedBy: caller.subject(), CreatedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.ApprovalTTL).UTC()}
		if codeRec != nil {
			enr.CodeID = codeRec.ID
			st.Codes[codeRec.ID].UsedBy = dev.DeviceID
		}
		if recoverDevice != nil {
			for _, a := range st.Approvals {
				if a.Kind == c.ApprovalRecovery && a.DeviceID == dev.DeviceID && a.Status == c.ApprovalApplied {
					a.Payload["recoveryUsed"] = "true"
				}
			}
		}
		// A recovery returns the device to its classification only if the new
		// key meets that classification's requirements on its own; otherwise
		// it waits for an approval (e.g. after an in-person hardware confirmation).
		approvalNeeded = cl.RequiresApproval && (recoverDevice == nil || len(staticUnmet(st.Catalog, class, facts)) > 0)
		if approvalNeeded {
			if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StatePendingApproval, Actor: sys,
				Reason: cl.Name + " requires independent approval", At: now}); err != nil {
				return err
			}
			a := s.newApprovalLocked(st, c.ApprovalEnrollment, dev.DeviceID, "Enroll "+dev.DisplayName+" as "+cl.Name,
				map[string]string{"classification": class, "credentialId": cred.ID, "fingerprint": fp}, requester, max(1, cl.MinApprovals), now)
			enr.ApprovalID = a.ID
		} else {
			if err := s.completeEnrollmentLocked(dev, cred.ID, class, c.Evidence{ChallengeID: ch.ID, DecisionID: selfDecision.ID}, now); err != nil {
				return err
			}
		}
		st.Devices[dev.DeviceID] = dev
		st.Enrollments[enr.ID] = enr
		result = c.EnrollmentResult{RequestID: enr.ID, DeviceID: dev.DeviceID, CredentialID: cred.ID, State: dev.State,
			ApprovalID: enr.ApprovalID, Fingerprint: fp}
		return nil
	})
	if err != nil {
		s.record(audit.Record{Actor: caller.actor(), Action: "enrollment.request", Outcome: "denied", Target: fp, Details: map[string]string{"error": err.Error()}})
		return c.EnrollmentResult{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "enrollment.request", Target: result.DeviceID,
		Evidence: c.Evidence{ChallengeID: ch.ID, ApprovalID: result.ApprovalID, DecisionID: selfDecision.ID},
		Details: map[string]string{"state": string(result.State), "fingerprint": fp, "credentialId": result.CredentialID,
			"method": string(req.Method), "claimedProtection": string(req.ClaimedProtection)}})
	return result, nil
}

// completeEnrollmentLocked activates the pending credential and moves the
// device to enrolled with its classification.
func (s *Service) completeEnrollmentLocked(dev *c.Device, credID, class string, ev c.Evidence, now time.Time) error {
	cr, i := findCredential(dev, credID)
	if i < 0 {
		return errf(http.StatusConflict, "credential_missing", "the enrollment credential is missing")
	}
	if cr.Status != c.CredentialPending {
		// A revoked or retired credential must never be (re)activated.
		return errf(http.StatusConflict, "credential_not_pending", "the enrollment credential is %s and cannot be activated", cr.Status)
	}
	var err error
	sys := c.Actor{Kind: c.ActorSystem, ID: Audience}
	if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateEnrolled, Actor: sys,
		Reason: "enrollment completed", At: now, Evidence: ev}); err != nil {
		return err
	}
	dev.Credentials[i].Status = c.CredentialActive
	dev.Classification = class
	t := now.UTC()
	if dev.EnrolledAt == nil {
		dev.EnrolledAt = &t
	}
	s.bumpDeviceLocked(dev)
	return nil
}

// staticUnmet evaluates eligibility ignoring posture/compliance, which a
// new device cannot have yet.
func staticUnmet(cat trust.Catalog, class string, f trust.Facts) []c.Reason {
	var out []c.Reason
	for _, r := range cat.Unmet(class, f) {
		if r.Code != "posture_stale" && r.Code != "not_compliant" {
			out = append(out, r)
		}
	}
	return out
}

// assuranceOnly: the only unmet requirement is key assurance, which an
// administrator can raise by confirming the hardware key before approving.
func assuranceOnly(rs []c.Reason) bool {
	for _, r := range rs {
		if r.Code != "key_assurance_insufficient" {
			return false
		}
	}
	return true
}

func validCategory(cat c.DeviceCategory) bool {
	for _, k := range c.KnownCategories {
		if k == cat {
			return true
		}
	}
	return false
}

func clip(s string) string {
	if len(s) > 120 {
		s = s[:120]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func clipMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range m {
		if len(out) >= 16 {
			break
		}
		out[clip(k)] = clip(v)
	}
	return out
}

func nonce() string { return base64.RawURLEncoding.EncodeToString(ids.RandomBytes(32)) }

func base32NoPad(b []byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	var out strings.Builder
	var buf uint64
	bits := 0
	for _, x := range b {
		buf = buf<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			out.WriteByte(alphabet[(buf>>(bits-5))&31])
			bits -= 5
		}
	}
	if bits > 0 {
		out.WriteByte(alphabet[(buf<<(5-bits))&31])
	}
	return out.String()
}

// gcLocked removes expired challenges and contexts.
func (s *Service) gcLocked(now time.Time) {
	for id, ch := range s.challenges {
		if !now.Before(ch.ExpiresAt) {
			delete(s.challenges, id)
		}
	}
	for id, x := range s.contexts {
		if !now.Before(x.ExpiresAt) {
			delete(s.contexts, id)
		}
	}
}

package core

import (
	"context"
	"net/http"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
)

// The read-only device-status interface (hcg.uem.device-status/1, DRAFT).
//
// It reports what HCG UEM records and computes about one device: identity,
// enrollment, the classification resolved from the authoritative trust
// catalog, credential validity, posture and evidence freshness, risk flags,
// and suspension/quarantine/revocation. Nothing in it grants anything:
// every operation is still authorized per request by HCG UEM's Policy
// Engine together with HCG Connect and ERP App Access. Consumers such as
// HCG Nexus display it; they never establish trust or authorize from it.

func (s *Service) statusAllowed(caller *Caller) *Error {
	if !s.cfg.DeviceStatus.Enabled {
		return errf(http.StatusNotFound, "integration_disabled", "the device-status interface is not enabled on this deployment")
	}
	if caller == nil || caller.Identity == nil {
		return errf(http.StatusUnauthorized, "token_missing", "an HCG Connect access token is required")
	}
	if len(s.cfg.DeviceStatus.AllowedApps) > 0 && !contains(s.cfg.DeviceStatus.AllowedApps, caller.Identity.App) {
		return errf(http.StatusForbidden, "app_not_permitted", "this HCG app may not read device status")
	}
	return nil
}

// OwnerDeviceStatus returns the status document of a device assigned to the
// signed-in person. Devices of anyone else are reported as not found.
func (s *Service) OwnerDeviceStatus(ctx context.Context, caller *Caller, deviceID string) (c.DeviceStatusDocument, error) {
	if e := s.statusAllowed(caller); e != nil {
		return c.DeviceStatusDocument{}, e
	}
	if d := s.decide(ctx, caller, policy.OpDeviceStatusRead, nil, decideOpts{noContext: true}); !d.Allowed {
		return c.DeviceStatusDocument{}, denied(d)
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	dev := s.st.Devices[deviceID]
	if dev == nil || dev.Owner == "" || dev.Owner != caller.Identity.Subject {
		return c.DeviceStatusDocument{}, errf(http.StatusNotFound, "not_found", "no such device is assigned to you")
	}
	return s.statusDocLocked(dev, now), nil
}

// SelfDeviceStatus returns the status document after a device proof for
// uem.device.status (the device asking about itself).
func (s *Service) SelfDeviceStatus(ctx context.Context, caller *Caller, sub c.ProofSubmission) (c.DeviceStatusDocument, error) {
	if e := s.statusAllowed(caller); e != nil {
		return c.DeviceStatusDocument{}, e
	}
	v, ch, reason := s.checkProof(caller, sub, policy.OpDeviceStatus)
	if reason != nil {
		return c.DeviceStatusDocument{}, denied(s.proofDenied(caller, ch, sub, reason))
	}
	if d := s.decide(ctx, caller, policy.OpDeviceStatus, v, decideOpts{noContext: true}); !d.Allowed {
		return c.DeviceStatusDocument{}, denied(d)
	}
	s.markSeen(v, policy.OpDeviceStatus)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusDocLocked(s.st.Devices[v.DeviceID], now), nil
}

func (s *Service) statusDocLocked(dev *c.Device, now time.Time) c.DeviceStatusDocument {
	body := c.DeviceStatusBody{DeviceID: dev.DeviceID, DisplayName: dev.DisplayName, Category: dev.Category, Platform: dev.Platform,
		Flags: c.DeviceFlags{Jailbroken: dev.Jailbroken, Virtual: dev.Virtual, Experimental: dev.Experimental}}

	// Enrollment.
	enr := "enrolled"
	switch dev.State {
	case c.StateUnregistered, c.StateEnrollmentRequested, c.StatePendingVerification, c.StatePendingApproval:
		enr = "pending"
	case c.StateRevoked, c.StateRetired:
		enr = "ended"
	}
	body.Enrollment = c.EnrollmentStatusView{State: enr, Lifecycle: dev.State, Method: dev.EnrollmentMethod, EnrolledAt: dev.EnrolledAt}

	// Credential validity.
	body.Credential = credentialView(dev, now, s.cfg.Algorithms.RotationWindow)

	// Classification, resolved only from the authoritative catalog.
	cv := c.ClassificationView{Key: dev.Classification, CatalogRevision: s.st.Catalog.Revision}
	cl, known := s.st.Catalog.Get(dev.Classification)
	if known {
		tier := cl.Tier
		cv.Known, cv.Name, cv.Tier = true, cl.Name, &tier
	} else {
		cv.NotInEffect = append(cv.NotInEffect, c.Reason{Layer: "classification", Code: "unknown_classification",
			Message: "the recorded classification is not in HCG UEM's current trust catalog"})
	}
	if !lifecycle.Operational(dev.State) {
		cv.NotInEffect = append(cv.NotInEffect, c.Reason{Layer: "lifecycle", Code: "device_" + string(dev.State),
			Message: "no classification is in effect while the device is " + string(dev.State)})
	}
	if body.Credential.State != "valid" && body.Credential.State != "expiring" {
		cv.NotInEffect = append(cv.NotInEffect, c.Reason{Layer: "credential", Code: "credential_" + body.Credential.State,
			Message: "no classification is in effect without a valid credential"})
	}
	if known {
		cv.NotInEffect = append(cv.NotInEffect, s.st.Catalog.Unmet(dev.Classification, s.factsFor(dev, activeCredential(dev), now))...)
	}

	// Emergency restrictions that target this device directly.
	for _, r := range s.activeRestrictionsLocked(now) {
		match := r.Scope == c.ScopeAll || (r.Scope == c.ScopeDevice && r.Target == dev.DeviceID) ||
			(r.Scope == c.ScopeClassification && r.Target == dev.Classification) ||
			(r.Scope == c.ScopeGroup && contains(dev.Groups, r.Target)) ||
			(r.Scope == c.ScopeOrganization && r.Target != "" && r.Target == dev.Organization)
		if match {
			body.Restrictions = append(body.Restrictions, c.Reason{Layer: "emergency", Code: "emergency_restriction",
				Message: "emergency restriction " + r.ID + " is in force"})
		}
	}
	cv.InEffect = len(cv.NotInEffect) == 0 && len(body.Restrictions) == 0
	body.Classification = cv
	body.TrustInEffect = cv.InEffect

	// Posture and evidence freshness (compliance recomputed now, not cached).
	maxAge := s.st.Compliance.StaleAfter
	if known && cl.MaxPostureAge > 0 {
		maxAge = time.Duration(cl.MaxPostureAge)
	}
	comp, _ := s.st.Compliance.Evaluate(dev.Posture, dev.LastPostureAt, now, dev.Platform)
	pv := c.PostureStatusView{Compliance: comp, Freshness: "none", LastReportAt: dev.LastPostureAt, MaxAgeSeconds: int64(maxAge / time.Second)}
	if dev.LastPostureAt != nil {
		pv.Freshness = "fresh"
		if now.Sub(*dev.LastPostureAt) > maxAge {
			pv.Freshness = "stale"
		}
	}
	for _, o := range dev.Posture {
		age := now.Sub(o.ObservedAt)
		pv.Observations = append(pv.Observations, c.ObservationStatusView{Key: o.Key, Status: o.Status, Source: o.Source,
			ObservedAt: o.ObservedAt, AgeSeconds: int64(age / time.Second), Fresh: age <= maxAge})
	}
	body.Posture = pv

	// Standing: suspension, quarantine and revocation override everything.
	switch {
	case dev.State == c.StateRevoked:
		body.Standing = c.StandingRevoked
	case dev.State == c.StateRetired:
		body.Standing = c.StandingRetired
	case dev.State == c.StateQuarantined:
		body.Standing = c.StandingQuarantined
	case dev.State == c.StateSuspended:
		body.Standing = c.StandingSuspended
	case enr == "pending":
		body.Standing = c.StandingPending
	case body.TrustInEffect:
		body.Standing = c.StandingGood
	default:
		body.Standing = c.StandingRestricted
	}
	if body.Standing != c.StandingGood {
		body.TrustInEffect, body.Classification.InEffect = false, false
	}

	return c.DeviceStatusDocument{Schema: c.DeviceStatusSchema, ContractStatus: c.DeviceStatusContractStatus, Issuer: Audience,
		Environment: s.cfg.Environment, IssuedAt: now.UTC(), ExpiresAt: now.Add(s.cfg.DeviceStatus.TTL).UTC(),
		Authority: c.StatusAuthority{TrustDecidedBy: "hcg.uem", AccessDecidedBy: "hcg.uem with HCG Connect and ERP App Access, per operation",
			ConsumerMayAuthorize: false},
		Device: body}
}

func credentialView(dev *c.Device, now time.Time, rotationWindow time.Duration) c.CredentialStatusView {
	if cr := activeCredential(dev); cr.ID != "" {
		v := c.CredentialStatusView{State: "valid", CredentialID: cr.ID, Fingerprint: cr.Fingerprint, KeyAssurance: cr.Assurance,
			Attestation: cr.Attestation, LastVerifiedProofAt: cr.LastUsedAt}
		if !cr.ExpiresAt.IsZero() {
			exp := cr.ExpiresAt
			v.ExpiresAt = &exp
			switch {
			case !now.Before(cr.ExpiresAt):
				v.State = "expired"
			case !now.Before(cr.ExpiresAt.Add(-rotationWindow)):
				v.State = "expiring"
			}
		}
		return v
	}
	// No active credential: report the most recent one's terminal state.
	for i := len(dev.Credentials) - 1; i >= 0; i-- {
		cr := dev.Credentials[i]
		state := map[c.CredentialStatus]string{c.CredentialPending: "pending", c.CredentialRevoked: "revoked",
			c.CredentialRetired: "retired", c.CredentialExpired: "expired"}[cr.Status]
		if state == "" {
			continue
		}
		return c.CredentialStatusView{State: state, CredentialID: cr.ID, Fingerprint: cr.Fingerprint, KeyAssurance: cr.Assurance, Attestation: cr.Attestation}
	}
	return c.CredentialStatusView{State: "none"}
}

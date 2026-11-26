package core

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/ids"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

func (s *Service) newApprovalLocked(st *registry.State, kind c.ApprovalKind, deviceID, summary string, payload map[string]string,
	requester c.Actor, required int, now time.Time) *c.Approval {
	if payload == nil {
		payload = map[string]string{}
	}
	a := &c.Approval{ID: ids.New(ids.ApprovalPrefix), Kind: kind, DeviceID: deviceID, Summary: summary, Payload: payload,
		RequestedBy: requester, RequestedAt: now.UTC(), Required: required, Status: c.ApprovalPending,
		ExpiresAt: now.Add(s.cfg.ApprovalTTL).UTC()}
	st.Approvals[a.ID] = a
	return a
}

// ListApprovals lists approvals, newest first (admin).
func (s *Service) ListApprovals(ctx context.Context, caller *Caller, status c.ApprovalStatus) ([]c.Approval, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []c.Approval{}
	for _, a := range s.st.Approvals {
		x := *a
		if x.Status == c.ApprovalPending && !now.Before(x.ExpiresAt) {
			x.Status = c.ApprovalExpired
		}
		if status == "" || x.Status == status {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.After(out[j].RequestedAt) })
	return out, nil
}

// DecideApproval records an approve/reject vote. The requester can never
// decide their own request, and for device-related approvals the device's
// owner cannot either (separation of duties; no founder bypass).
func (s *Service) DecideApproval(ctx context.Context, caller *Caller, approvalID, decision, note, contextID string) (c.Approval, error) {
	if decision != "approve" && decision != "reject" {
		return c.Approval{}, errf(http.StatusBadRequest, "invalid_decision", "decision must be approve or reject")
	}
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminApprovals, contextID)
	if aerr != nil {
		return c.Approval{}, aerr
	}
	now := s.now()
	var out c.Approval
	applied := false
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		a := st.Approvals[approvalID]
		if a == nil {
			return errf(http.StatusNotFound, "not_found", "unknown approval")
		}
		if a.Status != c.ApprovalPending {
			return errf(http.StatusConflict, "not_pending", "the approval is %s", a.Status)
		}
		if !now.Before(a.ExpiresAt) {
			a.Status = c.ApprovalExpired
			s.expireLocked(st, a, now)
			return nil
		}
		who := caller.subject()
		if a.RequestedBy.ID == who {
			return errf(http.StatusForbidden, "self_approval", "you cannot decide your own request; an independent approver is required")
		}
		if a.DeviceID != "" {
			if dev := st.Devices[a.DeviceID]; dev != nil && isOrWasOwner(dev, who) {
				return errf(http.StatusForbidden, "owner_approval", "the device's owner (current or past) cannot approve trust for their own device")
			}
		}
		for _, v := range a.Votes {
			if v.By == who {
				return errf(http.StatusConflict, "already_voted", "you have already decided this request")
			}
		}
		a.Votes = append(a.Votes, c.ApprovalVote{By: who, Decision: decision, Note: clip(note), At: now.UTC(), ContextID: d.ContextID})
		if decision == "reject" {
			a.Status = c.ApprovalRejected
			s.rejectLocked(st, a, caller, now)
			return nil
		}
		approvals := 0
		for _, v := range a.Votes {
			if v.Decision == "approve" {
				approvals++
			}
		}
		if approvals < a.Required {
			return nil
		}
		a.Status = c.ApprovalApproved
		if err := s.applyApprovalLocked(st, a, now); err != nil {
			return err
		}
		a.Status = c.ApprovalApplied
		applied = true
		return nil
	})
	if err != nil {
		s.record(audit.Record{Actor: caller.actor(), Action: "approval." + decision, Target: approvalID, Outcome: "denied",
			Evidence: c.Evidence{DecisionID: d.ID, ApprovalID: approvalID}, Details: map[string]string{"error": err.Error()}})
		return c.Approval{}, err
	}
	out = *s.st.Approvals[approvalID]
	if out.Status == c.ApprovalExpired {
		s.record(audit.Record{Actor: caller.actor(), Action: "approval.expired", Target: approvalID, Outcome: "denied", Evidence: c.Evidence{ApprovalID: approvalID}})
		return out, errf(http.StatusConflict, "approval_expired", "the approval expired before it was decided")
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "approval." + decision, Target: approvalID,
		Evidence: c.Evidence{DecisionID: d.ID, ApprovalID: approvalID, ContextID: d.ContextID},
		Details:  map[string]string{"kind": string(out.Kind), "status": string(out.Status), "deviceId": out.DeviceID}})
	if applied {
		s.record(audit.Record{Actor: c.Actor{Kind: c.ActorSystem, ID: Audience}, Action: "approval.applied", Target: approvalID,
			Evidence: c.Evidence{ApprovalID: approvalID}, Details: map[string]string{"kind": string(out.Kind), "deviceId": out.DeviceID}})
	}
	return out, nil
}

// applyApprovalLocked carries out an approved change, re-checking
// eligibility against the CURRENT state (things may have changed since the
// request was made).
func (s *Service) applyApprovalLocked(st *registry.State, a *c.Approval, now time.Time) error {
	sys := c.Actor{Kind: c.ActorSystem, ID: Audience}
	ev := c.Evidence{ApprovalID: a.ID}
	dev := st.Devices[a.DeviceID]
	switch a.Kind {
	case c.ApprovalEnrollment:
		if dev == nil || dev.State != c.StatePendingApproval {
			return errf(http.StatusConflict, "device_not_pending", "the device is no longer awaiting approval")
		}
		class := a.Payload["classification"]
		cred, _ := findCredential(dev, a.Payload["credentialId"])
		if unmet := staticUnmet(st.Catalog, class, s.factsFor(dev, cred, now)); len(unmet) > 0 {
			return &Error{Status: http.StatusConflict, Code: "classification_not_eligible", Message: unmet[0].Message, Reasons: unmet}
		}
		return s.completeEnrollmentLocked(dev, cred.ID, class, ev, now)
	case c.ApprovalClassification:
		if dev == nil || !lifecycle.Operational(dev.State) {
			return errf(http.StatusConflict, "device_not_operational", "classification can only change on an enrolled or active device")
		}
		class := a.Payload["classification"]
		if unmet := st.Catalog.Unmet(class, s.factsFor(dev, activeCredential(dev), now)); len(unmet) > 0 {
			return &Error{Status: http.StatusConflict, Code: "classification_not_eligible", Message: unmet[0].Message, Reasons: unmet}
		}
		dev.History = append(dev.History, c.Transition{From: dev.State, To: dev.State, Actor: sys,
			Reason: "classification " + dev.Classification + " → " + class, At: now.UTC(), Evidence: ev})
		dev.Classification = class
		s.bumpDeviceLocked(dev)
	case c.ApprovalReactivation:
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		if a.Payload["quarantineEpisode"] != itoa(quarantineEpisode(dev)) || !dev.QuarantineHold {
			return errf(http.StatusConflict, "approval_stale", "the device's quarantine changed after this release was requested; request it again")
		}
		dev.QuarantineHold = false
		var err error
		if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateActive,
			Actor: c.Actor{Kind: c.ActorHuman, ID: a.RequestedBy.ID}, Reason: a.Payload["reason"], At: now,
			Evidence: c.Evidence{ApprovalID: a.ID, DecisionID: a.Payload["decisionId"]}}); err != nil {
			return err
		}
		s.bumpDeviceLocked(dev)
	case c.ApprovalRecovery:
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		var err error
		if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StatePendingVerification,
			Actor: sys, Reason: "approved recovery: " + a.Payload["reason"], At: now, Evidence: ev}); err != nil {
			return err
		}
		dev.QuarantineHold = false // the independent recovery approval covers the release
		t := now.UTC()
		for i := range dev.Credentials { // the old keys are untrusted from here on, forever
			if dev.Credentials[i].Status == c.CredentialActive || dev.Credentials[i].Status == c.CredentialPending || dev.Credentials[i].Status == c.CredentialExpired {
				dev.Credentials[i].Status, dev.Credentials[i].EndedAt, dev.Credentials[i].EndedReason = c.CredentialRevoked, &t, "superseded by approved recovery"
			}
		}
		s.bumpDeviceLocked(dev)
	case c.ApprovalCatalogChange:
		var cat trust.Catalog
		if err := json.Unmarshal([]byte(a.Payload["document"]), &cat); err != nil {
			return errf(http.StatusBadRequest, "invalid_document", "catalog document: %v", err)
		}
		if cat.Revision != st.Catalog.Revision+1 {
			return errf(http.StatusConflict, "revision_conflict", "the catalog changed since this proposal; propose again")
		}
		if err := cat.Validate(); err != nil {
			return errf(http.StatusBadRequest, "invalid_catalog", "%v", err)
		}
		if err := st.Policies.Validate(cat); err != nil {
			return errf(http.StatusConflict, "policy_incompatible", "current policies are incompatible with this catalog: %v", err)
		}
		for _, d := range st.Devices { // never orphan a device's classification
			if _, ok := cat.Get(d.Classification); !ok {
				return errf(http.StatusConflict, "classification_in_use", "classification %q is still assigned to %s", d.Classification, d.DeviceID)
			}
		}
		st.Catalog = cat
		s.bumpPolicyLocked(st)
	case c.ApprovalPolicyChange:
		var set policy.Set
		if err := json.Unmarshal([]byte(a.Payload["document"]), &set); err != nil {
			return errf(http.StatusBadRequest, "invalid_document", "policy document: %v", err)
		}
		if set.Revision != st.Policies.Revision+1 {
			return errf(http.StatusConflict, "revision_conflict", "the policy set changed since this proposal; propose again")
		}
		if err := set.Validate(st.Catalog); err != nil {
			return errf(http.StatusBadRequest, "invalid_policy", "%v", err)
		}
		for _, op := range policy.AdminOperations { // the administrative surface cannot be removed by policy
			if _, ok := set.Get(op); !ok {
				return errf(http.StatusBadRequest, "admin_rule_missing", "the policy set must keep a rule for %s", op)
			}
		}
		st.Policies = set
		s.bumpPolicyLocked(st)
	default:
		return errf(http.StatusBadRequest, "unknown_kind", "unknown approval kind")
	}
	return nil
}

func (s *Service) rejectLocked(st *registry.State, a *c.Approval, caller *Caller, now time.Time) {
	if a.Kind != c.ApprovalEnrollment {
		return
	}
	dev := st.Devices[a.DeviceID]
	if dev == nil || dev.State != c.StatePendingApproval {
		return
	}
	t := now.UTC()
	dev.State, dev.History, _ = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateRevoked, Actor: caller.actor(),
		Reason: "enrollment rejected", At: now, Evidence: c.Evidence{ApprovalID: a.ID}})
	for i := range dev.Credentials {
		if dev.Credentials[i].Status == c.CredentialPending {
			dev.Credentials[i].Status, dev.Credentials[i].EndedAt, dev.Credentials[i].EndedReason = c.CredentialRevoked, &t, "enrollment rejected"
		}
	}
	s.bumpDeviceLocked(dev)
}

func (s *Service) expireLocked(st *registry.State, a *c.Approval, now time.Time) {
	if a.Kind == c.ApprovalEnrollment {
		s.rejectLocked(st, a, &Caller{}, now)
	}
}

func (s *Service) factsFor(d *c.Device, cred c.Credential, now time.Time) trust.Facts {
	return trust.Facts{Category: d.Category, Environment: d.Environment, Virtual: d.Virtual, Jailbroken: d.Jailbroken,
		Experimental: d.Experimental, KeyAssurance: cred.Assurance, PostureAt: d.LastPostureAt, Compliance: d.Compliance, Now: now}
}

func activeCredential(d *c.Device) c.Credential {
	for i := len(d.Credentials) - 1; i >= 0; i-- {
		if d.Credentials[i].Status == c.CredentialActive {
			return d.Credentials[i]
		}
	}
	return c.Credential{}
}

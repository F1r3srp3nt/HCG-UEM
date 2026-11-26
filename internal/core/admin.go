package core

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/ids"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/posture"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

var groupRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,60}$`)

// DeviceSummary is a registry list row.
type DeviceSummary struct {
	DeviceID       string             `json:"deviceId"`
	DisplayName    string             `json:"displayName"`
	Classification string             `json:"classification"`
	Category       c.DeviceCategory   `json:"category"`
	Platform       string             `json:"platform,omitempty"`
	Owner          string             `json:"owner,omitempty"`
	Organization   string             `json:"organization,omitempty"`
	Groups         []string           `json:"groups,omitempty"`
	State          c.LifecycleState   `json:"state"`
	Connectivity   c.Connectivity     `json:"connectivity"`
	Compliance     c.ComplianceStatus `json:"compliance"`
	KeyAssurance   c.KeyAssurance     `json:"keyAssurance"`
	LastSeenAt     *time.Time         `json:"lastSeenAt,omitempty"`
	Virtual        bool               `json:"virtual"`
	Jailbroken     bool               `json:"jailbroken"`
}

// OnlineWindow: a device seen within this window is "online". Connectivity
// is display information only and never affects authorization.
const OnlineWindow = 5 * time.Minute

func summarize(d *c.Device, now time.Time) DeviceSummary {
	conn := c.ConnectivityNeverSeen
	if d.LastSeenAt != nil {
		conn = c.ConnectivityOffline
		if now.Sub(*d.LastSeenAt) < OnlineWindow {
			conn = c.ConnectivityOnline
		}
	}
	return DeviceSummary{DeviceID: d.DeviceID, DisplayName: d.DisplayName, Classification: d.Classification, Category: d.Category,
		Platform: d.Platform, Owner: d.Owner, Organization: d.Organization, Groups: d.Groups, State: d.State, Connectivity: conn,
		Compliance: d.Compliance, KeyAssurance: activeCredential(d).Assurance, LastSeenAt: d.LastSeenAt, Virtual: d.Virtual, Jailbroken: d.Jailbroken}
}

// ListDevices lists the registry (admin).
func (s *Service) ListDevices(ctx context.Context, caller *Caller) ([]DeviceSummary, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeviceSummary, 0, len(s.st.Devices))
	for _, d := range s.st.Devices {
		out = append(out, summarize(d, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })
	return out, nil
}

// GetDevice returns a full profile (admin).
func (s *Service) GetDevice(ctx context.Context, caller *Caller, id string) (c.Device, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return c.Device{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Devices[id]
	if d == nil {
		return c.Device{}, errf(http.StatusNotFound, "not_found", "unknown device")
	}
	return *d, nil
}

// MyDevices lists devices assigned to the signed-in person.
func (s *Service) MyDevices(_ context.Context, caller *Caller) ([]DeviceSummary, error) {
	if caller == nil || caller.Identity == nil {
		return nil, errf(http.StatusUnauthorized, "token_missing", "sign in to HCG Connect")
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []DeviceSummary{}
	for _, d := range s.st.Devices {
		if d.Owner == caller.Identity.Subject {
			out = append(out, summarize(d, now))
		}
	}
	return out, nil
}

// DeviceStatus is what a device may learn about itself after a proof.
type DeviceStatus struct {
	Summary     DeviceSummary   `json:"summary"`
	Credentials []c.Credential  `json:"credentials"`
	History     []c.Transition  `json:"history"`
	Posture     []c.Observation `json:"posture"`
	Unmet       []c.Reason      `json:"classificationUnmet,omitempty"`
}

// OwnDeviceStatus returns the device's own status after a uem.device.status proof.
func (s *Service) OwnDeviceStatus(ctx context.Context, caller *Caller, sub c.ProofSubmission) (DeviceStatus, error) {
	v, ch, reason := s.checkProof(caller, sub, policy.OpDeviceStatus)
	if reason != nil {
		return DeviceStatus{}, denied(s.proofDenied(caller, ch, sub, reason))
	}
	if d := s.decide(ctx, caller, policy.OpDeviceStatus, v, decideOpts{noContext: true}); !d.Allowed {
		return DeviceStatus{}, denied(d)
	}
	s.markSeen(v, policy.OpDeviceStatus)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.st.Devices[v.DeviceID]
	creds := make([]c.Credential, len(d.Credentials))
	copy(creds, d.Credentials)
	return DeviceStatus{Summary: summarize(d, now), Credentials: creds, History: d.History, Posture: d.Posture,
		Unmet: s.st.Catalog.Unmet(d.Classification, s.factsFor(d, activeCredential(d), now))}, nil
}

// TransitionRequest is an administrative lifecycle change.
type TransitionRequest struct {
	To      c.LifecycleState `json:"to"`
	Reason  string           `json:"reason"`
	Confirm string           `json:"confirm,omitempty"` // must equal the device ID for irreversible changes
}

// TransitionDevice suspends, quarantines, reactivates, retires or revokes
// a device. Leaving quarantine creates an approval instead of acting.
func (s *Service) TransitionDevice(ctx context.Context, caller *Caller, deviceID string, req TransitionRequest, contextID string) (c.Device, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminLifecycle, contextID)
	if aerr != nil {
		return c.Device{}, aerr
	}
	now := s.now()
	var out c.Device
	var approvalID string
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		if req.To == c.StateActive && (dev.State == c.StateQuarantined || dev.QuarantineHold) {
			// Any return to active after a quarantine needs an independent approval,
			// whichever intermediate states the device passed through.
			if len(req.Reason) < 3 {
				return errf(http.StatusBadRequest, "reason_required", "a reason is required")
			}
			if _, ok := lifecycle.Find(dev.State, c.StateActive); !ok {
				return errf(http.StatusConflict, "invalid_transition", "a %s device cannot be reactivated", dev.State)
			}
			a := s.newApprovalLocked(st, c.ApprovalReactivation, deviceID, "Release "+dev.DisplayName+" from quarantine",
				map[string]string{"reason": clip(req.Reason), "decisionId": d.ID, "quarantineEpisode": itoa(quarantineEpisode(dev))}, caller.actor(), 1, now)
			approvalID = a.ID
			out = *dev
			return nil
		}
		var err error
		dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: req.To, Actor: caller.actor(),
			Reason: clip(req.Reason), At: now, Confirmed: req.Confirm == deviceID,
			Evidence: c.Evidence{DecisionID: d.ID, ContextID: d.ContextID, PolicyRevision: d.PolicyRevision}})
		if err != nil {
			return errf(http.StatusConflict, "invalid_transition", "%v", err)
		}
		if req.To == c.StateQuarantined {
			dev.QuarantineHold = true
		}
		if req.To == c.StateRevoked || req.To == c.StateRetired {
			t := now.UTC()
			for i := range dev.Credentials {
				cr := &dev.Credentials[i]
				if cr.Status == c.CredentialActive || cr.Status == c.CredentialPending || cr.Status == c.CredentialExpired {
					if req.To == c.StateRevoked {
						cr.Status = c.CredentialRevoked
					} else {
						cr.Status = c.CredentialRetired
					}
					cr.EndedAt, cr.EndedReason = &t, "device "+string(req.To)+": "+clip(req.Reason)
				}
			}
		}
		s.bumpDeviceLocked(dev)
		for id, ch := range s.challenges {
			if ch.DeviceID == deviceID {
				delete(s.challenges, id)
			}
		}
		out = *dev
		return nil
	})
	if err != nil {
		return c.Device{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "device.transition", Target: deviceID, Reason: clip(req.Reason),
		Evidence: c.Evidence{DecisionID: d.ID, ContextID: d.ContextID, ApprovalID: approvalID},
		Details:  map[string]string{"to": string(req.To), "state": string(out.State)}})
	return out, nil
}

// AssignRequest changes ownership, organisation, groups or display name.
type AssignRequest struct {
	Owner        *string  `json:"owner,omitempty"`
	Organization *string  `json:"organization,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	DisplayName  *string  `json:"displayName,omitempty"`
	Experimental *bool    `json:"experimental,omitempty"`
	Reason       string   `json:"reason"`
}

// AssignDevice updates administrative assignment (admin).
func (s *Service) AssignDevice(ctx context.Context, caller *Caller, deviceID string, req AssignRequest, contextID string) (c.Device, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminAssign, contextID)
	if aerr != nil {
		return c.Device{}, aerr
	}
	if len(req.Reason) < 3 {
		return c.Device{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	var out c.Device
	changes := map[string]string{}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		if req.Owner != nil && *req.Owner != dev.Owner {
			if *req.Owner != "" && !subjectRe.MatchString(*req.Owner) {
				return errf(http.StatusBadRequest, "invalid_owner", "owner must be an HCG Connect subject UUID")
			}
			for _, a := range st.Approvals {
				if a.DeviceID == deviceID && a.Status == c.ApprovalPending {
					return errf(http.StatusConflict, "approval_pending", "ownership cannot change while an approval for this device is pending")
				}
			}
			changes["owner"] = dev.Owner + " → " + *req.Owner
			if dev.Owner != "" && !contains(dev.PreviousOwners, dev.Owner) {
				dev.PreviousOwners = append(dev.PreviousOwners, dev.Owner)
			}
			dev.Owner = *req.Owner
		}
		if req.Organization != nil {
			if *req.Organization != "" && !subjectRe.MatchString(strings.ToLower(*req.Organization)) {
				return errf(http.StatusBadRequest, "invalid_organization", "organization must be an HCG organisation UUID")
			}
			changes["organization"] = dev.Organization + " → " + *req.Organization
			dev.Organization = strings.ToLower(*req.Organization)
		}
		if req.Groups != nil {
			for _, g := range req.Groups {
				if !groupRe.MatchString(g) {
					return errf(http.StatusBadRequest, "invalid_group", "group names are lowercase identifiers")
				}
			}
			changes["groups"] = strings.Join(req.Groups, ",")
			dev.Groups = append([]string(nil), req.Groups...)
		}
		if req.DisplayName != nil {
			if !nameRe.MatchString(*req.DisplayName) {
				return errf(http.StatusBadRequest, "invalid_display_name", "invalid display name")
			}
			dev.DisplayName = *req.DisplayName
		}
		if req.Experimental != nil {
			changes["experimental"] = boolStr(*req.Experimental)
			dev.Experimental = *req.Experimental
		}
		s.bumpDeviceLocked(dev)
		out = *dev
		return nil
	})
	if err != nil {
		return c.Device{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "device.assign", Target: deviceID, Reason: clip(req.Reason),
		Evidence: c.Evidence{DecisionID: d.ID, ContextID: d.ContextID}, Details: changes})
	return out, nil
}

// quarantineEpisode counts how many times the device has entered quarantine.
// A reactivation approval is valid only for the episode it was requested in.
func quarantineEpisode(d *c.Device) int {
	n := 0
	for _, t := range d.History {
		if t.To == c.StateQuarantined {
			n++
		}
	}
	return n
}

// isOrWasOwner reports whether subject owns or ever owned the device.
// Separation-of-duties checks use it so that temporarily un-assigning a
// device never lets its owner approve or confirm trust for it.
func isOrWasOwner(d *c.Device, subject string) bool {
	return subject != "" && (d.Owner == subject || contains(d.PreviousOwners, subject))
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ProposeClassification proposes a trust classification change. Changes
// to classifications that require approval create an approval; others
// apply immediately after an eligibility check.
func (s *Service) ProposeClassification(ctx context.Context, caller *Caller, deviceID, class, reason, contextID string) (c.Approval, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminClassification, contextID)
	if aerr != nil {
		return c.Approval{}, aerr
	}
	if len(reason) < 3 {
		return c.Approval{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	now := s.now()
	var out c.Approval
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		cl, ok := st.Catalog.Get(class)
		if !ok || !cl.Assignable {
			return errf(http.StatusBadRequest, "invalid_classification", "classification %q cannot be assigned", class)
		}
		if !lifecycle.Operational(dev.State) {
			return errf(http.StatusConflict, "device_not_operational", "classification can only change on an enrolled or active device")
		}
		a := s.newApprovalLocked(st, c.ApprovalClassification, deviceID, dev.DisplayName+": "+dev.Classification+" → "+cl.Name,
			map[string]string{"classification": class, "reason": clip(reason)}, caller.actor(), max(1, cl.MinApprovals), now)
		if !cl.RequiresApproval {
			a.Status = c.ApprovalApproved
			if err := s.applyApprovalLocked(st, a, now); err != nil {
				return err
			}
			a.Status = c.ApprovalApplied
		}
		out = *a
		return nil
	})
	if err != nil {
		return c.Approval{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "classification.propose", Target: deviceID, Reason: clip(reason),
		Evidence: c.Evidence{DecisionID: d.ID, ApprovalID: out.ID}, Details: map[string]string{"classification": class, "status": string(out.Status)}})
	return out, nil
}

// PermissionRequest grants or restricts a device-specific capability.
type PermissionRequest struct {
	Capability string     `json:"capability"`
	Product    string     `json:"product,omitempty"`
	Effect     string     `json:"effect"` // allow | deny | remove
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	Reason     string     `json:"reason"`
}

var capRe = regexp.MustCompile(`^(\*|[a-z][a-z0-9._-]{1,80})$`)

// SetDevicePermission grants, restricts or removes a device permission.
func (s *Service) SetDevicePermission(ctx context.Context, caller *Caller, deviceID string, req PermissionRequest, contextID string) (c.Device, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminPermissions, contextID)
	if aerr != nil {
		return c.Device{}, aerr
	}
	if !capRe.MatchString(req.Capability) || (req.Effect != "allow" && req.Effect != "deny" && req.Effect != "remove") || len(req.Reason) < 3 {
		return c.Device{}, errf(http.StatusBadRequest, "invalid_permission", "capability, effect (allow|deny|remove) and reason are required")
	}
	if req.Capability == "*" && req.Effect == "allow" {
		return c.Device{}, errf(http.StatusBadRequest, "wildcard_allow", "a wildcard can only deny")
	}
	now := s.now()
	var out c.Device
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		kept := dev.Permissions[:0]
		for _, p := range dev.Permissions {
			if !(p.Capability == req.Capability && p.Product == req.Product) {
				kept = append(kept, p)
			}
		}
		dev.Permissions = kept
		if req.Effect != "remove" {
			dev.Permissions = append(dev.Permissions, c.DevicePermission{Capability: req.Capability, Product: req.Product, Effect: req.Effect,
				GrantedBy: caller.subject(), GrantedAt: now.UTC(), ExpiresAt: req.ExpiresAt, Reason: clip(req.Reason)})
		}
		s.bumpDeviceLocked(dev)
		out = *dev
		return nil
	})
	if err != nil {
		return c.Device{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "device.permission." + req.Effect, Target: deviceID, Reason: clip(req.Reason),
		Evidence: c.Evidence{DecisionID: d.ID}, Details: map[string]string{"capability": req.Capability, "product": req.Product}})
	return out, nil
}

// CredentialAction revokes a credential or records an administrator's
// in-person confirmation that it is hardware-backed.
type CredentialAction struct {
	Action  string `json:"action"` // revoke | confirm_hardware | require_rotation
	Reason  string `json:"reason"`
	Confirm string `json:"confirm,omitempty"` // credential ID, for revoke
}

// ManageCredential applies a credential action (admin).
func (s *Service) ManageCredential(ctx context.Context, caller *Caller, deviceID, credID string, req CredentialAction, contextID string) (c.Device, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminCredentials, contextID)
	if aerr != nil {
		return c.Device{}, aerr
	}
	if len(req.Reason) < 3 {
		return c.Device{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	now := s.now()
	var out c.Device
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		cr, i := findCredential(dev, credID)
		if i < 0 {
			return errf(http.StatusNotFound, "not_found", "unknown credential")
		}
		t := now.UTC()
		switch req.Action {
		case "revoke":
			if req.Confirm != credID {
				return errf(http.StatusBadRequest, "confirmation_required", "revoking a credential is irreversible: set confirm to the credential ID")
			}
			if cr.Status == c.CredentialRevoked || cr.Status == c.CredentialRetired {
				return errf(http.StatusConflict, "credential_inactive", "the credential is already %s", cr.Status)
			}
			dev.Credentials[i].Status, dev.Credentials[i].EndedAt, dev.Credentials[i].EndedReason = c.CredentialRevoked, &t, clip(req.Reason)
			if cr.Status == c.CredentialPending && (dev.State == c.StatePendingApproval || dev.State == c.StatePendingVerification) {
				// The key being enrolled is compromised: end the enrollment and its approvals.
				var err error
				if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateRevoked, Actor: caller.actor(),
					Reason: "enrollment credential revoked: " + clip(req.Reason), At: now, Evidence: c.Evidence{DecisionID: d.ID}}); err != nil {
					return err
				}
				for _, a := range st.Approvals {
					if a.DeviceID == deviceID && a.Status == c.ApprovalPending {
						a.Status = c.ApprovalRejected
						a.Votes = append(a.Votes, c.ApprovalVote{By: Audience, Decision: "reject", Note: "enrollment credential revoked", At: t})
					}
				}
			} else if activeCredential(dev).ID == "" && lifecycle.CanAuthenticate(dev.State) && dev.State != c.StateSuspended {
				// No valid credential remains: suspend until an approved recovery enrolls a new one.
				var err error
				if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateSuspended, Actor: caller.actor(),
					Reason: "last credential revoked: " + clip(req.Reason), At: now, Evidence: c.Evidence{DecisionID: d.ID}}); err != nil {
					return err
				}
			}
		case "confirm_hardware":
			if isOrWasOwner(dev, caller.subject()) {
				return errf(http.StatusForbidden, "owner_confirmation", "the device's owner (current or past) cannot confirm their own device's key protection")
			}
			if cr.ClaimedProtection != c.KeyProtectionHardware || cr.Status != c.CredentialActive && cr.Status != c.CredentialPending {
				return errf(http.StatusConflict, "not_hardware_claim", "only an active or pending hardware-claimed credential can be confirmed")
			}
			if c.AssuranceRank(cr.Assurance) < c.AssuranceRank(c.AssuranceHardwareAdminConfirmed) {
				dev.Credentials[i].Assurance = c.AssuranceHardwareAdminConfirmed
			}
			dev.History = append(dev.History, c.Transition{From: dev.State, To: dev.State, Actor: caller.actor(),
				Reason: "hardware key protection confirmed in person: " + clip(req.Reason), At: t, Evidence: c.Evidence{DecisionID: d.ID}})
		case "require_rotation":
			var err error
			if dev.State, dev.History, err = lifecycle.Apply(dev.State, dev.History, lifecycle.Request{To: c.StateCredentialRotationRequired,
				Actor: caller.actor(), Reason: clip(req.Reason), At: now, Evidence: c.Evidence{DecisionID: d.ID}}); err != nil {
				return errf(http.StatusConflict, "invalid_transition", "%v", err)
			}
		default:
			return errf(http.StatusBadRequest, "invalid_action", "action must be revoke, confirm_hardware or require_rotation")
		}
		s.bumpDeviceLocked(dev)
		out = *dev
		return nil
	})
	if err != nil {
		return c.Device{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "credential." + req.Action, Target: deviceID, Reason: clip(req.Reason),
		Evidence: c.Evidence{DecisionID: d.ID}, Details: map[string]string{"credentialId": credID}})
	return out, nil
}

// PostureConfirmation is an administrator-confirmed observation.
type PostureConfirmation struct {
	Key    string              `json:"key"`
	Value  string              `json:"value"`
	Status c.ObservationStatus `json:"status"`
	Note   string              `json:"note"`
}

// ConfirmPosture records administrator-confirmed posture (admin).
func (s *Service) ConfirmPosture(ctx context.Context, caller *Caller, deviceID string, req PostureConfirmation, contextID string) (c.ComplianceStatus, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminPostureConfirm, contextID)
	if aerr != nil {
		return "", aerr
	}
	if !posture.KeyAllowed(req.Key) || len(req.Note) < 3 {
		return "", errf(http.StatusBadRequest, "invalid_observation", "an allowed posture key and a note are required")
	}
	s.mu.Lock()
	dev := s.st.Devices[deviceID]
	owned := dev != nil && isOrWasOwner(dev, caller.subject())
	s.mu.Unlock()
	if owned {
		return "", errf(http.StatusForbidden, "owner_confirmation", "the device's owner (current or past) cannot confirm their own device's posture")
	}
	now := s.now()
	obs := []c.Observation{{Key: req.Key, Value: clip(req.Value), Status: req.Status, Detail: clip(req.Note),
		Source: c.ProvenanceAdminConfirmd, Observer: "admin:" + caller.subject(), ObservedAt: now.UTC()}}
	return s.mergePosture(deviceID, obs, d, caller.actor(), false)
}

func (s *Service) applyPosture(deviceID string, report c.PostureReport, d c.Decision, actor c.Actor) (c.ComplianceStatus, error) {
	obs, err := posture.NormalizeDeviceReport(report, deviceID, s.now())
	if err != nil {
		return "", errf(http.StatusBadRequest, "invalid_posture", "%v", err)
	}
	return s.mergePosture(deviceID, obs, d, actor, true)
}

func (s *Service) mergePosture(deviceID string, obs []c.Observation, d c.Decision, actor c.Actor, fromDevice bool) (c.ComplianceStatus, error) {
	now := s.now()
	var status c.ComplianceStatus
	var before c.ComplianceStatus
	s.mu.Lock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		before = dev.Compliance
		dev.Posture = posture.Merge(dev.Posture, obs)
		if fromDevice {
			t := now.UTC()
			dev.LastPostureAt = &t
			for _, o := range obs {
				if o.Key == "jailbreak.indicators" && o.Status == c.ObsFail {
					dev.Jailbroken = true // a device admitting to a jailbreak is believed; the reverse is not
				}
			}
		}
		dev.Compliance, _ = st.Compliance.Evaluate(dev.Posture, dev.LastPostureAt, now, dev.Platform)
		status = dev.Compliance
		if before != status {
			s.bumpDeviceLocked(dev)
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	keys := make([]string, 0, len(obs))
	for _, o := range obs {
		keys = append(keys, o.Key)
	}
	s.record(audit.Record{Actor: actor, Action: "posture.report", Target: deviceID, Evidence: c.Evidence{DecisionID: d.ID},
		Details: map[string]string{"keys": strings.Join(keys, ","), "compliance": string(status), "previous": string(before), "source": string(obs[0].Source)}})
	return status, nil
}

// RestrictionRequest activates an emergency restriction.
type RestrictionRequest struct {
	Scope      c.RestrictionScope `json:"scope"`
	Target     string             `json:"target,omitempty"`
	Reason     string             `json:"reason"`
	TTLSeconds int                `json:"ttlSeconds,omitempty"`
}

// ActivateRestriction activates an emergency restriction. It can only
// remove access, so it needs no device proof and takes effect for the next
// check (live contexts are invalidated).
func (s *Service) ActivateRestriction(ctx context.Context, caller *Caller, req RestrictionRequest) (c.EmergencyRestriction, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminEmergencyOn, "")
	if aerr != nil {
		return c.EmergencyRestriction{}, aerr
	}
	switch req.Scope {
	case c.ScopeAll:
	case c.ScopeProduct, c.ScopeOperation, c.ScopeClassification, c.ScopeDevice, c.ScopeGroup, c.ScopeOrganization:
		if req.Target == "" {
			return c.EmergencyRestriction{}, errf(http.StatusBadRequest, "target_required", "a target is required for scope %s", req.Scope)
		}
	default:
		return c.EmergencyRestriction{}, errf(http.StatusBadRequest, "invalid_scope", "unknown scope")
	}
	if len(req.Reason) < 3 {
		return c.EmergencyRestriction{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	now := s.now()
	r := &c.EmergencyRestriction{ID: ids.New(ids.RestrictPrefix), Scope: req.Scope, Target: clip(req.Target), Reason: clip(req.Reason),
		ActivatedBy: caller.subject(), ActivatedAt: now.UTC()}
	if req.TTLSeconds > 0 {
		t := now.Add(time.Duration(req.TTLSeconds) * time.Second).UTC()
		r.ExpiresAt = &t
	}
	s.mu.Lock()
	err := s.mutateLocked(func(st *registry.State) error {
		st.Restrictions[r.ID] = r
		s.bumpPolicyLocked(st)
		s.contexts = map[string]*authContext{}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return c.EmergencyRestriction{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "emergency.activate", Target: r.ID, Reason: r.Reason,
		Evidence: c.Evidence{DecisionID: d.ID}, Details: map[string]string{"scope": string(r.Scope), "target": r.Target}})
	return *r, nil
}

// LiftRestriction lifts an emergency restriction (device proof required).
func (s *Service) LiftRestriction(ctx context.Context, caller *Caller, id, reason, contextID string) (c.EmergencyRestriction, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminEmergencyOff, contextID)
	if aerr != nil {
		return c.EmergencyRestriction{}, aerr
	}
	if len(reason) < 3 {
		return c.EmergencyRestriction{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	now := s.now()
	var out c.EmergencyRestriction
	s.mu.Lock()
	err := s.mutateLocked(func(st *registry.State) error {
		r := st.Restrictions[id]
		if r == nil || !r.Active(now) {
			return errf(http.StatusNotFound, "not_found", "no active restriction with that ID")
		}
		t := now.UTC()
		r.LiftedAt, r.LiftedBy = &t, caller.subject()
		s.bumpPolicyLocked(st)
		out = *r
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return c.EmergencyRestriction{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "emergency.lift", Target: id, Reason: clip(reason), Evidence: c.Evidence{DecisionID: d.ID}})
	return out, nil
}

// ListRestrictions lists restrictions (admin).
func (s *Service) ListRestrictions(ctx context.Context, caller *Caller) ([]c.EmergencyRestriction, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []c.EmergencyRestriction{}
	for _, r := range s.st.Restrictions {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ActivatedAt.After(out[j].ActivatedAt) })
	return out, nil
}

// Governance returns the current catalog, policies and compliance policy (admin).
func (s *Service) Governance(ctx context.Context, caller *Caller) (map[string]any, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	features := map[string]any{}
	for k, v := range s.cfg.Features {
		features[k] = v
	}
	return map[string]any{"revision": s.st.Revision, "trustCatalog": s.st.Catalog, "policies": s.st.Policies,
		"compliance": s.st.Compliance, "centralFeatures": features, "algorithms": s.cfg.Algorithms, "environment": s.cfg.Environment}, nil
}

// ProposeGovernanceChange proposes a new trust catalog or policy set. It
// always requires an independent approval.
func (s *Service) ProposeGovernanceChange(ctx context.Context, caller *Caller, kind c.ApprovalKind, document json.RawMessage, reason, contextID string) (c.Approval, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminPolicy, contextID)
	if aerr != nil {
		return c.Approval{}, aerr
	}
	if kind != c.ApprovalCatalogChange && kind != c.ApprovalPolicyChange {
		return c.Approval{}, errf(http.StatusBadRequest, "invalid_kind", "kind must be trust_catalog_change or policy_change")
	}
	if len(document) > 256*1024 || len(reason) < 3 {
		return c.Approval{}, errf(http.StatusBadRequest, "invalid_proposal", "a document (≤256 KiB) and reason are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Validate now so obviously broken proposals never reach an approver.
	switch kind {
	case c.ApprovalCatalogChange:
		var cat trust.Catalog
		if err := json.Unmarshal(document, &cat); err != nil {
			return c.Approval{}, errf(http.StatusBadRequest, "invalid_document", "%v", err)
		}
		if err := cat.Validate(); err != nil {
			return c.Approval{}, errf(http.StatusBadRequest, "invalid_catalog", "%v", err)
		}
	case c.ApprovalPolicyChange:
		var set policy.Set
		if err := json.Unmarshal(document, &set); err != nil {
			return c.Approval{}, errf(http.StatusBadRequest, "invalid_document", "%v", err)
		}
		if err := set.Validate(s.st.Catalog); err != nil {
			return c.Approval{}, errf(http.StatusBadRequest, "invalid_policy", "%v", err)
		}
	}
	var out c.Approval
	err := s.mutateLocked(func(st *registry.State) error {
		a := s.newApprovalLocked(st, kind, "", string(kind)+": "+clip(reason), map[string]string{"document": string(document), "reason": clip(reason)},
			caller.actor(), 1, s.now())
		out = *a
		return nil
	})
	if err != nil {
		return c.Approval{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "governance.propose", Target: out.ID, Reason: clip(reason),
		Evidence: c.Evidence{DecisionID: d.ID, ApprovalID: out.ID}, Details: map[string]string{"kind": string(kind),
			"documentSha256": sha(document)}})
	return out, nil
}

// StartRecovery requests an approved recovery/replacement for a device
// whose credential is lost, compromised or revoked. The Device ID stays.
func (s *Service) StartRecovery(ctx context.Context, caller *Caller, deviceID, reason, contextID string) (c.Approval, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminRecovery, contextID)
	if aerr != nil {
		return c.Approval{}, aerr
	}
	if len(reason) < 3 {
		return c.Approval{}, errf(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	var out c.Approval
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		dev := st.Devices[deviceID]
		if dev == nil {
			return errf(http.StatusNotFound, "not_found", "unknown device")
		}
		if _, ok := lifecycle.Find(dev.State, c.StatePendingVerification); !ok {
			return errf(http.StatusConflict, "recovery_not_applicable", "a %s device cannot enter recovery; suspend or revoke it first", dev.State)
		}
		cl, _ := st.Catalog.Get(dev.Classification)
		a := s.newApprovalLocked(st, c.ApprovalRecovery, deviceID, "Recover "+dev.DisplayName+" with a new credential",
			map[string]string{"reason": clip(reason)}, caller.actor(), max(1, cl.MinApprovals), s.now())
		out = *a
		return nil
	})
	if err != nil {
		return c.Approval{}, err
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "recovery.request", Target: deviceID, Reason: clip(reason),
		Evidence: c.Evidence{DecisionID: d.ID, ApprovalID: out.ID}})
	return out, nil
}

// AuditRecords returns audit records, optionally for one target (admin).
func (s *Service) AuditRecords(ctx context.Context, caller *Caller, target string, limit int) ([]audit.Record, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminAudit, ""); err != nil {
		return nil, err
	}
	rs := s.audit.Records(func(r audit.Record) bool { return target == "" || r.Target == target })
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if len(rs) > limit {
		rs = rs[len(rs)-limit:]
	}
	return rs, nil
}

// AuditVerification is the result of verifying the Audit Vault chain.
type AuditVerification struct {
	Valid   bool   `json:"valid"`
	Records int64  `json:"records"`
	Head    string `json:"head"`
	Error   string `json:"error,omitempty"`
}

// VerifyAudit verifies the hash chain (admin).
func (s *Service) VerifyAudit(ctx context.Context, caller *Caller) (AuditVerification, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminAudit, ""); err != nil {
		return AuditVerification{}, err
	}
	seq, head := s.audit.Head()
	v := AuditVerification{Valid: true, Records: seq, Head: head}
	if err := s.audit.VerifyAll(); err != nil {
		v.Valid, v.Error = false, err.Error()
	}
	return v, nil
}

// ListContexts lists live authorization contexts (Session Management).
func (s *Service) ListContexts(ctx context.Context, caller *Caller) ([]ContextView, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return nil, err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	out := []ContextView{}
	for _, x := range s.contexts {
		if !x.Consumed {
			out = append(out, ContextView{ID: x.ID, Subject: x.Subject, DeviceID: x.DeviceID, Operation: x.Operation, IssuedAt: x.IssuedAt, ExpiresAt: x.ExpiresAt, SingleUse: x.SingleUse})
		}
	}
	return out, nil
}

// RevokeContexts drops live contexts for a subject or device. Restricting
// access needs no device proof.
func (s *Service) RevokeContexts(ctx context.Context, caller *Caller, subject, deviceID string) (int, error) {
	d, aerr := s.adminAuthorize(ctx, caller, policy.OpAdminEmergencyOn, "")
	if aerr != nil {
		return 0, aerr
	}
	if subject == "" && deviceID == "" {
		return 0, errf(http.StatusBadRequest, "target_required", "a subject or device is required")
	}
	s.mu.Lock()
	n := s.dropContextsLocked(func(x *authContext) bool {
		return (subject != "" && x.Subject == subject) || (deviceID != "" && x.DeviceID == deviceID)
	})
	s.mu.Unlock()
	s.record(audit.Record{Actor: caller.actor(), Action: "sessions.revoke", Target: subject + deviceID, Evidence: c.Evidence{DecisionID: d.ID},
		Details: map[string]string{"revoked": itoa(n)}})
	return n, nil
}

// Overview is the Command Center summary (admin).
type Overview struct {
	Environment           c.Environment  `json:"environment"`
	Version               string         `json:"version"`
	Revision              int64          `json:"revision"`
	Devices               int            `json:"devices"`
	ByState               map[string]int `json:"byState"`
	ByClassification      map[string]int `json:"byClassification"`
	ByCompliance          map[string]int `json:"byCompliance"`
	Online                int            `json:"online"`
	PendingApprovals      int            `json:"pendingApprovals"`
	ActiveRestrictions    int            `json:"activeRestrictions"`
	LiveContexts          int            `json:"liveContexts"`
	AuditRecords          int64          `json:"auditRecords"`
	CentralFeaturesMapped int            `json:"centralFeaturesMapped"`
}

// CommandCenter returns the overview (admin).
func (s *Service) CommandCenter(ctx context.Context, caller *Caller) (Overview, error) {
	if _, err := s.adminAuthorize(ctx, caller, policy.OpAdminRead, ""); err != nil {
		return Overview{}, err
	}
	now := s.now()
	seq, _ := s.audit.Head()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	o := Overview{Environment: s.cfg.Environment, Version: c.Version, Revision: s.st.Revision, Devices: len(s.st.Devices),
		ByState: map[string]int{}, ByClassification: map[string]int{}, ByCompliance: map[string]int{}, LiveContexts: len(s.contexts),
		AuditRecords: seq, CentralFeaturesMapped: len(s.cfg.Features)}
	for _, d := range s.st.Devices {
		o.ByState[string(d.State)]++
		o.ByClassification[d.Classification]++
		o.ByCompliance[string(d.Compliance)]++
		if d.LastSeenAt != nil && now.Sub(*d.LastSeenAt) < OnlineWindow {
			o.Online++
		}
	}
	for _, a := range s.st.Approvals {
		if a.Status == c.ApprovalPending && now.Before(a.ExpiresAt) {
			o.PendingApprovals++
		}
	}
	for _, r := range s.st.Restrictions {
		if r.Active(now) {
			o.ActiveRestrictions++
		}
	}
	return o, nil
}

func sha(b []byte) string { return devcrypto.SHA256Hex(b) }

func itoa(n int) string { return strconv.Itoa(n) }

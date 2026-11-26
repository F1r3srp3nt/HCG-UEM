package core

import (
	"net/http"
	"regexp"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
)

var operatorRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]{3,80}$`)

// BootstrapApprove is the one-time host ceremony that solves the first-
// administrator problem: administrative mutations (including approvals)
// require an approval-gated administrative device, so the very first one
// cannot be approved through the API.
//
// It is only reachable from the hcg-uem command on the service host (the
// service must be stopped; see cmd/hcg-uem -bootstrap-approve), it applies
// only to a pending enrollment approval for the "administrative"
// classification, and it is refused as soon as ANY operational device
// holds an administrative-capable classification. It is recorded in the
// Audit Vault with the operator's name. Sovereign devices can never be
// bootstrapped: they always need an independent administrator.
func (s *Service) BootstrapApprove(approvalID, operator, reason string) (c.Approval, error) {
	if !operatorRe.MatchString(operator) || len(reason) < 3 {
		return c.Approval{}, errf(http.StatusBadRequest, "invalid_bootstrap", "an operator name and a reason are required")
	}
	now := s.now()
	var out c.Approval
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.mutateLocked(func(st *registry.State) error {
		for _, d := range st.Devices {
			if contains(policy.AdminDeviceClassifications, d.Classification) && lifecycle.Operational(d.State) {
				return errf(http.StatusConflict, "bootstrap_closed", "an administrative device already exists (%s); use the normal independent approval", d.DeviceID)
			}
		}
		a := st.Approvals[approvalID]
		switch {
		case a == nil:
			return errf(http.StatusNotFound, "not_found", "unknown approval")
		case a.Kind != c.ApprovalEnrollment || a.Payload["classification"] != "administrative":
			return errf(http.StatusForbidden, "bootstrap_scope", "bootstrap only approves the enrollment of a first Administrative Device")
		case a.Status != c.ApprovalPending || !now.Before(a.ExpiresAt):
			return errf(http.StatusConflict, "not_pending", "the approval is not pending")
		}
		a.Votes = append(a.Votes, c.ApprovalVote{By: "host-bootstrap:" + operator, Decision: "approve", Note: clip(reason), At: now.UTC()})
		a.Status = c.ApprovalApproved
		if err := s.applyApprovalLocked(st, a, now); err != nil {
			return err
		}
		a.Status = c.ApprovalApplied
		out = *a
		return nil
	})
	if err != nil {
		return c.Approval{}, err
	}
	s.record(audit.Record{Actor: c.Actor{Kind: c.ActorSystem, ID: "host-bootstrap", Display: operator}, Action: "approval.bootstrap",
		Target: approvalID, Reason: clip(reason), Evidence: c.Evidence{ApprovalID: approvalID}, Details: map[string]string{"deviceId": out.DeviceID}})
	return out, nil
}

// PendingApprovalsLocal lists pending approvals for the host bootstrap command.
func (s *Service) PendingApprovalsLocal() []c.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []c.Approval
	for _, a := range s.st.Approvals {
		if a.Status == c.ApprovalPending {
			out = append(out, *a)
		}
	}
	return out
}

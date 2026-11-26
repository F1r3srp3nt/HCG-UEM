// Package lifecycle is the HCG UEM device lifecycle state machine.
//
// Every transition is explicit. Anything not listed here is refused. Each
// recorded transition carries the actor, reason, timestamp and
// authorization evidence. Revoked and retired devices never become valid
// again silently: the only way out is an explicitly approved recovery,
// which issues a NEW credential (old credentials stay revoked forever).
package lifecycle

import (
	"errors"
	"fmt"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

// Rule describes one permitted transition.
type Rule struct {
	From c.LifecycleState
	To   c.LifecycleState
	// Actors that may perform it.
	Actors []c.ActorKind
	// RequiresApproval: an approved Approval ID must be in the evidence.
	RequiresApproval bool
	// RequiresConfirmation: a human must explicitly confirm (irreversible effect).
	RequiresConfirmation bool
	// RequiresDecision: an authorization decision ID must be in the evidence.
	RequiresDecision bool
}

var (
	human  = []c.ActorKind{c.ActorHuman}
	system = []c.ActorKind{c.ActorSystem}
	hs     = []c.ActorKind{c.ActorHuman, c.ActorSystem}
)

// Rules is the complete transition table.
var Rules = []Rule{
	{From: c.StateUnregistered, To: c.StateEnrollmentRequested, Actors: system},
	{From: c.StateEnrollmentRequested, To: c.StatePendingVerification, Actors: system},
	{From: c.StateEnrollmentRequested, To: c.StateRevoked, Actors: hs},
	{From: c.StatePendingVerification, To: c.StatePendingApproval, Actors: system},
	{From: c.StatePendingVerification, To: c.StateEnrolled, Actors: system},
	{From: c.StatePendingVerification, To: c.StateRevoked, Actors: hs},
	{From: c.StatePendingApproval, To: c.StateEnrolled, Actors: system, RequiresApproval: true},
	{From: c.StatePendingApproval, To: c.StateRevoked, Actors: hs}, // rejected or expired enrollment

	{From: c.StateEnrolled, To: c.StateActive, Actors: system}, // first successful device proof
	{From: c.StateEnrolled, To: c.StateSuspended, Actors: hs, RequiresDecision: true},
	{From: c.StateEnrolled, To: c.StateQuarantined, Actors: hs, RequiresDecision: true},
	{From: c.StateEnrolled, To: c.StateRetired, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
	{From: c.StateEnrolled, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},

	{From: c.StateActive, To: c.StateSuspended, Actors: hs, RequiresDecision: true},
	{From: c.StateActive, To: c.StateQuarantined, Actors: hs, RequiresDecision: true},
	{From: c.StateActive, To: c.StateCredentialRotationRequired, Actors: hs},
	{From: c.StateEnrolled, To: c.StateCredentialRotationRequired, Actors: hs},
	{From: c.StateActive, To: c.StateRetired, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
	{From: c.StateActive, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},

	{From: c.StateSuspended, To: c.StateActive, Actors: human, RequiresDecision: true},
	{From: c.StateSuspended, To: c.StateQuarantined, Actors: hs, RequiresDecision: true},
	{From: c.StateSuspended, To: c.StateRetired, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
	{From: c.StateSuspended, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},

	// Leaving quarantine needs an independent approval, not just the admin who asks.
	{From: c.StateQuarantined, To: c.StateActive, Actors: human, RequiresDecision: true, RequiresApproval: true},
	{From: c.StateQuarantined, To: c.StateSuspended, Actors: human, RequiresDecision: true},
	{From: c.StateQuarantined, To: c.StateRetired, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
	{From: c.StateQuarantined, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},

	{From: c.StateCredentialRotationRequired, To: c.StateActive, Actors: system}, // after a successful rotation
	{From: c.StateCredentialRotationRequired, To: c.StateSuspended, Actors: hs, RequiresDecision: true},
	{From: c.StateCredentialRotationRequired, To: c.StateQuarantined, Actors: hs, RequiresDecision: true},
	{From: c.StateCredentialRotationRequired, To: c.StateRetired, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
	{From: c.StateCredentialRotationRequired, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},

	// Recovery / replacement: explicitly approved; a new credential must be enrolled and verified.
	{From: c.StateRevoked, To: c.StatePendingVerification, Actors: system, RequiresApproval: true},
	{From: c.StateRetired, To: c.StatePendingVerification, Actors: system, RequiresApproval: true},
	{From: c.StateSuspended, To: c.StatePendingVerification, Actors: system, RequiresApproval: true},
	{From: c.StateQuarantined, To: c.StatePendingVerification, Actors: system, RequiresApproval: true},
	{From: c.StateCredentialRotationRequired, To: c.StatePendingVerification, Actors: system, RequiresApproval: true},
	{From: c.StateRetired, To: c.StateRevoked, Actors: human, RequiresDecision: true, RequiresConfirmation: true},
}

// Find returns the rule for from→to.
func Find(from, to c.LifecycleState) (Rule, bool) {
	for _, r := range Rules {
		if r.From == from && r.To == to {
			return r, true
		}
	}
	return Rule{}, false
}

// Request is a proposed transition.
type Request struct {
	To        c.LifecycleState
	Actor     c.Actor
	Reason    string
	Evidence  c.Evidence
	Confirmed bool
	At        time.Time
}

// ErrInvalidTransition is returned for transitions not in the table.
var ErrInvalidTransition = errors.New("invalid lifecycle transition")

// Check validates a transition without applying it.
func Check(from c.LifecycleState, req Request) (Rule, error) {
	r, ok := Find(from, req.To)
	if !ok {
		return Rule{}, fmt.Errorf("%w: %s → %s", ErrInvalidTransition, from, req.To)
	}
	allowed := false
	for _, a := range r.Actors {
		if a == req.Actor.Kind {
			allowed = true
		}
	}
	switch {
	case !allowed:
		return r, fmt.Errorf("%w: %s → %s cannot be performed by a %s actor", ErrInvalidTransition, from, req.To, req.Actor.Kind)
	case req.Actor.ID == "":
		return r, errors.New("transition actor is required")
	case len(req.Reason) < 3:
		return r, errors.New("a reason is required for every lifecycle transition")
	case r.RequiresApproval && req.Evidence.ApprovalID == "":
		return r, fmt.Errorf("%s → %s requires an approved approval request", from, req.To)
	case r.RequiresDecision && req.Actor.Kind == c.ActorHuman && req.Evidence.DecisionID == "":
		return r, fmt.Errorf("%s → %s requires authorization evidence", from, req.To)
	case r.RequiresConfirmation && !req.Confirmed:
		return r, fmt.Errorf("%s → %s is irreversible without an approved recovery and must be explicitly confirmed", from, req.To)
	}
	return r, nil
}

// Apply validates and appends a transition to the history, returning the
// new state and history.
func Apply(from c.LifecycleState, history []c.Transition, req Request) (c.LifecycleState, []c.Transition, error) {
	if _, err := Check(from, req); err != nil {
		return from, history, err
	}
	t := c.Transition{From: from, To: req.To, Actor: req.Actor, Reason: req.Reason, At: req.At.UTC(), Evidence: req.Evidence}
	return req.To, append(history, t), nil
}

// CanAuthenticate reports whether a device in state s may prove its identity
// at all. Suspended/quarantined devices may still authenticate so they can
// report posture and learn their status, but policy denies all operations
// other than status/posture/rotation for them.
func CanAuthenticate(s c.LifecycleState) bool {
	switch s {
	case c.StateEnrolled, c.StateActive, c.StateSuspended, c.StateQuarantined, c.StateCredentialRotationRequired:
		return true
	}
	return false
}

// Operational reports whether a device in state s may be used for ordinary
// authorized operations.
func Operational(s c.LifecycleState) bool {
	return s == c.StateEnrolled || s == c.StateActive
}

// Terminal reports whether s can only be left through approved recovery.
func Terminal(s c.LifecycleState) bool { return s == c.StateRevoked || s == c.StateRetired }

// Package policy is the HCG UEM Policy Engine. It is a pure function: given
// the facts established by the service (verified human identity, central
// App Access result, verified device proof, live device record, posture,
// emergency restrictions), it decides one operation.
//
// Principles enforced here:
//   - Default deny: an operation with no rule is refused.
//   - Explicit deny precedence: every failed condition adds a reason; any
//     reason refuses. Nothing can override a deny — there is no founder or
//     owner bypass.
//   - Intersection: when a rule needs both a human permission and a device,
//     both must independently pass. A device permission never expands a
//     human's permissions, and a human permission never substitutes for a
//     trusted device.
//   - Classifications are listed explicitly per rule. A "higher" tier is
//     never implied to satisfy a rule written for another tier.
//   - Classification eligibility (VM, jailbreak, key assurance, posture age,
//     compliance) is re-checked at decision time.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/lifecycle"
	"github.com/f1r3srp3nt/hcg-uem/internal/posture"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

// Rule is the policy for one operation.
type Rule struct {
	Operation   string `json:"operation"`
	Product     string `json:"product,omitempty"` // product the operation belongs to (for restrictions)
	Description string `json:"description,omitempty"`

	// RequireHuman: a verified HCG Connect identity is required.
	RequireHuman bool `json:"requireHuman"`
	// RequireCentral: a central App Access feature MUST be mapped for this
	// operation and must allow. When false, a mapped feature is still checked.
	RequireCentral bool `json:"requireCentral"`
	// RequireDevice: a verified device proof is required.
	RequireDevice bool `json:"requireDevice"`
	// RequireOwnDevice: the device must be assigned to the human.
	RequireOwnDevice bool `json:"requireOwnDevice"`
	// AllowedClassifications: exact list (empty = any assignable classification).
	AllowedClassifications []string `json:"allowedClassifications,omitempty"`
	// DeviceCapability: a device permission that must be explicitly allowed.
	DeviceCapability string `json:"deviceCapability,omitempty"`
	// Environments the operation may run in (empty = any).
	Environments []c.Environment `json:"environments,omitempty"`
	// Posture requirements (provenance and freshness aware).
	Posture []posture.Requirement `json:"posture,omitempty"`
	// RequireCompliance: device compliance must be compliant.
	RequireCompliance bool `json:"requireCompliance"`
	// RequireStepUp: the HCG Connect session must carry a second factor.
	RequireStepUp bool `json:"requireStepUp"`
	// RequireApproval: a per-operation independent approval is required.
	RequireApproval bool `json:"requireApproval"`
	// OnlineCheck: every use (including introspection) re-checks central
	// authorization live, with no cache.
	OnlineCheck bool `json:"onlineCheck"`
	// AllowNonOperational: permits suspended/quarantined/rotation-required
	// devices (status, posture and rotation operations only).
	AllowNonOperational bool `json:"allowNonOperational"`
	// ContextTTL: lifetime of the issued authorization context (0 = none issued).
	ContextTTL trust.Duration `json:"contextTtl,omitempty"`
	// SingleUse: the context is consumed by its first introspection.
	SingleUse bool `json:"singleUse"`
	// ExpiredCredentialGrace lets an expired (never revoked) credential still
	// prove possession for this operation — used only for rotation.
	ExpiredCredentialGrace trust.Duration `json:"expiredCredentialGrace,omitempty"`
}

// Set is a versioned policy set.
type Set struct {
	Revision int64  `json:"revision"`
	Rules    []Rule `json:"rules"`
}

var opRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{2,120}$`)

// Validate checks the set for structural mistakes that would weaken it.
func (s Set) Validate(cat trust.Catalog) error {
	seen := map[string]bool{}
	for _, r := range s.Rules {
		if !opRe.MatchString(r.Operation) {
			return fmt.Errorf("invalid operation name %q", r.Operation)
		}
		if seen[r.Operation] {
			return fmt.Errorf("duplicate rule for %q", r.Operation)
		}
		seen[r.Operation] = true
		if r.RequireCentral && !r.RequireHuman {
			return fmt.Errorf("%s: a central permission check needs a human identity", r.Operation)
		}
		if r.RequireOwnDevice && !(r.RequireHuman && r.RequireDevice) {
			return fmt.Errorf("%s: requireOwnDevice needs both a human and a device", r.Operation)
		}
		for _, k := range r.AllowedClassifications {
			cl, ok := cat.Get(k)
			if !ok {
				return fmt.Errorf("%s: unknown classification %q", r.Operation, k)
			}
			if !cl.Assignable {
				return fmt.Errorf("%s: classification %q carries no trust and cannot be required", r.Operation, k)
			}
		}
		if (len(r.AllowedClassifications) > 0 || r.DeviceCapability != "" || len(r.Posture) > 0 || r.RequireCompliance) && !r.RequireDevice {
			return fmt.Errorf("%s: device conditions require requireDevice", r.Operation)
		}
		if r.SingleUse && r.ContextTTL == 0 {
			return fmt.Errorf("%s: singleUse needs a context", r.Operation)
		}
		if time.Duration(r.ContextTTL) > 15*time.Minute {
			return fmt.Errorf("%s: authorization contexts are limited to 15 minutes", r.Operation)
		}
	}
	return nil
}

// Get returns the rule for an operation.
func (s Set) Get(op string) (Rule, bool) {
	for _, r := range s.Rules {
		if r.Operation == op {
			return r, true
		}
	}
	return Rule{}, false
}

// Human is what the service established about the person.
type Human struct {
	Subject string
	// Organization the person is acting in (as authorized centrally); ""
	// when the caller named none.
	Organization string
	StepUp       bool
	// CentralChecked: a central App Access check ran. CentralDenied holds
	// its refusal (nil = explicitly allowed).
	CentralChecked bool
	CentralDenied  *c.Reason
	// CentralMapped: a feature is mapped for this operation.
	CentralMapped bool
}

// Device is what the service established about the device.
type Device struct {
	DeviceID       string
	ProofVerified  bool
	State          c.LifecycleState
	Classification string
	Owner          string
	Organization   string
	Groups         []string
	Credential     c.Credential
	Permissions    []c.DevicePermission
	Facts          trust.Facts
	Posture        []c.Observation
}

// Input is the complete evaluation input.
type Input struct {
	Operation         string
	Environment       c.Environment
	Now               time.Time
	Human             *Human
	Device            *Device
	ApprovalSatisfied bool
	Restrictions      []c.EmergencyRestriction
	Catalog           trust.Catalog
}

// Result is the decision.
type Result struct {
	Allowed bool
	Rule    Rule
	Reasons []c.Reason
}

// ErrNoRule is returned when no rule exists.
var ErrNoRule = errors.New("no policy rule for operation")

// Evaluate decides one operation.
func (s Set) Evaluate(in Input) Result {
	r, ok := s.Get(in.Operation)
	if !ok {
		return Result{Reasons: []c.Reason{{Layer: "policy", Code: "no_policy", Message: "no policy permits " + in.Operation + " (default deny)"}}}
	}
	var rs []c.Reason
	deny := func(layer, code, msg string) { rs = append(rs, c.Reason{Layer: layer, Code: code, Message: msg}) }

	// Emergency restrictions are evaluated first and can only deny. The
	// operations needed to inspect and lift them are exempt.
	for _, x := range in.Restrictions {
		if !x.Active(in.Now) || has(RestrictionExempt, r.Operation) {
			continue
		}
		if restrictionMatches(x, r, in) {
			deny("emergency", "emergency_restriction", "emergency restriction "+x.ID+" is in force: "+x.Reason)
		}
	}
	if len(r.Environments) > 0 && !hasEnv(r.Environments, in.Environment) {
		deny("policy", "environment_not_permitted", fmt.Sprintf("%s is not permitted in %s", r.Operation, in.Environment))
	}

	// Human layer.
	if r.RequireHuman {
		h := in.Human
		switch {
		case h == nil || h.Subject == "":
			deny("human", "human_required", "an authenticated HCG Connect identity is required")
		default:
			if r.RequireCentral && !h.CentralMapped {
				deny("human", "permission_not_configured", "no central App Access permission is mapped for "+r.Operation)
			}
			if h.CentralMapped && !h.CentralChecked {
				deny("human", "permission_unverified", "central authorization was not established")
			}
			if h.CentralDenied != nil {
				rs = append(rs, *h.CentralDenied)
			}
			if r.RequireStepUp && !h.StepUp {
				deny("step_up", "step_up_required", "this operation requires step-up authentication, which the current HCG Connect session does not carry")
			}
		}
	}

	// Device layer.
	if r.RequireDevice {
		d := in.Device
		if d == nil || !d.ProofVerified {
			deny("device", "device_proof_required", "a verified device proof is required; a device ID alone proves nothing")
		} else {
			if !lifecycle.CanAuthenticate(d.State) {
				deny("lifecycle", "device_not_trusted", fmt.Sprintf("the device is %s", d.State))
			} else if !lifecycle.Operational(d.State) && !r.AllowNonOperational {
				deny("lifecycle", "device_"+string(d.State), fmt.Sprintf("the device is %s", d.State))
			}
			if d.Credential.Status != c.CredentialActive {
				deny("credential", "credential_"+string(d.Credential.Status), "the device credential is not active")
			} else if !d.Credential.ExpiresAt.IsZero() && !in.Now.Before(d.Credential.ExpiresAt.Add(time.Duration(r.ExpiredCredentialGrace))) {
				deny("credential", "credential_expired", "the device credential has expired; rotate it")
			}
			if r.RequireOwnDevice && (in.Human == nil || d.Owner == "" || d.Owner != in.Human.Subject) {
				deny("device", "device_not_assigned", "the device is not assigned to this person")
			}
			if in.Human != nil && in.Human.Organization != "" && d.Organization != "" && d.Organization != in.Human.Organization {
				deny("device", "organization_mismatch", "the device belongs to a different organisation")
			}
			if len(r.AllowedClassifications) > 0 {
				if !has(r.AllowedClassifications, d.Classification) {
					deny("classification", "classification_not_permitted",
						fmt.Sprintf("%s requires one of %v; the device is %s", r.Operation, r.AllowedClassifications, d.Classification))
				}
			}
			if r.RequireDevice && !lifecycle.Terminal(d.State) {
				for _, u := range in.Catalog.Unmet(d.Classification, d.Facts) {
					if len(r.AllowedClassifications) > 0 || u.Code == "unknown_classification" || u.Code == "not_trusted" {
						rs = append(rs, u)
					}
				}
			}
			if r.DeviceCapability != "" {
				if ok, why := capabilityAllowed(d.Permissions, r.DeviceCapability, r.Product, in.Now); !ok {
					deny("device", "device_permission_missing", why)
				}
			}
			for _, p := range d.Permissions { // explicit device denies always apply
				if p.Effect == "deny" && live(p, in.Now) && (p.Capability == "*" || p.Capability == r.DeviceCapability || p.Capability == r.Operation) &&
					(p.Product == "" || p.Product == r.Product) {
					deny("device", "device_permission_denied", "an explicit device restriction denies "+p.Capability)
				}
			}
			rs = append(rs, posture.Unmet(d.Posture, r.Posture, in.Now)...)
			if r.RequireCompliance && d.Facts.Compliance != c.ComplianceCompliant {
				deny("posture", "not_compliant", fmt.Sprintf("the device is %s", d.Facts.Compliance))
			}
		}
	}
	if r.RequireApproval && !in.ApprovalSatisfied {
		deny("approval", "approval_required", "this operation requires an independent approval")
	}
	return Result{Allowed: len(rs) == 0, Rule: r, Reasons: rs}
}

func live(p c.DevicePermission, now time.Time) bool {
	return p.ExpiresAt == nil || now.Before(*p.ExpiresAt)
}

func capabilityAllowed(ps []c.DevicePermission, capability, product string, now time.Time) (bool, string) {
	allowed := false
	for _, p := range ps {
		if !live(p, now) || (p.Product != "" && p.Product != product) {
			continue
		}
		if p.Capability == capability || p.Capability == "*" && p.Effect == "deny" {
			if p.Effect == "deny" {
				return false, "device capability " + capability + " is explicitly denied"
			}
			allowed = true
		}
	}
	if !allowed {
		return false, "the device has no grant for capability " + capability
	}
	return true, ""
}

func restrictionMatches(x c.EmergencyRestriction, r Rule, in Input) bool {
	switch x.Scope {
	case c.ScopeAll:
		return true
	case c.ScopeProduct:
		return r.Product != "" && x.Target == r.Product
	case c.ScopeOperation:
		return x.Target == r.Operation || (strings.HasSuffix(x.Target, ".*") && strings.HasPrefix(r.Operation, strings.TrimSuffix(x.Target, "*")))
	case c.ScopeClassification:
		return in.Device != nil && in.Device.Classification == x.Target
	case c.ScopeDevice:
		return in.Device != nil && in.Device.DeviceID == x.Target
	case c.ScopeGroup:
		return in.Device != nil && has(in.Device.Groups, x.Target)
	case c.ScopeOrganization:
		return (in.Human != nil && in.Human.Organization == x.Target) || (in.Device != nil && in.Device.Organization == x.Target)
	}
	return true // unknown scope: fail closed
}

func has(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func hasEnv(l []c.Environment, v c.Environment) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

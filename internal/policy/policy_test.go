package policy

import (
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

const founder = "00000000-0000-4000-8000-00000000f00d"

// governance is an example product rule from the brief: critical governance
// operations in HCG ERP require an approved Sovereign Device.
func governance(stepUp bool) Rule {
	return Rule{Operation: "example.erp.governance.critical", Product: "hcg-erp", RequireHuman: true, RequireCentral: true,
		RequireDevice: true, RequireOwnDevice: true, AllowedClassifications: []string{"sovereign"}, OnlineCheck: true,
		RequireStepUp: stepUp, ContextTTL: trust.Duration(time.Minute), SingleUse: true}
}

func sovereignDevice(now time.Time) *Device {
	fresh := now.Add(-time.Hour)
	return &Device{DeviceID: "hcgd_x", ProofVerified: true, State: c.StateActive, Classification: "sovereign", Owner: founder,
		Credential: c.Credential{Status: c.CredentialActive, ExpiresAt: now.Add(time.Hour), Assurance: c.AssuranceHardwareAdminConfirmed},
		Facts: trust.Facts{Category: c.CategoryComputer, Environment: c.EnvProduction, KeyAssurance: c.AssuranceHardwareAdminConfirmed,
			PostureAt: &fresh, Compliance: c.ComplianceCompliant, Now: now}}
}

func TestFounderScenario(t *testing.T) {
	now := time.Now()
	set := Set{Revision: 1, Rules: []Rule{governance(false)}}
	cat := trust.DefaultCatalog()
	if err := set.Validate(cat); err != nil {
		t.Fatal(err)
	}
	human := &Human{Subject: founder, CentralMapped: true, CentralChecked: true}
	base := Input{Operation: "example.erp.governance.critical", Environment: c.EnvProduction, Now: now, Human: human, Catalog: cat}

	// Founder on an unregistered computer: no device proof → denied.
	if r := set.Evaluate(base); r.Allowed {
		t.Fatal("critical operation allowed from unregistered device")
	}
	// Founder on a registered Sovereign Device with permission → eligible.
	in := base
	in.Device = sovereignDevice(now)
	if r := set.Evaluate(in); !r.Allowed {
		t.Fatalf("sovereign device refused: %v", r.Reasons)
	}
	// Same device, but the central human permission is denied → denied. No founder bypass.
	in.Human = &Human{Subject: founder, CentralMapped: true, CentralChecked: true, CentralDenied: &c.Reason{Layer: "human", Code: "permission_denied"}}
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("device trust bypassed missing human permission")
	}
	// Step-up required but HCG Connect issues no aal → denied.
	set2 := Set{Rules: []Rule{governance(true)}}
	in.Human = human
	if r := set2.Evaluate(in); r.Allowed || r.Reasons[0].Code != "step_up_required" {
		t.Fatalf("step-up not enforced: %v", r.Reasons)
	}
	// Administrative device (higher-risk but different classification) is not implied.
	adm := sovereignDevice(now)
	adm.Classification = "administrative"
	in.Device = adm
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("classification implied")
	}
	// Someone else's sovereign device: denied.
	other := sovereignDevice(now)
	other.Owner = "someone-else"
	in.Device = other
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("device not owned by the human was accepted")
	}
}

func TestExplicitDenyPrecedence(t *testing.T) {
	now := time.Now()
	set := Set{Rules: []Rule{governance(false)}}
	in := Input{Operation: "example.erp.governance.critical", Environment: c.EnvProduction, Now: now, Catalog: trust.DefaultCatalog(),
		Human: &Human{Subject: founder, CentralMapped: true, CentralChecked: true}, Device: sovereignDevice(now)}
	// Emergency restriction on the product.
	in.Restrictions = []c.EmergencyRestriction{{ID: "rst_1", Scope: c.ScopeProduct, Target: "hcg-erp", Reason: "incident", ActivatedAt: now}}
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("emergency restriction ignored")
	}
	in.Restrictions = nil
	// Explicit device deny.
	in.Device.Permissions = []c.DevicePermission{{Capability: "*", Effect: "deny"}}
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("explicit device deny ignored")
	}
	in.Device.Permissions = nil
	// Lifecycle: suspended / quarantined / revoked.
	for _, s := range []c.LifecycleState{c.StateSuspended, c.StateQuarantined, c.StateRevoked, c.StateRetired, c.StatePendingApproval} {
		in.Device.State = s
		if r := set.Evaluate(in); r.Allowed {
			t.Fatalf("%s device allowed", s)
		}
	}
	in.Device.State = c.StateActive
	// Revoked/expired credentials.
	in.Device.Credential.Status = c.CredentialRevoked
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("revoked credential allowed")
	}
	in.Device.Credential.Status = c.CredentialActive
	in.Device.Credential.ExpiresAt = now.Add(-time.Second)
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("expired credential allowed")
	}
	in.Device = sovereignDevice(now)
	// A VM classified sovereign by mistake is still ineligible at decision time.
	in.Device.Facts.Virtual = true
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("virtual machine qualified for sovereign operation")
	}
	// Unknown operation → default deny.
	in.Operation = "nope"
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("default deny")
	}
}

func TestDevicePermissionsNeverExpandHuman(t *testing.T) {
	now := time.Now()
	rule := Rule{Operation: "example.infra.manage", Product: "hcg.server", RequireHuman: true, RequireCentral: true,
		RequireDevice: true, RequireOwnDevice: true, DeviceCapability: "infrastructure.manage"}
	set := Set{Rules: []Rule{rule}}
	d := sovereignDevice(now)
	d.Permissions = []c.DevicePermission{{Capability: "infrastructure.manage", Effect: "allow"}}
	in := Input{Operation: rule.Operation, Now: now, Catalog: trust.DefaultCatalog(), Device: d,
		Human: &Human{Subject: founder, CentralMapped: false}}
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("device permission granted access without a human permission")
	}
	in.Human = &Human{Subject: founder, CentralMapped: true, CentralChecked: true}
	if r := set.Evaluate(in); !r.Allowed {
		t.Fatalf("%v", r.Reasons)
	}
	d.Permissions = nil
	if r := set.Evaluate(in); r.Allowed {
		t.Fatal("missing device capability allowed")
	}
}

func TestDefaultSetValid(t *testing.T) {
	if err := DefaultSet().Validate(trust.DefaultCatalog()); err != nil {
		t.Fatal(err)
	}
	bad := Set{Rules: []Rule{{Operation: "x.y.z", AllowedClassifications: []string{"unregistered"}, RequireDevice: true}}}
	if bad.Validate(trust.DefaultCatalog()) == nil {
		t.Fatal("rule requiring the unregistered classification accepted")
	}
}

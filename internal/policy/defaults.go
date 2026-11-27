package policy

import (
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

// HCG UEM operation names. These are HCG UEM policy operations, NOT central
// App Access permission identifiers. Each is mapped to a central feature
// in configuration (features map); none is mapped by default, so every
// operation with RequireCentral is refused until the founder registers the
// HCG UEM features centrally (docs/proposals/registry-proposal.sql).
const (
	OpAuthenticate     = "uem.device.authenticate"
	OpDeviceStatus     = "uem.device.status"
	OpPostureReport    = "uem.posture.report"
	OpCredentialRotate = "uem.credential.rotate"
	OpEnrollSelf       = "uem.enroll.self"
	// OpDeviceStatusRead: the signed-in owner reads the read-only device
	// status document of one of their own devices (e.g. from HCG Nexus).
	OpDeviceStatusRead = "uem.device.status.read"

	OpAdminRead           = "uem.admin.devices.read"
	OpAdminEnrollment     = "uem.admin.enrollment.manage"
	OpAdminApprovals      = "uem.admin.approvals.decide"
	OpAdminLifecycle      = "uem.admin.devices.lifecycle"
	OpAdminAssign         = "uem.admin.devices.assign"
	OpAdminClassification = "uem.admin.classification.propose"
	OpAdminPermissions    = "uem.admin.permissions.manage"
	OpAdminCredentials    = "uem.admin.credentials.manage"
	OpAdminPostureConfirm = "uem.admin.posture.confirm"
	OpAdminPolicy         = "uem.admin.policy.manage"
	OpAdminEmergencyOn    = "uem.admin.emergency.activate"
	OpAdminEmergencyOff   = "uem.admin.emergency.lift"
	OpAdminAudit          = "uem.admin.audit.read"
	OpAdminRecovery       = "uem.admin.recovery.manage"
)

// AdminOperations lists every administrative operation.
var AdminOperations = []string{OpAdminRead, OpAdminEnrollment, OpAdminApprovals, OpAdminLifecycle, OpAdminAssign,
	OpAdminClassification, OpAdminPermissions, OpAdminCredentials, OpAdminPostureConfirm, OpAdminPolicy,
	OpAdminEmergencyOn, OpAdminEmergencyOff, OpAdminAudit, OpAdminRecovery}

const product = c.ProductID

// AdminDeviceClassifications are the classifications whose devices may
// perform administrative mutations in the default policy set.
var AdminDeviceClassifications = []string{"administrative", "sovereign"}

// RestrictionExempt lists operations emergency restrictions never block,
// so that a restriction can always be inspected and lifted (lifting still
// needs central permission and an administrative device proof).
// Read-only status operations are exempt as well, so that a restricted
// device's status (which shows the restriction) stays visible.
var RestrictionExempt = []string{OpAdminRead, OpAdminAudit, OpAdminEmergencyOn, OpAdminEmergencyOff, OpDeviceStatus, OpDeviceStatusRead}

// DefaultSet is the initial HCG UEM policy set.
//
// Administrative reads and emergency ACTIVATION need only a centrally
// authorized human (lock-down must be fast and can only remove access).
// Every administrative mutation that can expand or restore access also
// needs a verified proof from a device assigned to the administrator, an
// authoritative online central check, and a single-use 2-minute context.
func DefaultSet() Set {
	ttl := func(d time.Duration) trust.Duration { return trust.Duration(d) }
	adminRead := func(op, desc string) Rule {
		return Rule{Operation: op, Product: product, Description: desc, RequireHuman: true, RequireCentral: true, OnlineCheck: true}
	}
	// Administrative mutations need a device whose classification itself
	// required independent approval: a stolen HCG Connect token alone (which
	// can self-enroll a "personal" device) is never enough.
	adminMut := func(op, desc string) Rule {
		return Rule{Operation: op, Product: product, Description: desc, RequireHuman: true, RequireCentral: true,
			RequireDevice: true, RequireOwnDevice: true, AllowedClassifications: AdminDeviceClassifications,
			OnlineCheck: true, ContextTTL: ttl(2 * time.Minute), SingleUse: true}
	}
	return Set{Revision: 1, Rules: []Rule{
		{Operation: OpAuthenticate, Product: product, Description: "Prove device identity for the signed-in person",
			RequireHuman: true, RequireDevice: true, RequireOwnDevice: true, ContextTTL: ttl(5 * time.Minute)},
		{Operation: OpDeviceStatus, Product: product, Description: "Read own device status",
			RequireHuman: true, RequireDevice: true, RequireOwnDevice: true, AllowNonOperational: true},
		{Operation: OpDeviceStatusRead, Product: product, Description: "Read the status document of one's own device (read-only; grants nothing)",
			RequireHuman: true},
		{Operation: OpPostureReport, Product: product, Description: "Submit a posture report (self-reported evidence)",
			RequireDevice: true, AllowNonOperational: true},
		{Operation: OpCredentialRotate, Product: product, Description: "Rotate the device credential (proof with current key)",
			RequireDevice: true, AllowNonOperational: true, ExpiredCredentialGrace: ttl(30 * 24 * time.Hour)},
		{Operation: OpEnrollSelf, Product: product, Description: "Request enrollment of a device as the signed-in person",
			RequireHuman: true},

		adminRead(OpAdminRead, "Review registered devices, enrollment requests, posture and sessions"),
		adminRead(OpAdminAudit, "Read the Audit Vault"),
		adminRead(OpAdminEmergencyOn, "Activate an emergency restriction (can only remove access)"),
		adminMut(OpAdminEnrollment, "Create and revoke enrollment codes"),
		adminMut(OpAdminApprovals, "Approve or reject pending approvals (never one's own request)"),
		adminMut(OpAdminLifecycle, "Suspend, quarantine, reactivate, retire or revoke devices"),
		adminMut(OpAdminAssign, "Assign owners, organisations and groups"),
		adminMut(OpAdminClassification, "Propose trust classification changes"),
		adminMut(OpAdminPermissions, "Grant or restrict device-specific permissions"),
		adminMut(OpAdminCredentials, "Revoke credentials and require rotation"),
		adminMut(OpAdminPostureConfirm, "Record administrator-confirmed posture"),
		adminMut(OpAdminPolicy, "Propose trust catalog and policy changes"),
		adminMut(OpAdminEmergencyOff, "Lift an emergency restriction"),
		adminMut(OpAdminRecovery, "Initiate an approved device recovery or replacement"),
	}}
}

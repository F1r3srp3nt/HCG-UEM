// Package contracts defines the HCG UEM v1 wire contracts: the JSON shapes
// exchanged between the HCG UEM Service, endpoint clients, relying HCG
// products and the administrative console.
//
// Contract identifiers are versioned strings (hcg.uem.*/1), following the
// convention HCG Server uses for hcg.devicelink/1 and hcg.diagnostic-report/1.
// A breaking change gets a new identifier; it never silently changes meaning.
package contracts

import "time"

// Version is the HCG UEM development version.
const Version = "0.1.0-dev"

// Versioned contract identifiers.
const (
	// ProofContext is the first line of every device proof canonical string.
	ProofContext = "hcg.uem.proof/1"
	// PostureSchema identifies a posture report.
	PostureSchema = "hcg.uem.posture/1"
	// EnrollmentCodePrefix prefixes every one-time enrollment code.
	EnrollmentCodePrefix = "hcgu1-"
	// AuditSchema identifies an exported audit record.
	AuditSchema = "hcg.uem.audit/1"
	// ProductID is the PROPOSED central product identifier for HCG UEM.
	// It is NOT registered in App Access (app_applications) yet; see
	// docs/proposals/registry-proposal.sql. Nothing may treat it as granted.
	ProductID = "hcg.uem"
)

// Environment binds enrollment codes, challenges, contexts and policies to
// one deployment environment. A proof made for one environment is refused
// in another.
type Environment string

const (
	EnvDevelopment Environment = "development"
	EnvStaging     Environment = "staging"
	EnvProduction  Environment = "production"
)

// Valid reports whether e is a known environment.
func (e Environment) Valid() bool {
	return e == EnvDevelopment || e == EnvStaging || e == EnvProduction
}

// LifecycleState is the administrative lifecycle of a device record. It is
// deliberately separate from connectivity: an offline device is not
// revoked, and an online device is not trusted.
type LifecycleState string

const (
	StateUnregistered               LifecycleState = "unregistered"
	StateEnrollmentRequested        LifecycleState = "enrollment_requested"
	StatePendingVerification        LifecycleState = "pending_verification"
	StatePendingApproval            LifecycleState = "pending_approval"
	StateEnrolled                   LifecycleState = "enrolled"
	StateActive                     LifecycleState = "active"
	StateSuspended                  LifecycleState = "suspended"
	StateQuarantined                LifecycleState = "quarantined"
	StateCredentialRotationRequired LifecycleState = "credential_rotation_required"
	StateRetired                    LifecycleState = "retired"
	StateRevoked                    LifecycleState = "revoked"
)

// Connectivity is live reachability only. It never affects authorization.
type Connectivity string

const (
	ConnectivityNeverSeen Connectivity = "never_seen"
	ConnectivityOnline    Connectivity = "online"
	ConnectivityOffline   Connectivity = "offline"
)

// DeviceCategory describes what kind of machine a device is.
type DeviceCategory string

const (
	CategoryComputer       DeviceCategory = "computer"
	CategoryMobile         DeviceCategory = "mobile"
	CategoryTablet         DeviceCategory = "tablet"
	CategoryServer         DeviceCategory = "server"
	CategoryVirtualMachine DeviceCategory = "virtual_machine"
	CategoryEmbedded       DeviceCategory = "embedded"
	CategoryMicrocontrol   DeviceCategory = "microcontroller"
	CategoryIoT            DeviceCategory = "iot"
	CategoryRobotics       DeviceCategory = "robotics"
	CategoryIndustrial     DeviceCategory = "industrial"
	CategoryHCGHardware    DeviceCategory = "hcg_hardware"
	CategoryOther          DeviceCategory = "other"
)

// KnownCategories lists every accepted category.
var KnownCategories = []DeviceCategory{CategoryComputer, CategoryMobile, CategoryTablet, CategoryServer,
	CategoryVirtualMachine, CategoryEmbedded, CategoryMicrocontrol, CategoryIoT, CategoryRobotics,
	CategoryIndustrial, CategoryHCGHardware, CategoryOther}

// EnrollmentMethod records how a device was enrolled.
type EnrollmentMethod string

const (
	EnrollManualAdmin   EnrollmentMethod = "manual_admin"
	EnrollHCGConnect    EnrollmentMethod = "hcg_connect"
	EnrollOneTimeCode   EnrollmentMethod = "one_time_code"
	EnrollQRCode        EnrollmentMethod = "qr_code"
	EnrollNativeClient  EnrollmentMethod = "native_client"
	EnrollCertificate   EnrollmentMethod = "certificate"
	EnrollServer        EnrollmentMethod = "server"
	EnrollVirtualMach   EnrollmentMethod = "virtual_machine"
	EnrollEmbeddedFutur EnrollmentMethod = "embedded_provisioning"
)

// KeyProtection is what the device CLAIMS about where its private key lives.
// A claim is not evidence: see KeyAssurance for what HCG UEM has verified.
type KeyProtection string

const (
	KeyProtectionHardware KeyProtection = "hardware" // e.g. Secure Enclave, TPM, StrongBox, secure element
	KeyProtectionSoftware KeyProtection = "software"
	KeyProtectionUnknown  KeyProtection = "unknown"
)

// KeyAssurance is what HCG UEM is prepared to believe about a credential's
// key protection, from weakest to strongest. It is a measurement used for
// eligibility checks, never a permission.
type KeyAssurance string

const (
	// AssuranceSoftware: the key is (or may be) exportable software key material.
	AssuranceSoftware KeyAssurance = "software"
	// AssuranceHardwareClaimed: the device claims a hardware key; unverified.
	AssuranceHardwareClaimed KeyAssurance = "hardware_claimed"
	// AssuranceHardwareAdminConfirmed: an authorized administrator confirmed
	// the hardware-backed enrollment in person. Not cryptographic evidence.
	AssuranceHardwareAdminConfirmed KeyAssurance = "hardware_admin_confirmed"
	// AssuranceHardwareAttested: a supported attestation provider verified
	// the key is hardware-bound. No provider is implemented in 0.1.0-dev.
	AssuranceHardwareAttested KeyAssurance = "hardware_attested"
)

// AssuranceRank orders assurance levels. Unknown values rank lowest.
func AssuranceRank(a KeyAssurance) int {
	switch a {
	case AssuranceSoftware:
		return 1
	case AssuranceHardwareClaimed:
		return 2
	case AssuranceHardwareAdminConfirmed:
		return 3
	case AssuranceHardwareAttested:
		return 4
	}
	return 0
}

// AttestationStatus distinguishes verified attestation from claims.
type AttestationStatus string

const (
	AttestationNone        AttestationStatus = "none"
	AttestationUnverified  AttestationStatus = "unverified_claim"
	AttestationVerified    AttestationStatus = "verified"
	AttestationUnsupported AttestationStatus = "unsupported"
	AttestationExpired     AttestationStatus = "expired"
	AttestationFailed      AttestationStatus = "failed"
)

// CredentialStatus is the status of one device credential.
type CredentialStatus string

const (
	CredentialPending CredentialStatus = "pending" // proposed, not yet approved
	CredentialActive  CredentialStatus = "active"
	CredentialRetired CredentialStatus = "retired" // replaced by rotation; never valid again
	CredentialRevoked CredentialStatus = "revoked" // never valid again
	CredentialExpired CredentialStatus = "expired"
)

// Credential is a device credential reference. The server stores ONLY the
// public key; the private key never leaves the device's security boundary.
type Credential struct {
	ID                string            `json:"id"`
	Algorithm         string            `json:"algorithm"`
	PublicKey         string            `json:"publicKey"` // base64 DER SubjectPublicKeyInfo
	Fingerprint       string            `json:"fingerprint"`
	ClaimedProtection KeyProtection     `json:"claimedProtection"`
	Assurance         KeyAssurance      `json:"assurance"`
	Attestation       AttestationStatus `json:"attestation"`
	AttestationRef    string            `json:"attestationRef,omitempty"`
	Status            CredentialStatus  `json:"status"`
	CreatedAt         time.Time         `json:"createdAt"`
	ExpiresAt         time.Time         `json:"expiresAt"`
	LastUsedAt        *time.Time        `json:"lastUsedAt,omitempty"`
	ReplacedBy        string            `json:"replacedBy,omitempty"`
	EndedAt           *time.Time        `json:"endedAt,omitempty"`
	EndedReason       string            `json:"endedReason,omitempty"`
}

// ActorKind identifies who caused an event.
type ActorKind string

const (
	ActorHuman  ActorKind = "human"
	ActorDevice ActorKind = "device"
	ActorSystem ActorKind = "system"
)

// Actor is who performed an action.
type Actor struct {
	Kind    ActorKind `json:"kind"`
	ID      string    `json:"id"` // HCG Connect subject, HCG Device ID or "hcg.uem"
	Display string    `json:"display,omitempty"`
}

// Evidence links an action to the authorization that permitted it.
type Evidence struct {
	DecisionID     string `json:"decisionId,omitempty"`
	ApprovalID     string `json:"approvalId,omitempty"`
	ContextID      string `json:"contextId,omitempty"`
	ChallengeID    string `json:"challengeId,omitempty"`
	PolicyRevision int64  `json:"policyRevision,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Transition is one recorded lifecycle change.
type Transition struct {
	From     LifecycleState `json:"from"`
	To       LifecycleState `json:"to"`
	Actor    Actor          `json:"actor"`
	Reason   string         `json:"reason"`
	At       time.Time      `json:"at"`
	Evidence Evidence       `json:"evidence"`
}

// Provenance says how a piece of posture information was obtained.
type Provenance string

const (
	ProvenanceSelfReported  Provenance = "self_reported"
	ProvenanceObserved      Provenance = "independently_observed"
	ProvenanceAttested      Provenance = "attested"
	ProvenanceAdminConfirmd Provenance = "admin_confirmed"
	ProvenanceUnknown       Provenance = "unknown"
)

// ObservationStatus is the outcome of one posture check. The vocabulary
// maps to HCG Sentinel's Pass / Warning / Needs attention / Information /
// Not readable outcomes.
type ObservationStatus string

const (
	ObsPass    ObservationStatus = "pass"
	ObsWarning ObservationStatus = "warning"
	ObsFail    ObservationStatus = "fail"
	ObsInfo    ObservationStatus = "info"
	ObsUnknown ObservationStatus = "unknown"
)

// Observation is one posture fact.
type Observation struct {
	Key        string            `json:"key"` // e.g. "os.version", "disk.encryption", "jailbreak.indicators"
	Value      string            `json:"value,omitempty"`
	Status     ObservationStatus `json:"status"`
	Source     Provenance        `json:"source"`
	Observer   string            `json:"observer,omitempty"` // product that observed, e.g. "hcg.uem.client.macos", "hcg.sentinel"
	ObservedAt time.Time         `json:"observedAt"`
	Detail     string            `json:"detail,omitempty"`
}

// PostureReport is a versioned posture submission (hcg.uem.posture/1).
type PostureReport struct {
	Schema       string        `json:"schema"`
	DeviceID     string        `json:"deviceId"`
	CollectedAt  time.Time     `json:"collectedAt"`
	Collector    Collector     `json:"collector"`
	Observations []Observation `json:"observations"`
}

// Collector identifies the software that produced a posture report.
type Collector struct {
	Product  string `json:"product"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
}

// ComplianceStatus is the computed compliance state of a device.
type ComplianceStatus string

const (
	ComplianceUnknown      ComplianceStatus = "unknown"
	ComplianceCompliant    ComplianceStatus = "compliant"
	ComplianceNonCompliant ComplianceStatus = "noncompliant"
	ComplianceStale        ComplianceStatus = "stale"
)

// DevicePermission is a device-specific capability grant or restriction.
// A device permission never expands what the human may do: decisions
// always require the intersection of human and device permissions.
type DevicePermission struct {
	Capability string     `json:"capability"` // e.g. "infrastructure.manage" (proposed category, see docs)
	Product    string     `json:"product,omitempty"`
	Effect     string     `json:"effect"` // "allow" or "deny"; deny always wins
	GrantedBy  string     `json:"grantedBy"`
	GrantedAt  time.Time  `json:"grantedAt"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// Device is the full device profile held by the HCG UEM Device Registry.
type Device struct {
	DeviceID         string         `json:"deviceId"` // immutable public identifier, NOT a secret
	DisplayName      string         `json:"displayName"`
	Classification   string         `json:"classification"` // trust classification key
	Category         DeviceCategory `json:"category"`
	Manufacturer     string         `json:"manufacturer,omitempty"`
	Model            string         `json:"model,omitempty"`
	HardwareRevision string         `json:"hardwareRevision,omitempty"`
	OS               string         `json:"os,omitempty"`
	OSVersion        string         `json:"osVersion,omitempty"`
	Architecture     string         `json:"architecture,omitempty"`
	Platform         string         `json:"platform,omitempty"` // platform capability registry key
	Virtual          bool           `json:"virtual"`
	Jailbroken       bool           `json:"jailbroken"` // declared or observed; never trusted for production admin
	Experimental     bool           `json:"experimental"`
	Owner            string         `json:"owner,omitempty"` // HCG Connect subject
	// PreviousOwners lists every earlier owner. Past owners are treated like
	// the current owner for separation of duties (approvals, confirmations).
	PreviousOwners []string `json:"previousOwners,omitempty"`
	// QuarantineHold is set when the device enters quarantine and cleared
	// only by an approved reactivation or recovery: no path back to active
	// (e.g. via suspended) skips the independent approval.
	QuarantineHold   bool               `json:"quarantineHold"`
	Organization     string             `json:"organization,omitempty"`
	Groups           []string           `json:"groups,omitempty"`
	Environment      Environment        `json:"environment"`
	EnrollmentMethod EnrollmentMethod   `json:"enrollmentMethod"`
	EnrolledAt       *time.Time         `json:"enrolledAt,omitempty"`
	CreatedAt        time.Time          `json:"createdAt"`
	State            LifecycleState     `json:"state"`
	History          []Transition       `json:"history"`
	Credentials      []Credential       `json:"credentials"`
	Posture          []Observation      `json:"posture,omitempty"`
	LastPostureAt    *time.Time         `json:"lastPostureAt,omitempty"`
	Compliance       ComplianceStatus   `json:"compliance"`
	AuthorizedProds  []string           `json:"authorizedProducts,omitempty"` // eligibility metadata; never a grant
	Permissions      []DevicePermission `json:"permissions,omitempty"`
	LastAuthAt       *time.Time         `json:"lastAuthenticatedAt,omitempty"`
	LastSeenAt       *time.Time         `json:"lastSeenAt,omitempty"`
	Supporting       map[string]string  `json:"supportingMetadata,omitempty"` // serials, MACs etc: metadata only, never proof
	Revision         int64              `json:"revision"`
}

// ReasonCode explains part of an authorization decision.
type Reason struct {
	Layer   string `json:"layer"` // human | device | lifecycle | credential | classification | posture | policy | emergency | approval | step_up
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Decision is the result of a central authorization evaluation.
type Decision struct {
	ID             string     `json:"id"`
	Allowed        bool       `json:"allowed"`
	Operation      string     `json:"operation"`
	Reasons        []Reason   `json:"reasons,omitempty"`
	PolicyRevision int64      `json:"policyRevision"`
	ContextID      string     `json:"contextId,omitempty"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	EvaluatedAt    time.Time  `json:"evaluatedAt"`
}

// Challenge is a short-lived, single-use device authentication challenge.
type Challenge struct {
	ID          string      `json:"challengeId"`
	Nonce       string      `json:"nonce"`
	DeviceID    string      `json:"deviceId"`
	Audience    string      `json:"audience"`
	Operation   string      `json:"operation"`
	Environment Environment `json:"environment"`
	IssuedAt    time.Time   `json:"issuedAt"`
	ExpiresAt   time.Time   `json:"expiresAt"`
}

// ChallengeRequest asks for a device authentication challenge.
type ChallengeRequest struct {
	DeviceID    string      `json:"deviceId"`
	Audience    string      `json:"audience"`
	Operation   string      `json:"operation"`
	Environment Environment `json:"environment"`
}

// ProofSubmission answers a challenge.
type ProofSubmission struct {
	ChallengeID  string `json:"challengeId"`
	CredentialID string `json:"credentialId"`
	BodySHA256   string `json:"bodySha256,omitempty"` // hex; empty means sha256 of empty body
	Signature    string `json:"signature"`            // base64url DER ECDSA P-256/SHA-256
}

// IntrospectRequest asks whether an authorization context is still valid.
type IntrospectRequest struct {
	ContextID string `json:"contextId"`
	Operation string `json:"operation"`
	Consume   bool   `json:"consume,omitempty"`
}

// EnrollmentCodeRequest creates a one-time enrollment code (admin).
type EnrollmentCodeRequest struct {
	Purpose                string           `json:"purpose"` // "enroll" or "recover"
	Environment            Environment      `json:"environment"`
	Organization           string           `json:"organization,omitempty"`
	IntendedUser           string           `json:"intendedUser,omitempty"`     // HCG Connect subject
	IntendedDeviceID       string           `json:"intendedDeviceId,omitempty"` // for recovery/replacement
	Category               DeviceCategory   `json:"category"`
	RequestedClass         string           `json:"requestedClassification"`
	Method                 EnrollmentMethod `json:"method"`
	TTLSeconds             int              `json:"ttlSeconds,omitempty"`
	AllowWithoutHumanToken bool             `json:"allowWithoutHumanToken,omitempty"` // servers/VMs/embedded only
}

// EnrollmentCode is returned ONCE at creation; only its hash is stored.
type EnrollmentCode struct {
	ID        string    `json:"id"`
	Code      string    `json:"code,omitempty"`
	QRPayload string    `json:"qrPayload,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// EnrollmentChallengeRequest starts an enrollment (proof of possession).
type EnrollmentChallengeRequest struct {
	Environment Environment `json:"environment"`
	PublicKey   string      `json:"publicKey"`
}

// EnrollmentRequest is submitted by a device to enroll.
type EnrollmentRequest struct {
	ChallengeID       string           `json:"challengeId"`
	Code              string           `json:"code,omitempty"`
	Method            EnrollmentMethod `json:"method"`
	Environment       Environment      `json:"environment"`
	PublicKey         string           `json:"publicKey"`
	ClaimedProtection KeyProtection    `json:"claimedProtection"`
	AttestationFormat string           `json:"attestationFormat,omitempty"`
	Attestation       string           `json:"attestation,omitempty"`
	RequestedClass    string           `json:"requestedClassification,omitempty"`
	Organization      string           `json:"organization,omitempty"`
	Profile           DeviceDescriptor `json:"profile"`
	Signature         string           `json:"signature"`
}

// DeviceDescriptor is the self-described device metadata (unverified).
type DeviceDescriptor struct {
	DisplayName      string            `json:"displayName"`
	Category         DeviceCategory    `json:"category"`
	Platform         string            `json:"platform"`
	Manufacturer     string            `json:"manufacturer,omitempty"`
	Model            string            `json:"model,omitempty"`
	HardwareRevision string            `json:"hardwareRevision,omitempty"`
	OS               string            `json:"os,omitempty"`
	OSVersion        string            `json:"osVersion,omitempty"`
	Architecture     string            `json:"architecture,omitempty"`
	Virtual          bool              `json:"virtual,omitempty"`
	Supporting       map[string]string `json:"supportingMetadata,omitempty"`
}

// EnrollmentResult is returned after an enrollment request.
type EnrollmentResult struct {
	RequestID    string         `json:"requestId"`
	DeviceID     string         `json:"deviceId"`
	CredentialID string         `json:"credentialId"`
	State        LifecycleState `json:"state"`
	ApprovalID   string         `json:"approvalId,omitempty"`
	Fingerprint  string         `json:"fingerprint"`
}

// ApprovalKind is the kind of change awaiting independent approval.
type ApprovalKind string

const (
	ApprovalEnrollment     ApprovalKind = "enrollment"
	ApprovalClassification ApprovalKind = "classification_change"
	ApprovalRecovery       ApprovalKind = "recovery"
	ApprovalReactivation   ApprovalKind = "reactivation"
	ApprovalCatalogChange  ApprovalKind = "trust_catalog_change"
	ApprovalPolicyChange   ApprovalKind = "policy_change"
)

// ApprovalStatus is the status of an approval request.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalRejected ApprovalStatus = "rejected"
	ApprovalExpired  ApprovalStatus = "expired"
	ApprovalApplied  ApprovalStatus = "applied"
)

// ApprovalVote is one approver's decision.
type ApprovalVote struct {
	By        string    `json:"by"`
	Decision  string    `json:"decision"` // approve | reject
	Note      string    `json:"note,omitempty"`
	At        time.Time `json:"at"`
	ContextID string    `json:"contextId,omitempty"`
}

// Approval is a change that requires independent human approval. The
// requester can never approve their own request.
type Approval struct {
	ID          string            `json:"id"`
	Kind        ApprovalKind      `json:"kind"`
	DeviceID    string            `json:"deviceId,omitempty"`
	Summary     string            `json:"summary"`
	Payload     map[string]string `json:"payload,omitempty"`
	RequestedBy Actor             `json:"requestedBy"`
	RequestedAt time.Time         `json:"requestedAt"`
	Required    int               `json:"requiredApprovals"`
	Votes       []ApprovalVote    `json:"votes,omitempty"`
	Status      ApprovalStatus    `json:"status"`
	ExpiresAt   time.Time         `json:"expiresAt"`
}

// RestrictionScope is what an emergency restriction applies to.
type RestrictionScope string

const (
	ScopeAll            RestrictionScope = "all"
	ScopeProduct        RestrictionScope = "product"
	ScopeOperation      RestrictionScope = "operation"
	ScopeClassification RestrictionScope = "classification"
	ScopeDevice         RestrictionScope = "device"
	ScopeGroup          RestrictionScope = "group"
	ScopeOrganization   RestrictionScope = "organization"
)

// EmergencyRestriction denies matching operations until lifted or expired.
// Restrictions can only remove access; they never grant it.
type EmergencyRestriction struct {
	ID          string           `json:"id"`
	Scope       RestrictionScope `json:"scope"`
	Target      string           `json:"target,omitempty"`
	Reason      string           `json:"reason"`
	ActivatedBy string           `json:"activatedBy"`
	ActivatedAt time.Time        `json:"activatedAt"`
	ExpiresAt   *time.Time       `json:"expiresAt,omitempty"`
	LiftedBy    string           `json:"liftedBy,omitempty"`
	LiftedAt    *time.Time       `json:"liftedAt,omitempty"`
}

// Active reports whether the restriction is in force at t.
func (r EmergencyRestriction) Active(t time.Time) bool {
	if r.LiftedAt != nil {
		return false
	}
	return r.ExpiresAt == nil || t.Before(*r.ExpiresAt)
}

// Error is the JSON error body for every non-2xx response.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorBody wraps Error.
type ErrorBody struct {
	Error Error `json:"error"`
}

// DeviceStatusSchema identifies the read-only device-status document
// (hcg.uem.device-status/1). HCG Nexus proposed a contract under this name
// (HCG-Nexus docs/HCG-UEM.md); this is HCG UEM's DRAFT definition, which
// supersedes that proposal's shape. See docs/integrations/DEVICE-STATUS.md.
const DeviceStatusSchema = "hcg.uem.device-status/1"

// DeviceStatusContractStatus marks the document as not approved for production.
const DeviceStatusContractStatus = "draft-not-for-production"

// DeviceStatusDocument is a read-only statement of what HCG UEM currently
// records about one device. It is evidence for display only: a consumer
// (e.g. HCG Nexus) must never derive trust or authorization from it, must
// treat it as unknown after ExpiresAt, and must treat any value it does not
// recognise as unknown/not in effect.
type DeviceStatusDocument struct {
	Schema         string           `json:"schema"`
	ContractStatus string           `json:"contractStatus"`
	Issuer         string           `json:"issuer"`
	Environment    Environment      `json:"environment"`
	IssuedAt       time.Time        `json:"issuedAt"`
	ExpiresAt      time.Time        `json:"expiresAt"`
	Authority      StatusAuthority  `json:"authority"`
	Device         DeviceStatusBody `json:"device"`
}

// StatusAuthority states who decides. ConsumerMayAuthorize is always false.
type StatusAuthority struct {
	TrustDecidedBy       string `json:"trustDecidedBy"`       // "hcg.uem"
	AccessDecidedBy      string `json:"accessDecidedBy"`      // "hcg.uem + HCG Connect + ERP App Access, per operation"
	ConsumerMayAuthorize bool   `json:"consumerMayAuthorize"` // always false
}

// Standing values (computed by HCG UEM; suspension, quarantine and
// revocation override everything else).
const (
	StandingGood        = "good"
	StandingRestricted  = "restricted"
	StandingPending     = "pending"
	StandingSuspended   = "suspended"
	StandingQuarantined = "quarantined"
	StandingRevoked     = "revoked"
	StandingRetired     = "retired"
)

// DeviceStatusBody is the device section of a status document.
type DeviceStatusBody struct {
	DeviceID       string               `json:"hcgDeviceId"`
	DisplayName    string               `json:"displayName"`
	Category       DeviceCategory       `json:"category"`
	Platform       string               `json:"platform,omitempty"`
	Standing       string               `json:"standing"`
	TrustInEffect  bool                 `json:"trustInEffect"`
	Enrollment     EnrollmentStatusView `json:"enrollment"`
	Classification ClassificationView   `json:"classification"`
	Credential     CredentialStatusView `json:"credential"`
	Posture        PostureStatusView    `json:"posture"`
	Flags          DeviceFlags          `json:"flags"`
	Restrictions   []Reason             `json:"restrictions,omitempty"`
}

// EnrollmentStatusView summarises enrollment and the exact lifecycle state.
type EnrollmentStatusView struct {
	State      string           `json:"state"` // pending | enrolled | ended
	Lifecycle  LifecycleState   `json:"lifecycle"`
	Method     EnrollmentMethod `json:"method"`
	EnrolledAt *time.Time       `json:"enrolledAt,omitempty"`
}

// ClassificationView is resolved from HCG UEM's authoritative trust catalog.
// Known=false means the recorded key is not in the current catalog: it is
// reported as unknown and never mapped to anything else.
type ClassificationView struct {
	Key             string   `json:"key"`
	Known           bool     `json:"known"`
	Name            string   `json:"name,omitempty"`
	Tier            *int     `json:"tier,omitempty"` // display only; never an identity or an ordering of privileges
	CatalogRevision int64    `json:"catalogRevision"`
	InEffect        bool     `json:"inEffect"`
	NotInEffect     []Reason `json:"notInEffect,omitempty"`
}

// CredentialStatusView describes the device credential's validity.
type CredentialStatusView struct {
	State               string            `json:"state"` // valid | expiring | expired | revoked | retired | pending | none
	CredentialID        string            `json:"credentialId,omitempty"`
	Fingerprint         string            `json:"fingerprint,omitempty"`
	ExpiresAt           *time.Time        `json:"expiresAt,omitempty"`
	KeyAssurance        KeyAssurance      `json:"keyAssurance,omitempty"`
	Attestation         AttestationStatus `json:"attestation,omitempty"`
	LastVerifiedProofAt *time.Time        `json:"lastVerifiedProofAt,omitempty"`
}

// PostureStatusView reports compliance and evidence freshness.
type PostureStatusView struct {
	Compliance    ComplianceStatus        `json:"compliance"`
	Freshness     string                  `json:"freshness"` // fresh | stale | none
	LastReportAt  *time.Time              `json:"lastReportAt,omitempty"`
	MaxAgeSeconds int64                   `json:"maxAgeSeconds"`
	Observations  []ObservationStatusView `json:"observations,omitempty"`
}

// ObservationStatusView is one observation without its free-text value.
type ObservationStatusView struct {
	Key        string            `json:"key"`
	Status     ObservationStatus `json:"status"`
	Source     Provenance        `json:"source"`
	ObservedAt time.Time         `json:"observedAt"`
	AgeSeconds int64             `json:"ageSeconds"`
	Fresh      bool              `json:"fresh"`
}

// DeviceFlags are risk flags. They only ever remove eligibility.
type DeviceFlags struct {
	Jailbroken   bool `json:"jailbroken"`
	Virtual      bool `json:"virtual"`
	Experimental bool `json:"experimental"`
}

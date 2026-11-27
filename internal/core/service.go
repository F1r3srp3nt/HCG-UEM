// Package core is HCG UEM Core: the service that ties the Device Registry,
// Enrollment Service, Credential Authority Interface, Policy Engine, posture
// evaluation and Audit Vault together. Every public method performs its own
// authorization; HTTP handlers only translate.
//
// HCG UEM is not a governance authority. Human identity comes from HCG
// Connect, human permissions from central ERP App Access, and the policies
// and trust catalog it enforces are changed only through independent
// approvals recorded in the Audit Vault.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/devcrypto"
	"github.com/f1r3srp3nt/hcg-uem/internal/ids"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/posture"
	"github.com/f1r3srp3nt/hcg-uem/internal/ratelimit"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

// Audience is HCG UEM's own proof audience.
const Audience = "hcg.uem"

// Config is the service configuration.
type Config struct {
	Environment c.Environment
	// Features maps HCG UEM / product operations to central App Access
	// features. Empty by default: nothing has been registered centrally.
	Features map[string]connect.Feature
	// AdminOrganization is the HCG organisation (eco_organizations.id) used
	// for central checks of administrative operations when the caller does
	// not name one. Empty = callers must name one.
	AdminOrganization  string
	Algorithms         devcrypto.Policy
	ChallengeTTL       time.Duration
	EnrollChallengeTTL time.Duration
	CodeDefaultTTL     time.Duration
	CodeMaxTTL         time.Duration
	ApprovalTTL        time.Duration
	CodeMaxBadAttempts int
	// DeviceStatus configures the read-only hcg.uem.device-status/1 interface.
	DeviceStatus DeviceStatusConfig
}

// DeviceStatusConfig gates the read-only device-status interface. It is a
// DRAFT integration: New refuses to enable it in production until the
// founder has reviewed HCG UEM's security architecture, recovery
// procedures and central governance (docs/FOUNDER-DECISIONS.md, F14).
type DeviceStatusConfig struct {
	Enabled bool
	// AllowedApps limits which HCG Connect apps (TrustedClient.App) may
	// read it; empty = any trusted client.
	AllowedApps []string
	// TTL of an issued document; consumers treat it as unknown afterwards.
	TTL time.Duration
}

// DefaultConfig returns safe defaults for env.
func DefaultConfig(env c.Environment) Config {
	return Config{Environment: env, Features: map[string]connect.Feature{}, Algorithms: devcrypto.DefaultPolicy(),
		ChallengeTTL: 60 * time.Second, EnrollChallengeTTL: 5 * time.Minute, CodeDefaultTTL: 10 * time.Minute,
		CodeMaxTTL: time.Hour, ApprovalTTL: 7 * 24 * time.Hour, CodeMaxBadAttempts: 5}
}

// Caller is an authenticated (or anonymous) request origin.
type Caller struct {
	Identity     *connect.Identity // nil = no human session
	Organization string            // organisation the caller acts in (validated centrally, never trusted alone)
	IP           string
}

func (cl *Caller) subject() string {
	if cl == nil || cl.Identity == nil {
		return ""
	}
	return cl.Identity.Subject
}

func (cl *Caller) token() string {
	if cl == nil || cl.Identity == nil {
		return ""
	}
	return cl.Identity.Token
}

func (cl *Caller) actor() c.Actor {
	if cl == nil || cl.Identity == nil {
		return c.Actor{Kind: c.ActorSystem, ID: Audience}
	}
	return c.Actor{Kind: c.ActorHuman, ID: cl.Identity.Subject, Display: cl.Identity.Email}
}

// Error is a service error with an HTTP status and stable code.
type Error struct {
	Status  int
	Code    string
	Message string
	Reasons []c.Reason
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(status int, code, format string, a ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

func denied(d c.Decision) *Error {
	msg := "the operation was denied"
	if len(d.Reasons) > 0 {
		msg = d.Reasons[0].Message
	}
	return &Error{Status: http.StatusForbidden, Code: "denied", Message: msg, Reasons: d.Reasons}
}

type challenge struct {
	c.Challenge
	Subject   string
	TokenHash string
	Enroll    bool
	KeyFP     string // enrollment: fingerprint of the key being enrolled
}

type authContext struct {
	ID             string
	Subject        string
	TokenHash      string
	DeviceID       string
	CredentialID   string
	Operation      string
	Organization   string
	PolicyRevision int64
	DeviceRevision int64
	IssuedAt       time.Time
	ExpiresAt      time.Time
	SingleUse      bool
	Consumed       bool
}

// ContextView is the administrative view of a live authorization context.
type ContextView struct {
	ID        string    `json:"contextId"`
	Subject   string    `json:"subject"`
	DeviceID  string    `json:"deviceId,omitempty"`
	Operation string    `json:"operation"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	SingleUse bool      `json:"singleUse"`
}

// Service is HCG UEM Core.
type Service struct {
	cfg       Config
	store     registry.Store
	audit     *audit.Log
	verifier  connect.Verifier
	authority connect.Authority

	mu         sync.Mutex
	st         *registry.State
	challenges map[string]*challenge
	contexts   map[string]*authContext
	now        func() time.Time

	ipLimiter     *ratelimit.Limiter
	deviceLimiter *ratelimit.Limiter
	challengeIP   *ratelimit.Limiter
}

// MaxPendingChallenges bounds memory used by outstanding challenges.
const MaxPendingChallenges = 100000

// New creates the service, loading state from store (or initialising it).
func New(cfg Config, store registry.Store, log *audit.Log, v connect.Verifier, a connect.Authority) (*Service, error) {
	if !cfg.Environment.Valid() {
		return nil, errors.New("a valid environment is required")
	}
	if cfg.Features == nil {
		cfg.Features = map[string]connect.Feature{}
	}
	if cfg.DeviceStatus.Enabled && cfg.Environment == c.EnvProduction {
		return nil, errors.New("the draft device-status interface cannot be enabled in production before founder review (F14)")
	}
	if cfg.DeviceStatus.TTL <= 0 || cfg.DeviceStatus.TTL > 5*time.Minute {
		cfg.DeviceStatus.TTL = 60 * time.Second
	}
	st, err := store.Load()
	if errors.Is(err, registry.ErrNoState) {
		st = registry.NewState(trust.DefaultCatalog(), policy.DefaultSet(), posture.DefaultCompliance())
		if err := store.Save(st); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := st.Catalog.Validate(); err != nil {
		return nil, fmt.Errorf("trust catalog: %w", err)
	}
	if err := st.Policies.Validate(st.Catalog); err != nil {
		return nil, fmt.Errorf("policy set: %w", err)
	}
	if err := log.VerifyAll(); err != nil {
		return nil, fmt.Errorf("audit vault: %w", err)
	}
	s := &Service{cfg: cfg, store: store, audit: log, verifier: v, authority: a, st: st,
		challenges: map[string]*challenge{}, contexts: map[string]*authContext{}, now: time.Now,
		ipLimiter: ratelimit.New(30, time.Minute), deviceLimiter: ratelimit.New(30, time.Minute), challengeIP: ratelimit.New(300, time.Minute)}
	return s, nil
}

// SetClock overrides the clock (tests).
func (s *Service) SetClock(f func() time.Time) {
	s.now = f
	s.audit.SetClock(f)
	s.ipLimiter.SetClock(f)
	s.deviceLimiter.SetClock(f)
	s.challengeIP.SetClock(f)
}

// Config returns the configuration.
func (s *Service) Config() Config { return s.cfg }

// Authenticate verifies a bearer token. An empty token yields a nil identity.
func (s *Service) Authenticate(ctx context.Context, token string) (*connect.Identity, error) {
	if token == "" {
		return nil, nil
	}
	id, err := s.verifier.Verify(ctx, token)
	if err != nil {
		de := connect.AsDeny(err)
		return nil, &Error{Status: de.Status, Code: de.Code, Message: de.Msg}
	}
	return &id, nil
}

// mutate runs fn against the state under the lock and persists the result.
// On any error the state is rolled back.
func (s *Service) mutateLocked(fn func(st *registry.State) error) error {
	snap, err := json.Marshal(s.st)
	if err != nil {
		return err
	}
	if err := fn(s.st); err != nil {
		s.rollback(snap)
		return err
	}
	if err := s.store.Save(s.st); err != nil {
		s.rollback(snap)
		return errf(http.StatusInternalServerError, "persistence_failed", "the change could not be saved; nothing was changed")
	}
	return nil
}

func (s *Service) rollback(snap []byte) {
	var st registry.State
	if json.Unmarshal(snap, &st) == nil {
		s.st = &st
	}
}

func (s *Service) record(r audit.Record) {
	if _, err := s.audit.Append(r); err != nil {
		// The audit vault is mandatory evidence; a write failure is surfaced
		// loudly. Operations already committed are not reversed here.
		fmt.Printf("hcg-uem: AUDIT WRITE FAILED: %v\n", err)
	}
}

// bumpPolicyLocked increments the global security revision (policy, trust
// catalog, emergency restrictions). Every live context becomes invalid.
func (s *Service) bumpPolicyLocked(st *registry.State) { st.Revision++ }

// bumpDeviceLocked increments one device's revision and drops its live
// contexts, so a change is effective for the next check immediately.
func (s *Service) bumpDeviceLocked(d *c.Device) {
	d.Revision++
	s.dropContextsLocked(func(x *authContext) bool { return x.DeviceID == d.DeviceID })
}

func (s *Service) dropContextsLocked(match func(*authContext) bool) int {
	n := 0
	for id, x := range s.contexts {
		if match(x) {
			delete(s.contexts, id)
			n++
		}
	}
	return n
}

// --- Authorization -------------------------------------------------------

type verified struct {
	DeviceID     string
	CredentialID string
	ChallengeID  string
}

type decideOpts struct {
	approvalSatisfied bool
	noContext         bool
	forceFresh        bool
	orgOverride       string
	bindSubject       string // context subject (cross-session confirmation)
	bindTokenHash     string // context session binding
}

// decide evaluates op for caller and (optionally) a verified device. It
// performs the central App Access check without holding the lock.
func (s *Service) decide(ctx context.Context, caller *Caller, op string, dev *verified, o decideOpts) c.Decision {
	now := s.now()
	s.mu.Lock()
	rule, ok := s.st.Policies.Get(op)
	devOrg := ""
	if dev != nil {
		if d := s.st.Devices[dev.DeviceID]; d != nil {
			devOrg = d.Organization
		}
	}
	s.mu.Unlock()
	// Organisations:
	//  - Administrative operations act on the whole registry, so they are
	//    authorized centrally ONLY in the configured admin organisation; a
	//    caller-supplied organisation header is ignored for them.
	//  - Other operations are authorized in the device's organisation (or,
	//    without one, the organisation the caller names). The policy engine
	//    refuses a device from a different organisation than the caller's.
	callerOrg := ""
	if caller != nil {
		callerOrg = caller.Organization
	}
	humanOrg, centralOrg := callerOrg, devOrg
	if centralOrg == "" {
		centralOrg = callerOrg
	}
	if isAdminOp(op) {
		humanOrg, centralOrg = s.cfg.AdminOrganization, s.cfg.AdminOrganization
	}
	if o.orgOverride != "" {
		centralOrg = o.orgOverride
	}
	org := centralOrg

	var human *policy.Human
	if caller != nil && caller.Identity != nil {
		human = &policy.Human{Subject: caller.Identity.Subject, Organization: humanOrg, StepUp: caller.Identity.StepUpSatisfied()}
		if f, mapped := s.cfg.Features[op]; mapped && ok {
			human.CentralMapped = true
			human.CentralChecked = true
			if err := s.authority.Check(ctx, *caller.Identity, org, f, rule.OnlineCheck || o.forceFresh); err != nil {
				de := connect.AsDeny(err)
				human.CentralDenied = &c.Reason{Layer: "human", Code: de.Code, Message: de.Msg}
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	in := policy.Input{Operation: op, Environment: s.cfg.Environment, Now: now, Human: human,
		ApprovalSatisfied: o.approvalSatisfied, Catalog: s.st.Catalog, Restrictions: s.activeRestrictionsLocked(now)}
	if dev != nil {
		in.Device = s.deviceFactsLocked(dev, now)
	}
	res := s.st.Policies.Evaluate(in)
	d := c.Decision{ID: ids.New(ids.DecisionPrefix), Allowed: res.Allowed, Operation: op, Reasons: res.Reasons,
		PolicyRevision: s.st.Revision, EvaluatedAt: now.UTC()}
	if res.Allowed && rule.ContextTTL > 0 && !o.noContext {
		subj, th := caller.subject(), devcrypto.SHA256Hex([]byte(caller.token()))
		if o.bindTokenHash != "" {
			subj, th = o.bindSubject, o.bindTokenHash
		}
		x := &authContext{ID: ids.New(ids.ContextPrefix), Subject: subj, TokenHash: th,
			Operation: op, Organization: org, PolicyRevision: s.st.Revision, IssuedAt: now,
			ExpiresAt: now.Add(time.Duration(rule.ContextTTL)), SingleUse: rule.SingleUse}
		if dev != nil {
			x.DeviceID, x.CredentialID = dev.DeviceID, dev.CredentialID
			if dd := s.st.Devices[dev.DeviceID]; dd != nil {
				x.DeviceRevision = dd.Revision
			}
		}
		s.contexts[x.ID] = x
		d.ContextID = x.ID
		exp := x.ExpiresAt.UTC()
		d.ExpiresAt = &exp
	}
	outcome := "success"
	if !d.Allowed {
		outcome = "denied"
	}
	ev := c.Evidence{DecisionID: d.ID, ContextID: d.ContextID, PolicyRevision: d.PolicyRevision}
	target := ""
	if dev != nil {
		target = dev.DeviceID
		ev.ChallengeID = dev.ChallengeID
	}
	details := map[string]string{}
	for i, r := range d.Reasons {
		if i < 8 {
			details[fmt.Sprintf("reason.%d", i)] = r.Layer + ":" + r.Code
		}
	}
	s.record(audit.Record{Actor: caller.actor(), Action: "authorize." + op, Target: target, Outcome: outcome, Evidence: ev, Details: details})
	return d
}

func isAdminOp(op string) bool {
	for _, a := range policy.AdminOperations {
		if a == op {
			return true
		}
	}
	return false
}

func (s *Service) activeRestrictionsLocked(now time.Time) []c.EmergencyRestriction {
	var out []c.EmergencyRestriction
	for _, r := range s.st.Restrictions {
		if r.Active(now) {
			out = append(out, *r)
		}
	}
	return out
}

func (s *Service) deviceFactsLocked(v *verified, now time.Time) *policy.Device {
	d := s.st.Devices[v.DeviceID]
	if d == nil {
		return &policy.Device{DeviceID: v.DeviceID}
	}
	cred, _ := findCredential(d, v.CredentialID)
	return &policy.Device{DeviceID: d.DeviceID, ProofVerified: true, State: d.State, Classification: d.Classification,
		Owner: d.Owner, Organization: d.Organization, Groups: d.Groups, Credential: cred, Permissions: d.Permissions,
		Posture: d.Posture, Facts: trust.Facts{Category: d.Category, Environment: d.Environment, Virtual: d.Virtual,
			Jailbroken: d.Jailbroken, Experimental: d.Experimental, KeyAssurance: cred.Assurance,
			PostureAt: d.LastPostureAt, Compliance: d.Compliance, Now: now}}
}

func findCredential(d *c.Device, id string) (c.Credential, int) {
	for i, cr := range d.Credentials {
		if cr.ID == id {
			return cr, i
		}
	}
	return c.Credential{}, -1
}

// adminAuthorize authorizes an administrative operation. Rules that need a
// device require a context obtained by device proof for exactly this
// operation; the context is consumed.
func (s *Service) adminAuthorize(ctx context.Context, caller *Caller, op, contextID string) (c.Decision, *Error) {
	if caller == nil || caller.Identity == nil {
		return c.Decision{}, errf(http.StatusUnauthorized, "token_missing", "an HCG Connect access token is required")
	}
	s.mu.Lock()
	rule, ok := s.st.Policies.Get(op)
	s.mu.Unlock()
	if !ok {
		return c.Decision{}, errf(http.StatusForbidden, "no_policy", "no policy permits %s", op)
	}
	var d c.Decision
	if rule.RequireDevice {
		if contextID == "" {
			return c.Decision{}, &Error{Status: http.StatusForbidden, Code: "device_proof_required",
				Message: "this operation requires a device proof: request a challenge for " + op + " and pass the resulting context in HCG-UEM-Context",
				Reasons: []c.Reason{{Layer: "device", Code: "device_proof_required", Message: "no device authorization context was presented"}}}
		}
		d = s.Introspect(ctx, caller, c.IntrospectRequest{ContextID: contextID, Operation: op, Consume: true})
	} else {
		d = s.decide(ctx, caller, op, nil, decideOpts{})
	}
	if !d.Allowed {
		return d, denied(d)
	}
	return d, nil
}

// Introspect re-validates an authorization context live: the context must
// be unexpired and unconsumed, bound to the same person and session, and
// the whole decision is re-evaluated against current device state, policy,
// emergency restrictions and (for online-check rules) a fresh central
// App Access check. This is the authoritative check relying services call
// before privileged operations.
func (s *Service) Introspect(ctx context.Context, caller *Caller, req c.IntrospectRequest) c.Decision {
	now := s.now()
	deny := func(code, msg string) c.Decision {
		d := c.Decision{ID: ids.New(ids.DecisionPrefix), Operation: req.Operation, EvaluatedAt: now.UTC(),
			Reasons: []c.Reason{{Layer: "context", Code: code, Message: msg}}}
		s.record(audit.Record{Actor: caller.actor(), Action: "introspect", Target: req.ContextID, Outcome: "denied",
			Evidence: c.Evidence{DecisionID: d.ID, ContextID: req.ContextID}, Details: map[string]string{"code": code}})
		return d
	}
	if caller == nil || caller.Identity == nil {
		return deny("token_missing", "introspection requires the same HCG Connect session the context was issued to")
	}
	s.mu.Lock()
	x := s.contexts[req.ContextID]
	var snapshot authContext
	switch {
	case x == nil:
		s.mu.Unlock()
		return deny("context_unknown", "the authorization context is unknown, expired or revoked")
	case x.Subject != caller.Identity.Subject || x.TokenHash != devcrypto.SHA256Hex([]byte(caller.Identity.Token)):
		s.mu.Unlock()
		return deny("context_binding_mismatch", "the authorization context belongs to a different session")
	case !now.Before(x.ExpiresAt):
		delete(s.contexts, x.ID)
		s.mu.Unlock()
		return deny("context_expired", "the authorization context has expired")
	case x.Consumed:
		s.mu.Unlock()
		return deny("context_consumed", "the authorization context has already been used")
	case req.Operation != "" && req.Operation != x.Operation:
		s.mu.Unlock()
		return deny("context_operation_mismatch", "the authorization context was issued for "+x.Operation)
	case x.PolicyRevision != s.st.Revision:
		delete(s.contexts, x.ID)
		s.mu.Unlock()
		return deny("policy_revision_changed", "policy, trust catalog or emergency restrictions changed after this context was issued; authenticate again")
	case x.DeviceID != "" && (s.st.Devices[x.DeviceID] == nil || s.st.Devices[x.DeviceID].Revision != x.DeviceRevision):
		delete(s.contexts, x.ID)
		s.mu.Unlock()
		return deny("device_revision_changed", "the device's trust, assignment or credentials changed after this context was issued; authenticate again")
	}
	if x.SingleUse || req.Consume {
		x.Consumed = true // consumed before re-evaluation: a context is never usable twice, even concurrently
	}
	snapshot = *x
	s.mu.Unlock()

	var dev *verified
	if snapshot.DeviceID != "" {
		dev = &verified{DeviceID: snapshot.DeviceID, CredentialID: snapshot.CredentialID}
	}
	d := s.decide(ctx, caller, snapshot.Operation, dev, decideOpts{noContext: true, orgOverride: snapshot.Organization})
	d.ContextID = snapshot.ID
	exp := snapshot.ExpiresAt.UTC()
	d.ExpiresAt = &exp
	return d
}

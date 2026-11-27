package core

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/audit"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/registry"
)

func statusOf(t *testing.T, h *harness, subject, id string) c.DeviceStatusDocument {
	t.Helper()
	doc, err := h.svc.OwnerDeviceStatus(h.ctx, caller(subject), id)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if doc.Schema != c.DeviceStatusSchema || doc.ContractStatus != c.DeviceStatusContractStatus || doc.Authority.ConsumerMayAuthorize {
		t.Fatalf("envelope: %+v", doc)
	}
	return doc
}

func TestDeviceStatusIsolatedFromProduction(t *testing.T) {
	cfg := DefaultConfig(c.EnvProduction)
	cfg.DeviceStatus.Enabled = true
	if _, err := New(cfg, &registry.MemStore{}, audit.NewMemory(), &connect.DevVerifier{}, &connect.DevAuthority{}); err == nil {
		t.Fatal("draft device-status interface enabled in production")
	}
	h := newHarness(t, c.EnvProduction) // harness leaves it disabled in production
	dev := h.selfEnroll(employee, "E")
	if _, err := h.svc.OwnerDeviceStatus(h.ctx, caller(employee), dev.id); code(t, err) != "integration_disabled" {
		t.Fatalf("%v", err)
	}
}

func TestDeviceStatusAccessIsOwnerOnlyAndReadOnly(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	dev := h.selfEnroll(employee, "E")
	if _, err := h.svc.OwnerDeviceStatus(h.ctx, &Caller{}, dev.id); code(t, err) != "token_missing" {
		t.Fatalf("anonymous: %v", err)
	}
	if _, err := h.svc.OwnerDeviceStatus(h.ctx, caller(adminA), dev.id); code(t, err) != "not_found" {
		t.Fatalf("another person read the status: %v", err)
	}
	h.svc.mu.Lock()
	rev, devRev := h.svc.st.Revision, h.svc.st.Devices[dev.id].Revision
	h.svc.mu.Unlock()
	doc := statusOf(t, h, employee, dev.id)
	h.svc.mu.Lock()
	if h.svc.st.Revision != rev || h.svc.st.Devices[dev.id].Revision != devRev {
		t.Fatal("reading status changed state")
	}
	h.svc.mu.Unlock()
	if !doc.ExpiresAt.Equal(doc.IssuedAt.Add(60*time.Second)) || doc.Device.DeviceID != dev.id {
		t.Fatalf("%+v", doc)
	}
	// App allow-list.
	h.svc.cfg.DeviceStatus.AllowedApps = []string{"hcg.nexus"}
	if _, err := h.svc.OwnerDeviceStatus(h.ctx, caller(employee), dev.id); code(t, err) != "app_not_permitted" {
		t.Fatalf("%v", err)
	}
	cl := caller(employee)
	cl.Identity.App = "hcg.nexus"
	if _, err := h.svc.OwnerDeviceStatus(h.ctx, cl, dev.id); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceStatusClassificationOnlyFromCatalog(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	dev := h.selfEnroll(employee, "E")
	doc := statusOf(t, h, employee, dev.id)
	cl := doc.Device.Classification
	if !cl.Known || cl.Key != "personal" || cl.Name != "Personal Device" || cl.Tier == nil || *cl.Tier != 1 || cl.CatalogRevision != 1 {
		t.Fatalf("%+v", cl)
	}
	if doc.Device.Standing != c.StandingGood || !doc.Device.TrustInEffect || !cl.InEffect {
		t.Fatalf("good device: %+v reasons %v", doc.Device.Standing, cl.NotInEffect)
	}
	// A key that the current catalog does not define stays unknown: no name, no tier, never in effect.
	h.svc.mu.Lock()
	h.svc.st.Devices[dev.id].Classification = "legacy-gold"
	h.svc.mu.Unlock()
	doc = statusOf(t, h, employee, dev.id)
	cl = doc.Device.Classification
	if cl.Known || cl.Name != "" || cl.Tier != nil || cl.InEffect || doc.Device.TrustInEffect || doc.Device.Standing == c.StandingGood {
		t.Fatalf("unknown classification was mapped: %+v", cl)
	}
}

func TestDeviceStatusSuspensionAndRevocationOverride(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	devA, devB := h.admins()
	dev := h.selfEnroll(employee, "E")
	ec := caller(employee)
	if d := h.svc.VerifyProof(h.ctx, ec, h.proof(ec, dev, policy.OpAuthenticate, "")); !d.Allowed {
		t.Fatal(d.Reasons)
	}
	if doc := statusOf(t, h, employee, dev.id); doc.Device.Standing != c.StandingGood || doc.Device.Credential.LastVerifiedProofAt == nil {
		t.Fatalf("%+v", doc.Device)
	}
	tr := func(to c.LifecycleState) {
		confirm := ""
		if to == c.StateRevoked {
			confirm = dev.id
		}
		if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), dev.id, TransitionRequest{To: to, Reason: "test", Confirm: confirm},
			h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		to       c.LifecycleState
		standing string
	}{{c.StateSuspended, c.StandingSuspended}, {c.StateQuarantined, c.StandingQuarantined}, {c.StateRevoked, c.StandingRevoked}} {
		tr(step.to)
		doc := statusOf(t, h, employee, dev.id)
		if doc.Device.Standing != step.standing || doc.Device.TrustInEffect || doc.Device.Classification.InEffect {
			t.Fatalf("%s did not override trust: %+v", step.to, doc.Device)
		}
		if !doc.Device.Classification.Known || doc.Device.Classification.Key != "personal" {
			t.Fatal("the recorded classification should still be reported (as not in effect)")
		}
	}
	doc := statusOf(t, h, employee, dev.id)
	if doc.Device.Credential.State != "revoked" || doc.Device.Enrollment.State != "ended" {
		t.Fatalf("%+v", doc.Device)
	}
	// A revoked device cannot obtain a status document by proof.
	if _, err := h.svc.SelfDeviceStatus(h.ctx, ec, h.proof(ec, dev, policy.OpDeviceStatus, "")); err == nil {
		t.Fatal("revoked device proved itself")
	}
	_ = devB
}

func TestDeviceStatusJailbrokenNeverAdministrative(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	devA, _ := h.admins()
	ac := caller(adminA)
	if doc := statusOf(t, h, adminA, devA.id); !doc.Device.TrustInEffect || doc.Device.Classification.Key != "administrative" {
		t.Fatalf("%+v", doc.Device.Classification)
	}
	// The device later reports a jailbreak.
	h.reportPosture(devA, ac, append(goodPosture(h.now), c.Observation{Key: "jailbreak.indicators", Status: c.ObsFail, ObservedAt: h.now}))
	doc := statusOf(t, h, adminA, devA.id)
	if !doc.Device.Flags.Jailbroken || doc.Device.TrustInEffect || doc.Device.Classification.InEffect {
		t.Fatalf("jailbroken administrative device still in effect: %+v", doc.Device)
	}
	found := false
	for _, r := range doc.Device.Classification.NotInEffect {
		found = found || r.Code == "jailbroken_not_eligible"
	}
	if !found {
		t.Fatalf("%v", doc.Device.Classification.NotInEffect)
	}
	// And the Policy Engine refuses administrative operations from it.
	if d := h.svc.VerifyProof(h.ctx, ac, h.proof(ac, devA, policy.OpAdminLifecycle, "")); d.Allowed {
		t.Fatal("jailbroken device kept administrative privileges")
	}
	// A later clean self-report does not clear the flag.
	h.reportPosture(devA, ac, goodPosture(h.now))
	if doc := statusOf(t, h, adminA, devA.id); !doc.Device.Flags.Jailbroken || doc.Device.TrustInEffect {
		t.Fatal("self-report cleared the jailbreak flag")
	}
}

func TestDeviceStatusEvidenceFreshness(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	devA, _ := h.admins()
	doc := statusOf(t, h, adminA, devA.id)
	p := doc.Device.Posture
	if p.Freshness != "fresh" || p.Compliance != c.ComplianceCompliant || p.MaxAgeSeconds != 72*3600 || len(p.Observations) == 0 || !p.Observations[0].Fresh {
		t.Fatalf("%+v", p)
	}
	for _, o := range p.Observations {
		if o.Source != c.ProvenanceSelfReported {
			t.Fatalf("provenance %s", o.Source)
		}
	}
	h.advance(73 * time.Hour)
	doc = statusOf(t, h, adminA, devA.id)
	p = doc.Device.Posture
	if p.Freshness != "stale" || p.Observations[0].Fresh || doc.Device.TrustInEffect {
		t.Fatalf("stale evidence still trusted: %+v", doc.Device)
	}
	// A device with no posture at all.
	e := h.selfEnroll(employee, "E")
	if d := statusOf(t, h, employee, e.id); d.Device.Posture.Freshness != "none" || d.Device.Posture.Compliance != c.ComplianceUnknown {
		t.Fatalf("%+v", d.Device.Posture)
	}
}

func TestDeviceStatusShowsRestrictionsAndStaysReadable(t *testing.T) {
	h := newHarness(t, c.EnvDevelopment)
	h.admins()
	dev := h.selfEnroll(employee, "E")
	if _, err := h.svc.ActivateRestriction(h.ctx, caller(adminA), RestrictionRequest{Scope: c.ScopeDevice, Target: dev.id, Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	doc := statusOf(t, h, employee, dev.id)
	if len(doc.Device.Restrictions) != 1 || doc.Device.TrustInEffect || doc.Device.Standing != c.StandingRestricted {
		t.Fatalf("%+v", doc.Device)
	}
	// The device itself can still read its (restricted) status by proof.
	ec := caller(employee)
	if d, err := h.svc.SelfDeviceStatus(h.ctx, ec, h.proof(ec, dev, policy.OpDeviceStatus, "")); err != nil || d.Device.TrustInEffect {
		t.Fatalf("%v %+v", err, d.Device)
	}
}

// TestDeviceStatusFixtures keeps testdata/device-status/*.json (example
// documents for consumers such as HCG Nexus) in sync with the real builder.
// Regenerate with HCG_UEM_WRITE_FIXTURES=1.
func TestDeviceStatusFixtures(t *testing.T) {
	dir := "../../testdata/device-status/"
	want := map[string]string{"good.json": c.StandingGood, "suspended.json": c.StandingSuspended, "quarantined.json": c.StandingQuarantined,
		"revoked.json": c.StandingRevoked, "jailbroken-administrative.json": c.StandingRestricted, "unknown-classification.json": c.StandingRestricted}
	if os.Getenv("HCG_UEM_WRITE_FIXTURES") == "1" {
		h := newHarness(t, c.EnvDevelopment)
		devA, _ := h.admins()
		write := func(name string, doc c.DeviceStatusDocument) {
			b, _ := json.MarshalIndent(doc, "", "  ")
			if err := os.WriteFile(dir+name, append(b, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		e := h.selfEnroll(employee, "Employee MacBook")
		h.reportPosture(e, caller(employee), goodPosture(h.now))
		write("good.json", statusOf(t, h, employee, e.id))
		for _, st := range []c.LifecycleState{c.StateSuspended, c.StateQuarantined, c.StateRevoked} {
			conf := ""
			if st == c.StateRevoked {
				conf = e.id
			}
			if _, err := h.svc.TransitionDevice(h.ctx, caller(adminA), e.id, TransitionRequest{To: st, Reason: "fixture", Confirm: conf}, h.adminCtx(adminA, devA, policy.OpAdminLifecycle)); err != nil {
				t.Fatal(err)
			}
			write(string(st)+".json", statusOf(t, h, employee, e.id))
		}
		h.reportPosture(devA, caller(adminA), append(goodPosture(h.now), c.Observation{Key: "jailbreak.indicators", Status: c.ObsFail, ObservedAt: h.now}))
		write("jailbroken-administrative.json", statusOf(t, h, adminA, devA.id))
		u := h.selfEnroll(employee, "Legacy device")
		h.svc.mu.Lock()
		h.svc.st.Devices[u.id].Classification = "legacy-gold"
		h.svc.mu.Unlock()
		write("unknown-classification.json", statusOf(t, h, employee, u.id))
	}
	for name, standing := range want {
		b, err := os.ReadFile(dir + name)
		if err != nil {
			t.Fatal(err)
		}
		var doc c.DeviceStatusDocument
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if doc.Schema != c.DeviceStatusSchema || doc.Authority.ConsumerMayAuthorize || doc.Device.Standing != standing ||
			(standing != c.StandingGood && (doc.Device.TrustInEffect || doc.Device.Classification.InEffect)) {
			t.Fatalf("%s: %+v", name, doc.Device)
		}
	}
}

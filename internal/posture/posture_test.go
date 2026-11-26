package posture

import (
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

func TestDeviceReportsAreSelfReported(t *testing.T) {
	now := time.Now()
	r := c.PostureReport{Schema: c.PostureSchema, DeviceID: "hcgd_x", CollectedAt: now, Collector: c.Collector{Product: "hcg.uem.client.macos"},
		Observations: []c.Observation{{Key: "disk.encryption", Status: c.ObsPass, Source: c.ProvenanceAttested}}}
	obs, err := NormalizeDeviceReport(r, "hcgd_x", now)
	if err != nil || obs[0].Source != c.ProvenanceSelfReported {
		t.Fatalf("%v %v", obs, err)
	}
	// Sensitive policy requiring stronger evidence is not satisfied.
	if len(Unmet(obs, []Requirement{{Key: "disk.encryption", Sources: []c.Provenance{c.ProvenanceAttested, c.ProvenanceAdminConfirmd}}}, now)) == 0 {
		t.Fatal("self-reported posture treated as verified")
	}
}

func TestDataMinimisation(t *testing.T) {
	now := time.Now()
	for _, k := range []string{"browser.history", "files.documents", "messages.count", "location.gps", "OS.VERSION"} {
		r := c.PostureReport{Schema: c.PostureSchema, DeviceID: "d", CollectedAt: now, Observations: []c.Observation{{Key: k, Status: c.ObsInfo}}}
		if _, err := NormalizeDeviceReport(r, "d", now); err == nil {
			t.Fatalf("accepted %q", k)
		}
	}
	if !KeyAllowed("app.version.hcg.sentinel") || KeyAllowed("app.version.") {
		t.Fatal("wildcard key handling")
	}
}

func TestFreshnessAndUnknown(t *testing.T) {
	now := time.Now()
	old := []c.Observation{{Key: "disk.encryption", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now.Add(-48 * time.Hour)}}
	if r := Unmet(old, []Requirement{{Key: "disk.encryption", MaxAge: 24 * time.Hour}}, now); len(r) != 1 || r[0].Code != "posture_stale" {
		t.Fatalf("%v", r)
	}
	if r := Unmet(nil, []Requirement{{Key: "disk.encryption"}}, now); len(r) != 1 || r[0].Code != "posture_unknown" {
		t.Fatalf("%v", r)
	}
	last := now
	if s, _ := DefaultCompliance().Evaluate(nil, nil, now, "macos"); s != c.ComplianceUnknown {
		t.Fatal(s)
	}
	fail := []c.Observation{{Key: "disk.encryption", Status: c.ObsFail, Source: c.ProvenanceSelfReported, ObservedAt: now}}
	if s, _ := DefaultCompliance().Evaluate(fail, &last, now, "macos"); s != c.ComplianceNonCompliant {
		t.Fatal(s)
	}
}

func TestMergeKeepsStrongerEvidence(t *testing.T) {
	now := time.Now()
	cur := []c.Observation{{Key: "disk.encryption", Value: "on", Status: c.ObsPass, Source: c.ProvenanceAdminConfirmd, ObservedAt: now}}
	same := []c.Observation{{Key: "disk.encryption", Value: "on-claimed", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now}}
	m := Merge(cur, same)
	if m[0].Source != c.ProvenanceAdminConfirmd || m[0].Detail == "" {
		t.Fatalf("self-report upgraded/replaced stronger evidence: %+v", m)
	}
	worse := []c.Observation{{Key: "disk.encryption", Value: "off", Status: c.ObsFail, Source: c.ProvenanceSelfReported, ObservedAt: now}}
	m = Merge(cur, worse)
	if m[0].Status != c.ObsFail {
		t.Fatalf("a worse self-report must downgrade: %+v", m)
	}
}

func TestComplianceIsPlatformScoped(t *testing.T) {
	now := time.Now()
	last := now
	mac := []c.Observation{
		{Key: "disk.encryption", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now},
		{Key: "system.integrity_protection", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now},
		{Key: "gatekeeper.enabled", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now},
	}
	if s, r := DefaultCompliance().Evaluate(mac, &last, now, "macos"); s != c.ComplianceCompliant {
		t.Fatalf("a macOS device reporting what macOS can report must be able to comply: %s %v", s, r)
	}
	// The same evidence is not enough for a device whose platform is unknown.
	if s, _ := DefaultCompliance().Evaluate(mac, &last, now, ""); s == c.ComplianceCompliant {
		t.Fatal("unknown platform held to fewer requirements")
	}
	// An iPhone is not held to macOS checks, but is held to passcode/jailbreak.
	ios := []c.Observation{{Key: "passcode.set", Status: c.ObsPass, Source: c.ProvenanceSelfReported, ObservedAt: now}}
	if s, _ := DefaultCompliance().Evaluate(ios, &last, now, "ios"); s == c.ComplianceCompliant {
		t.Fatal("jailbreak check skipped on iOS")
	}
}

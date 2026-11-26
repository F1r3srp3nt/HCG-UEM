// Package posture implements the versioned posture-reporting interface
// (hcg.uem.posture/1) and posture/compliance evaluation.
//
// Provenance is assigned by the SERVER, never accepted from the client: any
// observation a device submits about itself is self_reported, whatever it
// claims. Independently observed, attested and administrator-confirmed
// information only enters through their own authenticated channels.
//
// Data minimisation: only observation keys in the allow-list are accepted.
// Personal files, browsing history, communications and other personal
// information have no key and are rejected.
package posture

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

// AllowedKeys is the posture observation allow-list. Keys ending in ".*"
// accept one further dotted segment (e.g. app.version.hcg.sentinel).
var AllowedKeys = []string{
	"os.name", "os.version", "os.build", "os.patch_level",
	"disk.encryption", "boot.secure", "system.integrity_protection", "gatekeeper.enabled",
	"firewall.enabled", "screenlock.enabled", "screenlock.timeout", "passcode.set", "biometry.enrolled",
	"keystore.hardware", "jailbreak.indicators", "integrity.warnings", "endpoint_protection.present",
	"developer_mode.enabled", "mdm.enrolled", "certificate.validity", "attestation.status",
	"software.inventory_digest", "app.version.*",
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_-]+){1,4}$`)

// KeyAllowed reports whether key is on the allow-list.
func KeyAllowed(key string) bool {
	if !keyRe.MatchString(key) {
		return false
	}
	for _, k := range AllowedKeys {
		if k == key {
			return true
		}
		if strings.HasSuffix(k, ".*") {
			p := strings.TrimSuffix(k, "*")
			if strings.HasPrefix(key, p) && len(key) > len(p) {
				return true
			}
		}
	}
	return false
}

// Limits for a single report.
const (
	MaxObservations = 128
	MaxValueLen     = 256
	MaxDetailLen    = 512
	MaxClockSkew    = 5 * time.Minute
	MaxReportAge    = 24 * time.Hour
)

// NormalizeDeviceReport validates a device-submitted report and returns its
// observations with server-assigned provenance (self_reported) and the
// collector recorded as observer.
func NormalizeDeviceReport(r c.PostureReport, deviceID string, now time.Time) ([]c.Observation, error) {
	if r.Schema != c.PostureSchema {
		return nil, fmt.Errorf("unsupported posture schema %q (expected %s)", r.Schema, c.PostureSchema)
	}
	if r.DeviceID != deviceID {
		return nil, errors.New("posture report is for a different device")
	}
	if r.CollectedAt.After(now.Add(MaxClockSkew)) || now.Sub(r.CollectedAt) > MaxReportAge {
		return nil, errors.New("posture report collection time is out of range")
	}
	if len(r.Observations) == 0 || len(r.Observations) > MaxObservations {
		return nil, fmt.Errorf("a posture report must have 1–%d observations", MaxObservations)
	}
	observer := r.Collector.Product
	if observer == "" {
		observer = "unknown"
	}
	seen := map[string]bool{}
	out := make([]c.Observation, 0, len(r.Observations))
	for _, o := range r.Observations {
		if !KeyAllowed(o.Key) {
			return nil, fmt.Errorf("posture key %q is not collected by HCG UEM", o.Key)
		}
		if seen[o.Key] {
			return nil, fmt.Errorf("duplicate posture key %q", o.Key)
		}
		seen[o.Key] = true
		if len(o.Value) > MaxValueLen || len(o.Detail) > MaxDetailLen {
			return nil, fmt.Errorf("posture value for %q is too long", o.Key)
		}
		switch o.Status {
		case c.ObsPass, c.ObsWarning, c.ObsFail, c.ObsInfo, c.ObsUnknown:
		default:
			return nil, fmt.Errorf("posture status %q for %q is invalid", o.Status, o.Key)
		}
		at := o.ObservedAt
		if at.IsZero() || at.After(now.Add(MaxClockSkew)) {
			at = r.CollectedAt
		}
		out = append(out, c.Observation{Key: o.Key, Value: o.Value, Status: o.Status, Detail: o.Detail,
			Source: c.ProvenanceSelfReported, Observer: observer, ObservedAt: at.UTC()})
	}
	return out, nil
}

// Merge replaces observations in current by key with incoming ones. A
// weaker-provenance observation can never UPGRADE stronger evidence (a
// self-reported "pass" does not overwrite an attested or admin-confirmed
// value), but it can always DOWNGRADE it: a device reporting a worse status
// is taken at its word, because failing safe is the conservative choice.
func Merge(current, incoming []c.Observation) []c.Observation {
	idx := map[string]int{}
	out := append([]c.Observation(nil), current...)
	for i, o := range out {
		idx[o.Key] = i
	}
	for _, o := range incoming {
		if i, ok := idx[o.Key]; ok {
			if strength(out[i].Source) > strength(o.Source) && severity(o.Status) <= severity(out[i].Status) {
				// Keep the stronger evidence; record the conflicting claim.
				if out[i].Value != o.Value {
					out[i].Detail = trim("conflicting " + string(o.Source) + " value: " + o.Value)
				}
				continue
			}
			out[i] = o
		} else {
			idx[o.Key] = len(out)
			out = append(out, o)
		}
	}
	return out
}

func trim(s string) string {
	if len(s) > MaxDetailLen {
		return s[:MaxDetailLen]
	}
	return s
}

func severity(s c.ObservationStatus) int {
	switch s {
	case c.ObsPass, c.ObsInfo:
		return 0
	case c.ObsWarning:
		return 1
	case c.ObsUnknown:
		return 2
	}
	return 3 // fail
}

func strength(p c.Provenance) int {
	switch p {
	case c.ProvenanceSelfReported:
		return 1
	case c.ProvenanceObserved:
		return 2
	case c.ProvenanceAdminConfirmd:
		return 3
	case c.ProvenanceAttested:
		return 4
	}
	return 0
}

// Requirement is one posture condition a policy or compliance rule demands.
type Requirement struct {
	Key string `json:"key"`
	// Statuses that satisfy the requirement (default: pass).
	Statuses []c.ObservationStatus `json:"statuses,omitempty"`
	// Sources accepted as evidence. Empty means ANY known source — which
	// includes self_reported; sensitive policies must list stronger sources.
	Sources []c.Provenance `json:"sources,omitempty"`
	// MaxAge of the observation (0 = no freshness requirement).
	MaxAge time.Duration `json:"maxAge,omitempty"`
	// Platforms the requirement applies to (capability registry keys).
	// Empty = every platform. A device with an unknown platform must meet
	// EVERY requirement (conservative).
	Platforms []string `json:"platforms,omitempty"`
}

// AppliesTo reports whether the requirement applies to platform.
func (r Requirement) AppliesTo(platform string) bool {
	if len(r.Platforms) == 0 || platform == "" {
		return true
	}
	for _, p := range r.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}

// ForPlatform filters requirements to those that apply to platform.
func ForPlatform(reqs []Requirement, platform string) []Requirement {
	out := make([]Requirement, 0, len(reqs))
	for _, r := range reqs {
		if r.AppliesTo(platform) {
			out = append(out, r)
		}
	}
	return out
}

// Unmet returns a reason for every requirement the observations fail.
// Missing information is "unknown" and never satisfies a requirement.
func Unmet(obs []c.Observation, reqs []Requirement, now time.Time) []c.Reason {
	byKey := map[string]c.Observation{}
	for _, o := range obs {
		byKey[o.Key] = o
	}
	var out []c.Reason
	for _, r := range reqs {
		o, ok := byKey[r.Key]
		if !ok || o.Source == c.ProvenanceUnknown {
			out = append(out, c.Reason{Layer: "posture", Code: "posture_unknown", Message: r.Key + " is unknown"})
			continue
		}
		if r.MaxAge > 0 && now.Sub(o.ObservedAt) > r.MaxAge {
			out = append(out, c.Reason{Layer: "posture", Code: "posture_stale", Message: fmt.Sprintf("%s is older than %s", r.Key, r.MaxAge)})
			continue
		}
		if len(r.Sources) > 0 && !hasSource(r.Sources, o.Source) {
			out = append(out, c.Reason{Layer: "posture", Code: "posture_evidence_insufficient",
				Message: fmt.Sprintf("%s is %s; this policy requires %v", r.Key, o.Source, r.Sources)})
			continue
		}
		want := r.Statuses
		if len(want) == 0 {
			want = []c.ObservationStatus{c.ObsPass}
		}
		if !hasStatus(want, o.Status) {
			out = append(out, c.Reason{Layer: "posture", Code: "posture_failed", Message: fmt.Sprintf("%s is %s", r.Key, o.Status)})
		}
	}
	return out
}

func hasSource(l []c.Provenance, v c.Provenance) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func hasStatus(l []c.ObservationStatus, v c.ObservationStatus) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// CompliancePolicy computes a device's compliance status.
type CompliancePolicy struct {
	Revision     int64         `json:"revision"`
	StaleAfter   time.Duration `json:"staleAfter"`
	Requirements []Requirement `json:"requirements"`
}

// DefaultCompliance is the initial proposed compliance baseline. Each
// requirement is scoped to platforms that can actually report it, so a
// platform is never held to a check it cannot perform; devices whose
// platform is unknown must meet all of them.
func DefaultCompliance() CompliancePolicy {
	desktop := []string{"macos", "windows", "linux", "server", "virtual_machine", "raspberry_pi"}
	mobile := []string{"ios", "ipados", "ios_supervised", "ios_jailbroken", "android"}
	return CompliancePolicy{Revision: 1, StaleAfter: 7 * 24 * time.Hour, Requirements: []Requirement{
		{Key: "disk.encryption", Platforms: desktop},
		{Key: "passcode.set", Platforms: mobile},
		{Key: "jailbreak.indicators", Platforms: mobile},
		{Key: "system.integrity_protection", Platforms: []string{"macos"}},
		{Key: "gatekeeper.enabled", Platforms: []string{"macos"}},
	}}
}

// Evaluate returns compliance for the observations of a device on platform.
func (p CompliancePolicy) Evaluate(obs []c.Observation, lastAt *time.Time, now time.Time, platform string) (c.ComplianceStatus, []c.Reason) {
	if lastAt == nil || len(obs) == 0 {
		return c.ComplianceUnknown, []c.Reason{{Layer: "posture", Code: "posture_unknown", Message: "no posture has been reported"}}
	}
	if p.StaleAfter > 0 && now.Sub(*lastAt) > p.StaleAfter {
		return c.ComplianceStale, []c.Reason{{Layer: "posture", Code: "posture_stale", Message: "the last posture report is stale"}}
	}
	if r := Unmet(obs, ForPlatform(p.Requirements, platform), now); len(r) > 0 {
		for _, x := range r {
			if x.Code == "posture_failed" {
				return c.ComplianceNonCompliant, r
			}
		}
		return c.ComplianceUnknown, r
	}
	return c.ComplianceCompliant, nil
}

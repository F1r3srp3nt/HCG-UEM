// Package trust holds the configurable device trust classification catalog.
//
// A classification is an ELIGIBILITY attribute, never an authorization
// grant. Policies name the exact classifications they accept; there is no
// "rank ≥ N" shortcut anywhere, so a higher tier never implicitly inherits
// what a lower tier is allowed to do. The Tier number is for display and
// ordering only.
//
// The catalog is data. It is versioned (Revision) and changes go through an
// independent approval in the HCG UEM Service; nothing here is hardcoded
// into decisions.
package trust

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

// Classification is one configurable trust classification.
type Classification struct {
	Key         string `json:"key"`
	Tier        int    `json:"tier"` // display/order only — NEVER used for implication
	Name        string `json:"name"`
	Description string `json:"description"`
	// Assignable is false for the implicit "unregistered" classification.
	Assignable bool `json:"assignable"`
	// RequiresApproval: assigning it needs MinApprovals independent approvers.
	RequiresApproval bool `json:"requiresApproval"`
	MinApprovals     int  `json:"minApprovals"`
	// MinKeyAssurance the device's active credential must have.
	MinKeyAssurance c.KeyAssurance `json:"minKeyAssurance"`
	// AllowedCategories: empty means any category.
	AllowedCategories []c.DeviceCategory `json:"allowedCategories,omitempty"`
	// AllowedEnvironments: empty means any environment.
	AllowedEnvironments []c.Environment `json:"allowedEnvironments,omitempty"`
	AllowVirtual        bool            `json:"allowVirtual"`
	AllowJailbroken     bool            `json:"allowJailbroken"`
	AllowExperimental   bool            `json:"allowExperimental"`
	// MaxPostureAge: posture must be at least this fresh (0 = not required).
	MaxPostureAge Duration `json:"maxPostureAge,omitempty"`
	// RequiredCompliance: device compliance must be "compliant".
	RequiredCompliance bool `json:"requiredCompliance"`
}

// Duration is a time.Duration that marshals as a Go duration string.
type Duration time.Duration

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// Catalog is the versioned set of classifications.
type Catalog struct {
	Revision        int64            `json:"revision"`
	Classifications []Classification `json:"classifications"`
}

// Unregistered is the implicit classification of a device with no trust.
const Unregistered = "unregistered"

// DefaultCatalog is the INITIAL PROPOSED catalog (tiers 0–5). Administrators
// replace it through an approved catalog change. Minimum key assurance for
// Sovereign is hardware_admin_confirmed only because no hardware attestation
// provider is implemented yet; raising it to hardware_attested is listed in
// docs/FOUNDER-DECISIONS.md.
func DefaultCatalog() Catalog {
	return Catalog{Revision: 1, Classifications: []Classification{
		{Key: "sovereign", Tier: 5, Name: "Sovereign Device",
			Description: "Founder-controlled device eligible for critical governance, sensitive infrastructure access and privileged administrative operations.",
			Assignable:  true, RequiresApproval: true, MinApprovals: 1,
			MinKeyAssurance:     c.AssuranceHardwareAdminConfirmed,
			AllowedCategories:   []c.DeviceCategory{c.CategoryComputer, c.CategoryMobile, c.CategoryTablet},
			AllowedEnvironments: []c.Environment{c.EnvProduction},
			MaxPostureAge:       Duration(24 * time.Hour), RequiredCompliance: true},
		{Key: "administrative", Tier: 4, Name: "Administrative Device",
			Description: "Explicitly approved device eligible for system administration.",
			Assignable:  true, RequiresApproval: true, MinApprovals: 1,
			MinKeyAssurance:     c.AssuranceHardwareClaimed,
			AllowedCategories:   []c.DeviceCategory{c.CategoryComputer, c.CategoryMobile, c.CategoryTablet, c.CategoryServer},
			AllowedEnvironments: []c.Environment{c.EnvProduction, c.EnvStaging, c.EnvDevelopment},
			MaxPostureAge:       Duration(72 * time.Hour), RequiredCompliance: true},
		{Key: "development", Tier: 3, Name: "Development Device",
			Description: "Engineering, testing, debugging, experimental and research environments.",
			Assignable:  true, RequiresApproval: true, MinApprovals: 1,
			MinKeyAssurance: c.AssuranceSoftware, AllowVirtual: true, AllowJailbroken: true, AllowExperimental: true},
		{Key: "managed", Tier: 2, Name: "Managed Device",
			Description: "Organizational and employee devices subject to managed endpoint policies.",
			Assignable:  true, RequiresApproval: true, MinApprovals: 1,
			MinKeyAssurance: c.AssuranceSoftware, AllowVirtual: true,
			MaxPostureAge: Duration(7 * 24 * time.Hour)},
		{Key: "personal", Tier: 1, Name: "Personal Device",
			Description: "Registered personal device eligible for standard user functionality.",
			Assignable:  true, RequiresApproval: false,
			MinKeyAssurance: c.AssuranceSoftware, AllowVirtual: true},
		{Key: Unregistered, Tier: 0, Name: "Unregistered Device",
			Description: "Device without established HCG device trust.", Assignable: false},
	}}
}

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,40}$`)

// Validate checks catalog consistency.
func (cat Catalog) Validate() error {
	seen := map[string]bool{}
	hasUnreg := false
	for _, cl := range cat.Classifications {
		if !keyRe.MatchString(cl.Key) {
			return fmt.Errorf("classification key %q is invalid", cl.Key)
		}
		if seen[cl.Key] {
			return fmt.Errorf("duplicate classification %q", cl.Key)
		}
		seen[cl.Key] = true
		if cl.Key == Unregistered {
			hasUnreg = true
			if cl.Assignable {
				return errors.New("the unregistered classification cannot be assignable")
			}
		}
		if cl.RequiresApproval && cl.MinApprovals < 1 {
			return fmt.Errorf("classification %q requires approval but has no approver count", cl.Key)
		}
		if cl.Name == "" {
			return fmt.Errorf("classification %q needs a name", cl.Key)
		}
	}
	if !hasUnreg {
		return errors.New("the catalog must contain the unregistered classification")
	}
	return nil
}

// Get returns a classification by key.
func (cat Catalog) Get(key string) (Classification, bool) {
	for _, cl := range cat.Classifications {
		if cl.Key == key {
			return cl, true
		}
	}
	return Classification{}, false
}

// Facts are the device facts an eligibility check needs.
type Facts struct {
	Category     c.DeviceCategory
	Environment  c.Environment
	Virtual      bool
	Jailbroken   bool
	Experimental bool
	KeyAssurance c.KeyAssurance
	PostureAt    *time.Time
	Compliance   c.ComplianceStatus
	Now          time.Time
}

// Unmet lists every requirement of classification key the device does not
// currently meet. An empty result means the device is eligible. Eligibility
// is re-checked at decision time, so a device that drifts out of
// compliance loses eligibility without any record change.
func (cat Catalog) Unmet(key string, f Facts) []c.Reason {
	cl, ok := cat.Get(key)
	if !ok {
		return []c.Reason{{Layer: "classification", Code: "unknown_classification", Message: "the device's classification is not in the current catalog"}}
	}
	var out []c.Reason
	add := func(code, msg string) { out = append(out, c.Reason{Layer: "classification", Code: code, Message: msg}) }
	if !cl.Assignable {
		add("not_trusted", "the device has no established HCG device trust")
		return out
	}
	if len(cl.AllowedCategories) > 0 && !containsCat(cl.AllowedCategories, f.Category) {
		add("category_not_eligible", fmt.Sprintf("%s devices are not eligible for %s", f.Category, cl.Name))
	}
	if len(cl.AllowedEnvironments) > 0 && !containsEnv(cl.AllowedEnvironments, f.Environment) {
		add("environment_not_eligible", fmt.Sprintf("the %s environment is not eligible for %s", f.Environment, cl.Name))
	}
	if f.Virtual && !cl.AllowVirtual {
		add("virtual_not_eligible", "virtual machines are not eligible for "+cl.Name)
	}
	if f.Jailbroken && !cl.AllowJailbroken {
		add("jailbroken_not_eligible", "jailbroken or rooted devices are not eligible for "+cl.Name)
	}
	if f.Experimental && !cl.AllowExperimental {
		add("experimental_not_eligible", "experimental devices are not eligible for "+cl.Name)
	}
	if c.AssuranceRank(f.KeyAssurance) < c.AssuranceRank(cl.MinKeyAssurance) {
		add("key_assurance_insufficient", fmt.Sprintf("%s requires key assurance %s; the credential has %s", cl.Name, cl.MinKeyAssurance, f.KeyAssurance))
	}
	if cl.MaxPostureAge > 0 && (f.PostureAt == nil || f.Now.Sub(*f.PostureAt) > time.Duration(cl.MaxPostureAge)) {
		add("posture_stale", fmt.Sprintf("%s requires a posture report within %s", cl.Name, time.Duration(cl.MaxPostureAge)))
	}
	if cl.RequiredCompliance && f.Compliance != c.ComplianceCompliant {
		add("not_compliant", fmt.Sprintf("%s requires a compliant device (currently %s)", cl.Name, f.Compliance))
	}
	return out
}

func containsCat(l []c.DeviceCategory, v c.DeviceCategory) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func containsEnv(l []c.Environment, v c.Environment) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

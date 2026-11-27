// Package config loads the HCG UEM Service configuration file
// (hcg.uem.config/1). The file never contains secrets: HCG Connect is a
// public OAuth issuer, the Ecosystem API is called with each caller's own
// token, and development tokens are refused outside development.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
	"github.com/f1r3srp3nt/hcg-uem/internal/connect"
)

// Contract is the configuration contract identifier.
const Contract = "hcg.uem.config/1"

// DevIdentity is a development token's identity.
type DevIdentity struct {
	Subject string `json:"subject"`
	Email   string `json:"email,omitempty"`
	AAL     string `json:"aal,omitempty"`
}

// Connect configures human identity and authorization.
type Connect struct {
	// Mode: "jwks" (HCG Connect) or "development" (static tokens; refused in production/staging).
	Mode              string                  `json:"mode"`
	Issuer            string                  `json:"issuer"`
	JWKSURL           string                  `json:"jwksUrl"`
	TrustedClients    []connect.TrustedClient `json:"trustedClients"`
	EcosystemAPI      string                  `json:"ecosystemApi"`
	DevelopmentTokens map[string]DevIdentity  `json:"developmentTokens,omitempty"`
	DevelopmentGrants []connect.DevGrant      `json:"developmentGrants,omitempty"`
}

// Integrations configures optional consumer interfaces.
type Integrations struct {
	DeviceStatus DeviceStatus `json:"deviceStatus"`
}

// DeviceStatus configures the DRAFT read-only hcg.uem.device-status/1
// interface. It cannot be enabled in production until founder review (F14).
type DeviceStatus struct {
	Enabled bool `json:"enabled"`
	// AllowedApps: HCG Connect app names (trustedClients[].app) that may read it. Empty = any trusted client.
	AllowedApps []string `json:"allowedApps,omitempty"`
	TTLSeconds  int      `json:"ttlSeconds,omitempty"`
}

// File is the configuration document.
type File struct {
	Contract          string                     `json:"contract"`
	Environment       c.Environment              `json:"environment"`
	Listen            string                     `json:"listen"`
	DataDir           string                     `json:"dataDir"`
	TLSCertFile       string                     `json:"tlsCertFile,omitempty"`
	TLSKeyFile        string                     `json:"tlsKeyFile,omitempty"`
	TrustProxyHeaders bool                       `json:"trustProxyHeaders"`
	Console           bool                       `json:"console"`
	HCGConnect        Connect                    `json:"hcgConnect"`
	AdminOrganization string                     `json:"adminOrganization,omitempty"`
	Integrations      Integrations               `json:"integrations"`
	Features          map[string]connect.Feature `json:"features"`
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Load reads and validates a configuration file.
func Load(path string) (File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, f.Validate()
}

// Validate checks the configuration for unsafe combinations.
func (f File) Validate() error {
	if f.Contract != Contract {
		return fmt.Errorf("configuration contract must be %s", Contract)
	}
	if !f.Environment.Valid() {
		return errors.New("environment must be development, staging or production")
	}
	if f.Listen == "" || f.DataDir == "" {
		return errors.New("listen and dataDir are required")
	}
	switch f.HCGConnect.Mode {
	case "jwks":
		if f.HCGConnect.Issuer == "" || f.HCGConnect.JWKSURL == "" || f.HCGConnect.EcosystemAPI == "" {
			return errors.New("hcgConnect.issuer, jwksUrl and ecosystemApi are required in jwks mode")
		}
		if len(f.HCGConnect.DevelopmentTokens) > 0 || len(f.HCGConnect.DevelopmentGrants) > 0 {
			return errors.New("development tokens/grants are not allowed in jwks mode")
		}
	case "development":
		if f.Environment != c.EnvDevelopment {
			return errors.New("development identity mode is only allowed in the development environment")
		}
	default:
		return errors.New(`hcgConnect.mode must be "jwks" or "development"`)
	}
	if f.AdminOrganization != "" && !uuidRe.MatchString(f.AdminOrganization) {
		return errors.New("adminOrganization must be an HCG organisation UUID")
	}
	for op, ft := range f.Features {
		if ft.ProductID == "" || ft.FeatureKey == "" {
			return fmt.Errorf("feature mapping for %s needs productId and featureKey", op)
		}
	}
	if f.Integrations.DeviceStatus.Enabled && f.Environment == c.EnvProduction {
		return errors.New("integrations.deviceStatus is a draft interface and cannot be enabled in production before founder review (F14)")
	}
	if t := f.Integrations.DeviceStatus.TTLSeconds; t < 0 || t > 300 {
		return errors.New("integrations.deviceStatus.ttlSeconds must be between 1 and 300")
	}
	if (f.TLSCertFile == "") != (f.TLSKeyFile == "") {
		return errors.New("tlsCertFile and tlsKeyFile must be set together")
	}
	return nil
}

package capabilities

import "testing"

func TestRegistryComplete(t *testing.T) {
	want := []string{DeviceIdentity, HardwareKeys, Attestation, Posture, SoftwareInv, ConfigMgmt, UpdateMgmt, RemoteDiag, MDM, RemoteLockWipe}
	for _, p := range Registry() {
		for _, k := range want {
			if e, ok := p.Capabilities[k]; !ok || e.Notes == "" || e.Level == "" {
				t.Fatalf("%s missing %s", p.Key, k)
			}
		}
	}
	// Standard iOS must not claim device management.
	for _, p := range Registry() {
		if p.Key == "ios" {
			if p.Capabilities[ConfigMgmt].Level == Supported || p.Capabilities[SoftwareInv].Level != Unsupported {
				t.Fatal("standard iOS overclaims management")
			}
		}
	}
	if !Known("macos") || Known("amiga") {
		t.Fatal("Known")
	}
}

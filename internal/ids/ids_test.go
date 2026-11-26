package ids

import "testing"

func TestDeviceIDFormatAndUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		id := NewDeviceID()
		if !ValidDeviceID(id) {
			t.Fatalf("invalid id %q", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "hcgd_", "hcgd_ABCDEFGHIJKLMNOPQRSTUVWXYZ", "cred_" + Random(), "hcgd_" + Random() + "x"} {
		if ValidDeviceID(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}

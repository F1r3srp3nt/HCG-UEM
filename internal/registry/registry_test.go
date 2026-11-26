package registry

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/f1r3srp3nt/hcg-uem/internal/policy"
	"github.com/f1r3srp3nt/hcg-uem/internal/posture"
	"github.com/f1r3srp3nt/hcg-uem/internal/trust"
)

func TestFileStoreRoundTripAndPermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "registry.json")
	fs := FileStore{Path: p}
	if _, err := fs.Load(); err != ErrNoState {
		t.Fatalf("expected ErrNoState, got %v", err)
	}
	st := NewState(trust.DefaultCatalog(), policy.DefaultSet(), posture.DefaultCompliance())
	st.Fingerprints["abc"] = "hcgd_x"
	if err := fs.Save(st); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(p)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", info.Mode().Perm())
	}
	back, err := fs.Load()
	if err != nil || back.Fingerprints["abc"] != "hcgd_x" || len(back.Policies.Rules) != len(st.Policies.Rules) {
		t.Fatalf("%v", err)
	}
	os.WriteFile(p, []byte(`{"schema":"other"}`), 0o600)
	if _, err := fs.Load(); err == nil {
		t.Fatal("wrong schema accepted")
	}
}

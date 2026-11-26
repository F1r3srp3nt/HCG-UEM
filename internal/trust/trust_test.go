package trust

import (
	"encoding/json"
	"testing"
	"time"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

func TestDefaultCatalogValid(t *testing.T) {
	cat := DefaultCatalog()
	if err := cat.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"sovereign", "administrative"} {
		cl, _ := cat.Get(k)
		if !cl.RequiresApproval || cl.AllowVirtual || cl.AllowJailbroken || cl.AllowExperimental {
			t.Fatalf("%s must require approval and exclude VMs, jailbroken and experimental devices", k)
		}
	}
	b, _ := json.Marshal(cat)
	var back Catalog
	if err := json.Unmarshal(b, &back); err != nil || back.Classifications[0].MaxPostureAge != cat.Classifications[0].MaxPostureAge {
		t.Fatalf("round trip: %v", err)
	}
}

func TestEligibility(t *testing.T) {
	cat := DefaultCatalog()
	now := time.Now()
	fresh := now.Add(-time.Hour)
	good := Facts{Category: c.CategoryComputer, Environment: c.EnvProduction, KeyAssurance: c.AssuranceHardwareAdminConfirmed,
		PostureAt: &fresh, Compliance: c.ComplianceCompliant, Now: now}
	if r := cat.Unmet("sovereign", good); len(r) != 0 {
		t.Fatalf("eligible device refused: %v", r)
	}
	vm := good
	vm.Virtual = true
	vm.Category = c.CategoryVirtualMachine
	if len(cat.Unmet("sovereign", vm)) == 0 || len(cat.Unmet("administrative", vm)) == 0 {
		t.Fatal("VM eligible for production admin")
	}
	jb := good
	jb.Jailbroken = true
	if len(cat.Unmet("sovereign", jb)) == 0 {
		t.Fatal("jailbroken device eligible for sovereign")
	}
	sw := good
	sw.KeyAssurance = c.AssuranceHardwareClaimed
	if len(cat.Unmet("sovereign", sw)) == 0 {
		t.Fatal("unconfirmed hardware claim eligible for sovereign")
	}
	stale := good
	old := now.Add(-48 * time.Hour)
	stale.PostureAt = &old
	if len(cat.Unmet("sovereign", stale)) == 0 {
		t.Fatal("stale posture accepted")
	}
	if len(cat.Unmet(Unregistered, good)) == 0 {
		t.Fatal("unregistered treated as trusted")
	}
}

func TestValidateRejectsBadCatalogs(t *testing.T) {
	cat := DefaultCatalog()
	cat.Classifications = append(cat.Classifications, cat.Classifications[0])
	if cat.Validate() == nil {
		t.Fatal("duplicate accepted")
	}
	cat = DefaultCatalog()
	cat.Classifications = cat.Classifications[:5]
	if cat.Validate() == nil {
		t.Fatal("missing unregistered accepted")
	}
}

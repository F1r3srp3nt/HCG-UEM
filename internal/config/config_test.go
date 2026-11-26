package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExamplesLoad(t *testing.T) {
	for _, f := range []string{"development.example.json", "production.example.json"} {
		if _, err := Load(filepath.Join("..", "..", "config", f)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}

func TestUnsafeCombinationsRejected(t *testing.T) {
	b, _ := os.ReadFile("../../config/development.example.json")
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	// Development identity mode outside development.
	if _, err := Load(write(strings.Replace(string(b), `"environment": "development"`, `"environment": "production"`, 1))); err == nil {
		t.Fatal("development tokens accepted in production")
	}
	// Unknown fields (typos in security settings) are refused.
	if _, err := Load(write(strings.Replace(string(b), `"console": true`, `"console": true, "allowEverything": true`, 1))); err == nil {
		t.Fatal("unknown field accepted")
	}
}

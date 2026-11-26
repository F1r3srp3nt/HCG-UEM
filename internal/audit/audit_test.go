package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	c "github.com/f1r3srp3nt/hcg-uem/contracts/v1"
)

func TestChainDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := l.Append(Record{Actor: c.Actor{Kind: c.ActorSystem, ID: "hcg.uem"}, Action: "test.event", Target: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	if l2, err := OpenFile(p); err != nil {
		t.Fatalf("reopen: %v", err)
	} else {
		if seq, _ := l2.Head(); seq != 5 {
			t.Fatalf("head %d", seq)
		}
		l2.Close()
	}
	b, _ := os.ReadFile(p)
	tampered := strings.Replace(string(b), `"target":"x"`, `"target":"y"`, 1)
	os.WriteFile(p, []byte(tampered), 0o600)
	if _, err := OpenFile(p); err == nil {
		t.Fatal("tampered log accepted")
	}
	// Deleting a middle record is detected.
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	os.WriteFile(p, []byte(strings.Join(append(lines[:2:2], lines[3:]...), "\n")+"\n"), 0o600)
	if _, err := OpenFile(p); err == nil {
		t.Fatal("log with deleted record accepted")
	}
}

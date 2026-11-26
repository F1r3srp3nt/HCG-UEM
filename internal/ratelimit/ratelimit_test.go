package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(3, time.Minute)
	l.SetClock(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatal("refused early")
		}
	}
	if l.Allow("a") {
		t.Fatal("allowed over limit")
	}
	if !l.Allow("b") {
		t.Fatal("keys not independent")
	}
	now = now.Add(61 * time.Second)
	if !l.Allow("a") {
		t.Fatal("window did not reset")
	}
}

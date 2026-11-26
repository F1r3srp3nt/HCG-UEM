// Package ratelimit is a small fixed-window failure/attempt limiter keyed by
// an arbitrary string (client IP, enrollment code ID, subject).
package ratelimit

import (
	"sync"
	"time"
)

// Limiter allows at most Max events per Window per key.
type Limiter struct {
	Max    int
	Window time.Duration
	mu     sync.Mutex
	hits   map[string][]time.Time
	now    func() time.Time
}

// New returns a limiter.
func New(max int, window time.Duration) *Limiter {
	return &Limiter{Max: max, Window: window, hits: map[string][]time.Time{}, now: time.Now}
}

// SetClock overrides the clock (tests).
func (l *Limiter) SetClock(now func() time.Time) { l.now = now }

// Allow records an attempt for key and reports whether it is within limits.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cut := now.Add(-l.Window)
	h := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cut) {
			h = append(h, t)
		}
	}
	if len(h) >= l.Max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	if len(l.hits) > 100000 { // bound memory: drop stale keys
		for k, v := range l.hits {
			if len(v) == 0 || !v[len(v)-1].After(cut) {
				delete(l.hits, k)
			}
		}
	}
	return true
}

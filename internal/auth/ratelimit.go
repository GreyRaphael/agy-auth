package auth

import (
	"math"
	"sync"
	"time"
)

const pruneThreshold = 256

// RateLimiter implements a per-client sliding-window login failure limiter.
type RateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	now         func() time.Time
	buckets     map[string][]time.Time
}

// NewRateLimiter creates a limiter allowing maxFailures within window before blocking.
func NewRateLimiter(maxFailures int, window time.Duration) *RateLimiter {
	if maxFailures < 1 {
		maxFailures = 1
	}
	if window < time.Second {
		window = time.Second
	}
	return &RateLimiter{
		maxFailures: maxFailures,
		window:      window,
		now:         time.Now,
		buckets:     make(map[string][]time.Time),
	}
}

// Check reports whether key may attempt authentication. When disallowed, retryAfterSeconds >= 1.
func (rl *RateLimiter) Check(key string) (allowed bool, retryAfterSeconds int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	ts := rl.activeLocked(key, now)
	if len(ts) < rl.maxFailures {
		return true, 0
	}
	remaining := ts[0].Add(rl.window).Sub(now)
	secs := int(math.Ceil(remaining.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return false, secs
}

// RecordFailure appends a failed attempt timestamp for key.
func (rl *RateLimiter) RecordFailure(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	ts := rl.activeLocked(key, now)
	ts = append(ts, now)
	rl.buckets[key] = ts
	if len(rl.buckets) > pruneThreshold {
		rl.pruneLocked(now)
	}
}

// Reset clears recorded failures for key after a successful login.
func (rl *RateLimiter) Reset(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.buckets, key)
}

func (rl *RateLimiter) activeLocked(key string, now time.Time) []time.Time {
	existing := rl.buckets[key]
	if len(existing) == 0 {
		return nil
	}
	cutoff := now.Add(-rl.window)
	kept := existing[:0]
	for _, t := range existing {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(rl.buckets, key)
		return nil
	}
	rl.buckets[key] = kept
	return kept
}

func (rl *RateLimiter) pruneLocked(now time.Time) {
	for k := range rl.buckets {
		rl.activeLocked(k, now)
	}
}

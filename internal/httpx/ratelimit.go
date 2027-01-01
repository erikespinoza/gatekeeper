package httpx

import (
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultRateLimitPerSec is intentionally high so normal interactive SSH
	// and browser sessions are never throttled.
	DefaultRateLimitPerSec = 30.0
	// DefaultRateLimitBurst allows short bursts (e.g., parallel SSH sessions).
	DefaultRateLimitBurst = 60.0

	maxTrackedClients = 16384
	idleBucketTTL     = 5 * time.Minute
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter implements a bounded, zero-dependency per-IP token bucket.
type RateLimiter struct {
	rate  float64
	burst float64
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

// NewRateLimiter constructs a RateLimiter allowing rate requests/sec with
// burst capacity per client IP.
func NewRateLimiter(rate, burst float64) *RateLimiter {
	if rate <= 0 {
		rate = DefaultRateLimitPerSec
	}
	if burst <= 0 {
		burst = DefaultRateLimitBurst
	}
	return &RateLimiter{
		rate:    rate,
		burst:   burst,
		now:     time.Now,
		buckets: make(map[string]*tokenBucket),
	}
}

// Allow reports whether a request from key (typically client IP) is permitted.
func (rl *RateLimiter) Allow(key string) bool {
	if rl == nil {
		return true
	}
	now := rl.now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= maxTrackedClients {
			for k, existing := range rl.buckets {
				if now.Sub(existing.lastSeen) > idleBucketTTL {
					delete(rl.buckets, k)
				}
			}
			if len(rl.buckets) >= maxTrackedClients {
				// Evict the oldest bucket instead of blocking all new IPs globally.
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, existing := range rl.buckets {
					if first || existing.lastSeen.Before(oldestTime) {
						first = false
						oldestKey = k
						oldestTime = existing.lastSeen
					}
				}
				if !first {
					delete(rl.buckets, oldestKey)
				}
			}
		}
		rl.buckets[key] = &tokenBucket{
			tokens:   rl.burst - 1,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * rl.rate
		if b.tokens > rl.burst {
			b.tokens = rl.burst
		}
	}
	b.lastSeen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Wrap protects next with per-IP rate limiting, returning 429 Too Many Requests
// with Retry-After: 1 when the bucket is exhausted.
func (rl *RateLimiter) Wrap(clientIP func(*http.Request) string, next http.HandlerFunc) http.HandlerFunc {
	if rl == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var ip string
		if clientIP != nil {
			ip = clientIP(r)
		} else {
			_, ip = remoteAddrIP(r.RemoteAddr)
		}
		if !rl.Allow(ip) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

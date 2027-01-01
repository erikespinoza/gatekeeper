package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiter_AllowAndRefill(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(2, 3)
	rl.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !rl.Allow("1.2.3.4") {
			t.Fatalf("burst request %d unexpectedly denied", i+1)
		}
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("4th request without refill should be denied")
	}
	if !rl.Allow("5.6.7.8") {
		t.Fatal("separate IP should have its own bucket")
	}

	now = now.Add(500 * time.Millisecond) // refills 1 token at 2/s
	if !rl.Allow("1.2.3.4") {
		t.Fatal("expected request allowed after token refill")
	}
}

func TestRateLimiter_WrapReturns429(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	h := rl.Wrap(func(r *http.Request) string { return "10.0.0.1" }, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec1 := httptest.NewRecorder()
	h(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rec1.Code)
	}
	rec2 := httptest.NewRecorder()
	h(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec2.Code)
	}
	if rec2.Header().Get("Retry-After") != "1" {
		t.Fatalf("missing Retry-After: 1 header")
	}
}

func TestRateLimiter_EvictsOldestWhenFull(t *testing.T) {
	now := time.Now()
	rl := NewRateLimiter(10, 10)
	rl.now = func() time.Time { return now }

	for i := 0; i < maxTrackedClients; i++ {
		rl.buckets[fmt.Sprintf("10.0.%d.%d", i/256, i%256)] = &tokenBucket{
			tokens:   10,
			lastSeen: now.Add(time.Duration(i) * time.Millisecond),
		}
	}
	if !rl.Allow("203.0.113.1") {
		t.Fatal("new legitimate IP should evict oldest bucket instead of failing globally")
	}
	if _, ok := rl.buckets["10.0.0.0"]; ok {
		t.Fatal("expected oldest bucket 10.0.0.0 to be evicted")
	}
}

func TestRateLimiter_WrapStripsRemotePort(t *testing.T) {
	rl := NewRateLimiter(1, 1)
	h := rl.Wrap(nil, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = "198.51.100.7:12345"
	rec1 := httptest.NewRecorder()
	h(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rec1.Code)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "198.51.100.7:54321"
	rec2 := httptest.NewRecorder()
	h(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second request from same IP different port status = %d, want 429", rec2.Code)
	}
}

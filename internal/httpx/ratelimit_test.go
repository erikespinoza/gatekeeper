package httpx

import (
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

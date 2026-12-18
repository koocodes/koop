package breaker

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestBreakerDuplicateMutatingAndWindowReset(t *testing.T) {
	br := New(Config{
		WindowSec:     60,
		MaxDuplicates: 5,
		MaxRequests:   120,
	})

	// 5 identical mutating POSTs are allowed.
	for i := int64(0); i < 5; i++ {
		d := br.CheckAndRecord(1000+i, "POST", "/v1/refunds", "", []byte(`{"amount":50}`))
		if !d.Allowed {
			t.Fatalf("attempt %d unexpectedly tripped: %+v", i, d)
		}
	}

	// 6th duplicate trips with duplicate_mutating_request and retry-after.
	tripped := br.CheckAndRecord(1010, "POST", "/v1/refunds", "", []byte(`{"amount":50}`))
	if tripped.Allowed {
		t.Fatalf("expected 6th duplicate to trip")
	}
	if tripped.Reason != TripDuplicateMutatingRequest {
		t.Fatalf("expected reason %q, got %q", TripDuplicateMutatingRequest, tripped.Reason)
	}
	if tripped.RetryAfterSec < 50 {
		t.Fatalf("expected RetryAfterSec >= 50, got %d", tripped.RetryAfterSec)
	}

	// Rejection was NOT recorded: different payload or query is still allowed.
	if d := br.CheckAndRecord(1010, "POST", "/v1/refunds", "", []byte(`{"amount":51}`)); !d.Allowed {
		t.Fatalf("expected different payload to be allowed: %+v", d)
	}
	if d := br.CheckAndRecord(1010, "POST", "/v1/refunds", "?id=2", []byte(`{"amount":50}`)); !d.Allowed {
		t.Fatalf("expected different query to be allowed: %+v", d)
	}

	// Advance past window expiry of oldest entries (1000 + 60 < 1065).
	for i := 0; i < 5; i++ {
		if d := br.CheckAndRecord(1065, "POST", "/v1/refunds", "", []byte(`{"amount":50}`)); !d.Allowed {
			t.Fatalf("post-window attempt %d unexpectedly tripped: %+v", i, d)
		}
	}
	trippedAgain := br.CheckAndRecord(1065, "POST", "/v1/refunds", "", []byte(`{"amount":50}`))
	if trippedAgain.Allowed || trippedAgain.Reason != TripDuplicateMutatingRequest {
		t.Fatalf("expected duplicate trip after window reset, got %+v", trippedAgain)
	}
}

func TestBreakerExemptsGETFromDuplicatesEnforcesRateLimit(t *testing.T) {
	br := New(Config{
		WindowSec:     30,
		MaxDuplicates: 2,
		MaxRequests:   6,
	})

	if br.NeedsBody("GET") || br.NeedsBody("HEAD") {
		t.Fatalf("GET/HEAD should not need body")
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if !br.NeedsBody(m) {
			t.Fatalf("%s should need body", m)
		}
	}

	// Identical GET polling passes beyond max_duplicates up to max_requests.
	for i := 0; i < 6; i++ {
		if d := br.CheckAndRecord(500, "GET", "/v1/charges", "?limit=10", nil); !d.Allowed {
			t.Fatalf("GET attempt %d unexpectedly tripped: %+v", i, d)
		}
	}

	rateTrip := br.CheckAndRecord(510, "GET", "/v1/charges", "?limit=10", nil)
	if rateTrip.Allowed || rateTrip.Reason != TripRateLimitExceeded {
		t.Fatalf("expected rate_limit_exceeded trip, got %+v", rateTrip)
	}
	if rateTrip.RetryAfterSec != 21 {
		t.Fatalf("expected RetryAfterSec=21, got %d", rateTrip.RetryAfterSec)
	}

	// Once window expires, traffic resumes cleanly.
	if d := br.CheckAndRecord(531, "GET", "/v1/charges", "?limit=10", nil); !d.Allowed {
		t.Fatalf("expected GET after window expiry to succeed: %+v", d)
	}
}

func TestBreakerConcurrentWorkersEnforceExactLimits(t *testing.T) {
	br := New(Config{
		WindowSec:     60,
		MaxDuplicates: 10,
		MaxRequests:   20,
	})

	var allowedCnt atomic.Uint32
	var trippedCnt atomic.Uint32
	var wg sync.WaitGroup

	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if br.CheckAndRecord(2000, "POST", "/v1/pay", "", []byte("same")).Allowed {
					allowedCnt.Add(1)
				} else {
					trippedCnt.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	if got := allowedCnt.Load(); got != 10 {
		t.Fatalf("expected 10 allowed, got %d", got)
	}
	if got := trippedCnt.Load(); got != 22 {
		t.Fatalf("expected 22 tripped, got %d", got)
	}
}

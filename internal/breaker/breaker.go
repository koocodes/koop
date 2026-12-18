// Package breaker implements a thread-safe fixed-ring sliding-window circuit breaker.
package breaker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"sync"
)

// MaxRingCapacity caps the ring buffer size per breaker.
const MaxRingCapacity uint32 = 65536

// Config configures a sliding-window circuit breaker.
type Config struct {
	WindowSec     uint32 `json:"window_sec"`
	MaxDuplicates uint32 `json:"max_duplicates"`
	MaxRequests   uint32 `json:"max_requests"`
}

// DefaultConfig returns the default breaker configuration.
func DefaultConfig() Config {
	return Config{
		WindowSec:     60,
		MaxDuplicates: 5,
		MaxRequests:   120,
	}
}

// UnmarshalJSON applies default breaker limits before decoding JSON fields so
// omitted fields keep defaults while explicit zeros override them for validation.
func (c *Config) UnmarshalJSON(data []byte) error {
	type rawConfig Config
	cfg := rawConfig(DefaultConfig())
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return err
	}
	if dec.More() {
		return &json.SyntaxError{Offset: dec.InputOffset()}
	}
	*c = Config(cfg)
	return nil
}

// TripReason describes why a circuit breaker tripped.
type TripReason string

const (
	TripDuplicateMutatingRequest TripReason = "duplicate_mutating_request"
	TripRateLimitExceeded        TripReason = "rate_limit_exceeded"
)

// Decision is the result of evaluating a request against a Breaker.
type Decision struct {
	Allowed       bool
	Reason        TripReason
	RetryAfterSec uint32
}

type entry struct {
	fingerprint uint64
	tsSec       int64
	isMutating  bool
}

// Breaker enforces per-service rate and duplicate-mutating-request limits
// over a sliding time window using a fixed ring buffer.
type Breaker struct {
	config  Config
	mu      sync.Mutex
	entries []entry
	head    int
	length  int
}

// New allocates a Breaker configured with cfg.
func New(cfg Config) *Breaker {
	capLen := max(int(cfg.MaxRequests), int(cfg.MaxDuplicates), 1)
	return &Breaker{
		config:  cfg,
		entries: make([]entry, capLen),
	}
}

// IsMutatingMethod reports whether method mutates upstream state.
func IsMutatingMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// Fingerprint computes a deterministic 64-bit digest over method, path, query, and body bytes.
func Fingerprint(method, upstreamPath, query string, body []byte) uint64 {
	h := sha256.New()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(upstreamPath))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(query))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return binary.LittleEndian.Uint64(sum[:8])
}

// NeedsBody reports whether duplicate detection requires buffering the request body.
func (b *Breaker) NeedsBody(method string) bool {
	return IsMutatingMethod(method) && b.config.MaxDuplicates > 0
}

// CheckAndRecord evaluates active entries within [nowSec - WindowSec, nowSec].
// Rejected requests are not recorded; allowed requests are appended to the ring.
func (b *Breaker) CheckAndRecord(nowSec int64, method, upstreamPath, query string, body []byte) Decision {
	isMut := IsMutatingMethod(method)
	var fp uint64
	if isMut && b.config.MaxDuplicates > 0 {
		fp = Fingerprint(method, upstreamPath, query, body)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	var activeCount uint32
	var dupCount uint32
	var hasOldestActive bool
	var oldestActiveTS int64
	var hasOldestDup bool
	var oldestDupTS int64

	win := uint64(b.config.WindowSec)
	for i := 0; i < b.length; i++ {
		e := b.entries[i]
		if nowSec > e.tsSec && uint64(nowSec)-uint64(e.tsSec) > win {
			continue
		}
		if activeCount < ^uint32(0) {
			activeCount++
		}
		if !hasOldestActive || e.tsSec < oldestActiveTS {
			oldestActiveTS = e.tsSec
			hasOldestActive = true
		}

		if isMut && e.isMutating && e.fingerprint == fp {
			if dupCount < ^uint32(0) {
				dupCount++
			}
			if !hasOldestDup || e.tsSec < oldestDupTS {
				oldestDupTS = e.tsSec
				hasOldestDup = true
			}
		}
	}

	if isMut && b.config.MaxDuplicates > 0 && dupCount >= b.config.MaxDuplicates {
		oldest := nowSec
		if hasOldestDup {
			oldest = oldestDupTS
		}
		return Decision{
			Allowed:       false,
			Reason:        TripDuplicateMutatingRequest,
			RetryAfterSec: computeRetryAfter(nowSec, oldest, b.config.WindowSec),
		}
	}

	if b.config.MaxRequests > 0 && activeCount >= b.config.MaxRequests {
		oldest := nowSec
		if hasOldestActive {
			oldest = oldestActiveTS
		}
		return Decision{
			Allowed:       false,
			Reason:        TripRateLimitExceeded,
			RetryAfterSec: computeRetryAfter(nowSec, oldest, b.config.WindowSec),
		}
	}

	b.entries[b.head] = entry{
		fingerprint: fp,
		tsSec:       nowSec,
		isMutating:  isMut,
	}
	b.head = (b.head + 1) % len(b.entries)
	if b.length < len(b.entries) {
		b.length++
	}

	return Decision{Allowed: true}
}

func computeRetryAfter(nowSec, oldestTS int64, windowSec uint32) uint32 {
	maxWait := int64(windowSec) + 1
	if nowSec < oldestTS {
		return uint32(maxWait)
	}
	elapsed := uint64(nowSec) - uint64(oldestTS)
	if elapsed >= uint64(maxWait) {
		return 1
	}
	rem := int64(uint64(maxWait) - elapsed)
	if rem < 1 {
		return 1
	}
	if rem > maxWait {
		return uint32(maxWait)
	}
	return uint32(rem)
}

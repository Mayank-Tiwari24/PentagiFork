// Package budget is the per-flow spend and loop-control kernel.
//
// One real PentagiFork scan burned 23.5M tokens across 862 requests, so
// autonomy without a hard budget is a cost incident waiting to happen.
// Limits here are mandatory: a zero or negative limit never means
// "unlimited", it falls back to the package defaults.
package budget

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	// ErrExceeded means a hard cap (tokens, requests, cost or wall time)
	// has been reached. The flow must stop or ask the operator.
	ErrExceeded = errors.New("budget: limit exceeded")
	// ErrNoProgress means no recorded progress inside the allowed window.
	ErrNoProgress = errors.New("budget: no progress inside the allowed window")
	// ErrDuplicateLoop means the same tool call keeps repeating.
	ErrDuplicateLoop = errors.New("budget: repeated identical tool calls")
)

// Defaults sized from observed usage: one full scan was ~23.5M tokens /
// 862 requests / $1.88. Defaults leave headroom for one deep scan while
// still stopping a runaway loop.
const (
	DefaultMaxTokens       int64         = 30_000_000
	DefaultMaxRequests     int           = 1_000
	DefaultMaxCostCents    int64         = 500 // $5.00
	DefaultMaxWall         time.Duration = 4 * time.Hour
	DefaultReservePercent  int           = 15
	DefaultDuplicateLimit  int           = 5
	DefaultNoProgressAfter time.Duration = 30 * time.Minute
)

// Limits caps one flow. Zero fields take the package defaults.
type Limits struct {
	MaxTokens    int64
	MaxRequests  int
	MaxCostCents int64
	MaxWall      time.Duration
	// ReservePercent of the token budget is held back for verification
	// and reporting; hunting may not consume it.
	ReservePercent int
	// DuplicateLimit is how many identical tool calls are tolerated
	// before the loop breaker trips.
	DuplicateLimit  int
	NoProgressAfter time.Duration
}

func (l Limits) withDefaults() Limits {
	if l.MaxTokens <= 0 {
		l.MaxTokens = DefaultMaxTokens
	}
	if l.MaxRequests <= 0 {
		l.MaxRequests = DefaultMaxRequests
	}
	if l.MaxCostCents <= 0 {
		l.MaxCostCents = DefaultMaxCostCents
	}
	if l.MaxWall <= 0 {
		l.MaxWall = DefaultMaxWall
	}
	if l.ReservePercent < 0 || l.ReservePercent >= 100 {
		l.ReservePercent = DefaultReservePercent
	}
	if l.DuplicateLimit <= 0 {
		l.DuplicateLimit = DefaultDuplicateLimit
	}
	if l.NoProgressAfter <= 0 {
		l.NoProgressAfter = DefaultNoProgressAfter
	}
	return l
}

// Phase distinguishes hunting spend from the reserved verification and
// reporting spend.
type Phase int

const (
	PhaseHunt Phase = iota
	PhaseVerifyReport
)

// Tracker accumulates spend for one flow. Safe for concurrent use.
type Tracker struct {
	mu           sync.Mutex
	limits       Limits
	startedAt    time.Time
	lastProgress time.Time
	tokens       int64
	requests     int
	costCents    int64
	toolCalls    map[string]int
	duplicates   int
}

// NewTracker starts a tracker at now with defaults applied to zero limits.
func NewTracker(limits Limits, now time.Time) *Tracker {
	return &Tracker{
		limits:       limits.withDefaults(),
		startedAt:    now,
		lastProgress: now,
		toolCalls:    make(map[string]int),
	}
}

// Limits returns the effective limits, defaults included.
func (t *Tracker) Limits() Limits { return t.limits }

// RecordRequest adds one model request's usage. It returns ErrExceeded
// when recording this request crosses a hard cap, so callers can stop
// before the next call instead of discovering the overrun later.
func (t *Tracker) RecordRequest(tokens int64, costCents int64, now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tokens < 0 {
		tokens = 0
	}
	if costCents < 0 {
		costCents = 0
	}
	t.tokens += tokens
	t.costCents += costCents
	t.requests++
	return t.checkLocked(PhaseVerifyReport, now)
}

// Check reports whether spend may continue in the given phase. Hunting
// stops at the reserve boundary; verification/reporting may use the full
// budget.
func (t *Tracker) Check(phase Phase, now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checkLocked(phase, now)
}

func (t *Tracker) checkLocked(phase Phase, now time.Time) error {
	tokenCap := t.limits.MaxTokens
	if phase == PhaseHunt {
		tokenCap = tokenCap * int64(100-t.limits.ReservePercent) / 100
	}
	switch {
	case t.tokens >= tokenCap:
		return fmt.Errorf("%w: tokens %d/%d", ErrExceeded, t.tokens, tokenCap)
	case t.requests >= t.limits.MaxRequests:
		return fmt.Errorf("%w: requests %d/%d", ErrExceeded, t.requests, t.limits.MaxRequests)
	case t.costCents >= t.limits.MaxCostCents:
		return fmt.Errorf("%w: cost %d/%d cents", ErrExceeded, t.costCents, t.limits.MaxCostCents)
	case now.Sub(t.startedAt) >= t.limits.MaxWall:
		return fmt.Errorf("%w: wall time %s/%s", ErrExceeded, now.Sub(t.startedAt), t.limits.MaxWall)
	}
	return nil
}

// RecordToolCall registers a tool invocation and returns ErrDuplicateLoop
// once the identical call has repeated past the duplicate limit. Arguments
// are hashed, never stored.
func (t *Tracker) RecordToolCall(name, arguments string) error {
	key := toolCallKey(name, arguments)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.toolCalls[key]++
	if t.toolCalls[key] > 1 {
		t.duplicates++
	}
	if t.toolCalls[key] > t.limits.DuplicateLimit {
		return fmt.Errorf("%w: %s called %d times with identical arguments",
			ErrDuplicateLoop, name, t.toolCalls[key])
	}
	return nil
}

// RecordProgress marks verified forward motion (new evidence, completed
// objective, verified finding). Tool calls alone are not progress.
func (t *Tracker) RecordProgress(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastProgress = now
}

// CheckProgress returns ErrNoProgress when nothing has progressed inside
// the allowed window.
func (t *Tracker) CheckProgress(now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Sub(t.lastProgress) >= t.limits.NoProgressAfter {
		return fmt.Errorf("%w: last progress %s ago", ErrNoProgress, now.Sub(t.lastProgress))
	}
	return nil
}

// Snapshot is a point-in-time view for logs, UI and benchmark reports.
type Snapshot struct {
	Tokens       int64
	Requests     int
	CostCents    int64
	Duplicates   int
	Elapsed      time.Duration
	TokenCapHunt int64
	TokenCapFull int64
}

func (t *Tracker) Snapshot(now time.Time) Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Snapshot{
		Tokens:       t.tokens,
		Requests:     t.requests,
		CostCents:    t.costCents,
		Duplicates:   t.duplicates,
		Elapsed:      now.Sub(t.startedAt),
		TokenCapHunt: t.limits.MaxTokens * int64(100-t.limits.ReservePercent) / 100,
		TokenCapFull: t.limits.MaxTokens,
	}
}

func toolCallKey(name, arguments string) string {
	normalized := strings.Join(strings.Fields(arguments), " ")
	sum := sha256.Sum256([]byte(name + "\x00" + normalized))
	return hex.EncodeToString(sum[:])
}

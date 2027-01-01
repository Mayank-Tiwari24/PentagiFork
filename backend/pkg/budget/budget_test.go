package budget

import (
	"errors"
	"testing"
	"time"
)

func TestBudget_DefaultsAreMandatory(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	tracker := NewTracker(Limits{}, now)
	limits := tracker.Limits()
	if limits.MaxTokens != DefaultMaxTokens || limits.MaxRequests != DefaultMaxRequests ||
		limits.MaxCostCents != DefaultMaxCostCents || limits.MaxWall != DefaultMaxWall {
		t.Fatalf("zero limits did not take defaults: %+v", limits)
	}
	if err := tracker.Check(PhaseHunt, now); err != nil {
		t.Fatalf("fresh tracker check = %v, want nil", err)
	}
}

func TestBudget_HuntReserveBoundary(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	tracker := NewTracker(Limits{
		MaxTokens:      1_000_000,
		MaxRequests:    100,
		MaxCostCents:   10_000,
		MaxWall:        time.Hour,
		ReservePercent: 20,
	}, now)

	// 800k is exactly the hunt cap (80% of 1M).
	if err := tracker.RecordRequest(800_000, 10, now); err != nil {
		t.Fatalf("record to hunt cap = %v, want nil (full budget not reached)", err)
	}
	if err := tracker.Check(PhaseHunt, now); !errors.Is(err, ErrExceeded) {
		t.Fatalf("hunt check at reserve boundary = %v, want ErrExceeded", err)
	}
	if err := tracker.Check(PhaseVerifyReport, now); err != nil {
		t.Fatalf("verify/report check inside reserve = %v, want nil", err)
	}
	if err := tracker.RecordRequest(200_000, 10, now); !errors.Is(err, ErrExceeded) {
		t.Fatalf("record to full cap = %v, want ErrExceeded", err)
	}
}

func TestBudget_RequestCostAndWallCaps(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

	byRequests := NewTracker(Limits{MaxRequests: 2}, now)
	_ = byRequests.RecordRequest(1, 0, now)
	if err := byRequests.RecordRequest(1, 0, now); !errors.Is(err, ErrExceeded) {
		t.Fatalf("request cap = %v, want ErrExceeded", err)
	}

	byCost := NewTracker(Limits{MaxCostCents: 100}, now)
	if err := byCost.RecordRequest(1, 100, now); !errors.Is(err, ErrExceeded) {
		t.Fatalf("cost cap = %v, want ErrExceeded", err)
	}

	byWall := NewTracker(Limits{MaxWall: time.Hour}, now)
	if err := byWall.Check(PhaseHunt, now.Add(2*time.Hour)); !errors.Is(err, ErrExceeded) {
		t.Fatalf("wall cap = %v, want ErrExceeded", err)
	}
}

func TestBudget_DuplicateLoopBreaker(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	tracker := NewTracker(Limits{DuplicateLimit: 3}, now)
	for i := 0; i < 3; i++ {
		if err := tracker.RecordToolCall("terminal", "nmap  -sV   app.example.com"); err != nil {
			t.Fatalf("call %d = %v, want nil", i+1, err)
		}
	}
	if err := tracker.RecordToolCall("terminal", "nmap -sV app.example.com"); !errors.Is(err, ErrDuplicateLoop) {
		t.Fatalf("fourth identical call = %v, want ErrDuplicateLoop", err)
	}
	if err := tracker.RecordToolCall("terminal", "nmap -sV other.example.com"); err != nil {
		t.Fatalf("different call = %v, want nil", err)
	}
	if snap := tracker.Snapshot(now); snap.Duplicates != 3 {
		t.Fatalf("duplicates = %d, want 3", snap.Duplicates)
	}
}

func TestBudget_NoProgress(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	tracker := NewTracker(Limits{NoProgressAfter: 30 * time.Minute}, now)
	if err := tracker.CheckProgress(now.Add(29 * time.Minute)); err != nil {
		t.Fatalf("inside window = %v, want nil", err)
	}
	if err := tracker.CheckProgress(now.Add(31 * time.Minute)); !errors.Is(err, ErrNoProgress) {
		t.Fatalf("outside window = %v, want ErrNoProgress", err)
	}
	tracker.RecordProgress(now.Add(31 * time.Minute))
	if err := tracker.CheckProgress(now.Add(45 * time.Minute)); err != nil {
		t.Fatalf("after progress = %v, want nil", err)
	}
}

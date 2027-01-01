package scope

import (
	"errors"
	"testing"
	"time"
)

func TestStorage_EncodeDecodeRoundTrip(t *testing.T) {
	roe := testRoE()
	data, err := Encode(roe)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	decoded, err := Decode(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	if err := decoded.Check("app.example.com", 443, now); err != nil {
		t.Fatalf("decoded RoE check: %v", err)
	}
	if _, err := Encode(&RoE{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("encode invalid = %v", err)
	}
	if _, err := Decode([]byte("{corrupt")); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("decode corrupt = %v", err)
	}
	if _, err := Decode([]byte(`{"allow_hosts":["a.example.com"]}`)); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("decode windowless = %v", err)
	}
}

func TestStorage_SelectActive(t *testing.T) {
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	v1 := StoredRoE{FlowID: 1, Version: 1, RoE: *testRoE()}
	v2RoE := *testRoE()
	v2RoE.AllowHosts = []string{"api.example.com"}
	v2 := StoredRoE{FlowID: 1, Version: 2, RoE: v2RoE}
	expiredRoE := *testRoE()
	expiredRoE.StartsAt = now.Add(-48 * time.Hour)
	expiredRoE.EndsAt = now.Add(-time.Hour)
	v3 := StoredRoE{FlowID: 1, Version: 3, RoE: expiredRoE}

	active, err := SelectActive([]StoredRoE{v1, v2, v3}, now)
	if err != nil || active.Version != 2 {
		t.Fatalf("active = %+v, %v; want version 2 (v3 expired)", active, err)
	}
	if _, err := SelectActive([]StoredRoE{v3}, now); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("only expired = %v", err)
	}
	if next := NextVersion([]StoredRoE{v1, v2, v3}); next != 4 {
		t.Fatalf("next version = %d, want 4", next)
	}
	if next := NextVersion(nil); next != 1 {
		t.Fatalf("next version empty = %d, want 1", next)
	}
}

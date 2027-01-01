package scope

import (
	"encoding/json"
	"fmt"
	"time"
)

// StoredRoE is the persisted, versioned form of an RoE for one flow.
// Versions are immutable: a scope change inserts a new version, never
// edits an old one, so every tool call can be audited against the exact
// boundary that was in force.
type StoredRoE struct {
	FlowID    int64     `json:"flow_id"`
	Version   int       `json:"version"`
	RoE       RoE       `json:"roe"`
	CreatedBy int64     `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Encode serializes an RoE for the flow_roe.roe JSONB column. The RoE is
// validated first: an unusable scope is never persisted as if it were a
// real boundary.
func Encode(roe *RoE) ([]byte, error) {
	if err := roe.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(roe)
}

// Decode parses a stored RoE and validates it. Corrupt or invalid stored
// scope fails closed with ErrNotConfigured.
func Decode(data []byte) (*RoE, error) {
	var roe RoE
	if err := json.Unmarshal(data, &roe); err != nil {
		return nil, fmt.Errorf("%w: stored RoE is corrupt: %v", ErrNotConfigured, err)
	}
	if err := roe.Validate(); err != nil {
		return nil, err
	}
	return &roe, nil
}

// SelectActive picks the RoE version in force at time now: the highest
// version whose window covers now. No covering version means no authorized
// boundary — callers must fail closed, not fall back to an expired scope.
func SelectActive(versions []StoredRoE, now time.Time) (*StoredRoE, error) {
	var best *StoredRoE
	for i := range versions {
		v := &versions[i]
		if !v.RoE.StartsAt.IsZero() && now.Before(v.RoE.StartsAt) {
			continue
		}
		if !v.RoE.EndsAt.IsZero() && !now.Before(v.RoE.EndsAt) {
			continue
		}
		if best == nil || v.Version > best.Version {
			best = v
		}
	}
	if best == nil {
		return nil, fmt.Errorf("%w: no RoE version covers %s", ErrOutsideWindow, now.Format(time.RFC3339))
	}
	if err := best.RoE.Validate(); err != nil {
		return nil, err
	}
	return best, nil
}

// NextVersion returns the version number for a new RoE revision.
func NextVersion(versions []StoredRoE) int {
	next := 1
	for _, v := range versions {
		if v.Version >= next {
			next = v.Version + 1
		}
	}
	return next
}

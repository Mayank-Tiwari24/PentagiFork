package scope

import (
	"fmt"
	"strings"
)

// AttackMode is how hard the agents may push inside the authorized scope.
// It never widens scope: both modes are bound by the same RoE hosts,
// ports and window, the same budget hard caps and the same verifier gate.
type AttackMode string

const (
	// ModeSafe is the default: find bugs without changing target state.
	// Read-only proof, low rate, state-changing actions refused by the gate.
	ModeSafe AttackMode = "safe"
	// ModeFullPower is maximum authorized depth: authenticated testing,
	// attack chains and exploit proof, to answer "how far could an
	// attacker get" (admin reachable? database reachable?). Proof is
	// canary-only: test accounts and canary records, read-only database
	// proof (metadata / canary row). Real user data is never manipulated
	// or exfiltrated, and denial of service / destruction stay forbidden
	// in both modes.
	ModeFullPower AttackMode = "fullpower"
)

// NormalizeMode canonicalizes a mode value. Empty means safe (the default
// for RoEs stored before modes existed). Anything else unknown is an
// error: a typo must never silently become full power.
func NormalizeMode(raw string) (AttackMode, error) {
	switch AttackMode(strings.ToLower(strings.TrimSpace(raw))) {
	case "", ModeSafe:
		return ModeSafe, nil
	case ModeFullPower, "full-power", "full_power":
		return ModeFullPower, nil
	default:
		return "", fmt.Errorf("%w: unknown attack mode %q (use safe or fullpower)", ErrNotConfigured, raw)
	}
}

// Mode returns the RoE's attack mode, defaulting to safe.
func (r *RoE) ModeOrDefault() AttackMode {
	if r == nil {
		return ModeSafe
	}
	mode, err := NormalizeMode(string(r.Mode))
	if err != nil {
		return ModeSafe
	}
	return mode
}

// ModeLimits are the per-mode pacing defaults. Full power raises pacing
// inside the existing hard caps; it never removes a cap.
type ModeLimits struct {
	MaxConcurrency    int
	RequestsPerMinute int
	// BudgetScalePercent scales configured flow budget caps: safe runs
	// at half the configured caps, full power may use all of them.
	BudgetScalePercent int
}

// Limits returns the pacing defaults for the RoE's mode.
func (r *RoE) Limits() ModeLimits {
	if r.ModeOrDefault() == ModeFullPower {
		return ModeLimits{MaxConcurrency: 4, RequestsPerMinute: 600, BudgetScalePercent: 100}
	}
	return ModeLimits{MaxConcurrency: 1, RequestsPerMinute: 60, BudgetScalePercent: 50}
}

// Guidance is the proof-boundary text shown to agents for a mode. It is
// instruction, not enforcement; the gate enforces what it can parse and
// the egress/scope boundary remains the real confinement.
func Guidance(mode AttackMode) string {
	if mode == ModeFullPower {
		return "FULL POWER mode: maximum authorized depth inside scope. Authenticated testing, " +
			"attack chaining and exploit proof are expected; answer how far an attacker could get " +
			"(admin access reachable? database reachable?). Proof boundaries are absolute: use only " +
			"operator test accounts and canary records; database proof is read-only (schema/metadata " +
			"or a canary row you planted); never read, modify or exfiltrate real user data; no denial " +
			"of service, no destruction, no persistence. Exploit candidates still pass exploit_gate. " +
			"Stop at proof and report with evidence and negative control."
	}
	return "SAFE mode: find bugs without harming or changing the target. Read-only proof only; " +
		"state-changing requests and destructive commands are refused by the gate unless the " +
		"operator allowlisted that exact write path. Keep rate low, prefer metadata/canary proof, " +
		"never touch real user data, and report with evidence and negative control."
}

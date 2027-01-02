package scope

import (
	"testing"
	"time"
)

func modeRoE(mode AttackMode, ack bool) *RoE {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	return &RoE{
		Version: 1, AllowHosts: []string{"app.example.com"},
		StartsAt: now, EndsAt: now.Add(48 * time.Hour),
		Mode: mode, FullPowerAck: ack,
	}
}

func TestNormalizeMode(t *testing.T) {
	for raw, want := range map[string]AttackMode{
		"": ModeSafe, "safe": ModeSafe, "SAFE": ModeSafe,
		"fullpower": ModeFullPower, "full-power": ModeFullPower,
	} {
		got, err := NormalizeMode(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeMode(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	if _, err := NormalizeMode("destructive"); err == nil {
		t.Fatal("unknown mode must be refused, never widened")
	}
}

func TestRoEValidateMode(t *testing.T) {
	if err := modeRoE("", false).Validate(); err != nil {
		t.Fatalf("empty mode defaults to safe: %v", err)
	}
	if err := modeRoE(ModeFullPower, false).Validate(); err == nil {
		t.Fatal("fullpower without acknowledgement must be invalid")
	}
	if err := modeRoE(ModeFullPower, true).Validate(); err != nil {
		t.Fatalf("fullpower with ack: %v", err)
	}
	if err := modeRoE("destructive", true).Validate(); err == nil {
		t.Fatal("unknown mode must be invalid")
	}
	bad := modeRoE(ModeSafe, false)
	bad.SafeWriteAllowlist = []string{"login"}
	if err := bad.Validate(); err == nil {
		t.Fatal("relative safe-write allowlist entry must be invalid")
	}
}

func TestModeLimitsAndGuidance(t *testing.T) {
	safe := modeRoE(ModeSafe, false).Limits()
	full := modeRoE(ModeFullPower, true).Limits()
	if safe.BudgetScalePercent != 50 || full.BudgetScalePercent != 100 {
		t.Fatalf("budget scale safe=%d full=%d", safe.BudgetScalePercent, full.BudgetScalePercent)
	}
	if full.RequestsPerMinute <= safe.RequestsPerMinute || full.MaxConcurrency <= safe.MaxConcurrency {
		t.Fatal("full power pacing must exceed safe")
	}
	if Guidance(ModeSafe) == Guidance(ModeFullPower) {
		t.Fatal("mode guidance must differ")
	}
}

func TestProvisioningMode(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	roe, err := Provisioning{
		AllowHosts: "app.example.com", WindowHours: 24,
		Mode: "fullpower", FullPowerAck: true, SafeWriteAllowlist: "/login, /canary",
	}.BuildRoE(now)
	if err != nil {
		t.Fatalf("BuildRoE: %v", err)
	}
	if roe.ModeOrDefault() != ModeFullPower || len(roe.SafeWriteAllowlist) != 2 {
		t.Fatalf("mode=%v allowlist=%v", roe.Mode, roe.SafeWriteAllowlist)
	}
	if _, err := (Provisioning{
		AllowHosts: "app.example.com", WindowHours: 24, Mode: "fullpower",
	}).BuildRoE(now); err == nil {
		t.Fatal("env fullpower without ack must fail closed")
	}
	// Stored RoE round-trip keeps mode; legacy JSON without mode is safe.
	encoded, err := Encode(roe)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(encoded)
	if err != nil || decoded.ModeOrDefault() != ModeFullPower {
		t.Fatalf("round trip mode=%v err=%v", decoded, err)
	}
	legacy, err := Decode([]byte(`{"version":1,"allow_hosts":["app.example.com"],` +
		`"starts_at":"2027-01-02T00:00:00Z","ends_at":"2027-01-04T00:00:00Z"}`))
	if err != nil || legacy.ModeOrDefault() != ModeSafe {
		t.Fatalf("legacy RoE must default safe: %v %v", legacy, err)
	}
}

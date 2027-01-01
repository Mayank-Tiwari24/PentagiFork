package scope

import (
	"errors"
	"testing"
	"time"
)

func TestProvisioning_BuildRoE(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	roe, err := Provisioning{
		AllowHosts:  "app.example.com, *.staging.example.com",
		DenyHosts:   "admin.app.example.com",
		AllowCIDRs:  "203.0.113.0/24",
		AllowPorts:  "80,443",
		WindowHours: 48,
	}.BuildRoE(now)
	if err != nil {
		t.Fatalf("BuildRoE = %v, want nil", err)
	}
	if err := roe.Check("app.example.com", 443, now.Add(time.Hour)); err != nil {
		t.Fatalf("Check inside window = %v, want nil", err)
	}
	if err := roe.Check("app.example.com", 443, now.Add(72*time.Hour)); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("Check after window = %v, want ErrOutsideWindow", err)
	}
}

func TestProvisioning_ExplicitWindowAndErrors(t *testing.T) {
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	roe, err := Provisioning{
		AllowHosts:  "app.example.com",
		WindowStart: "2027-01-01T00:00:00Z",
		WindowEnd:   "2027-01-10T00:00:00Z",
	}.BuildRoE(now)
	if err != nil {
		t.Fatalf("BuildRoE explicit window = %v, want nil", err)
	}
	if err := roe.Check("app.example.com", 0, now); err != nil {
		t.Fatalf("Check = %v, want nil", err)
	}

	bad := []Provisioning{
		{AllowHosts: "app.example.com"}, // no window
		{WindowHours: 24},               // no allow rules
		{AllowHosts: "app.example.com", AllowPorts: "https", WindowHours: 1}, // bad port
		{AllowHosts: "app.example.com", WindowStart: "tomorrow"},             // bad start
		{AllowCIDRs: "not-a-cidr", WindowHours: 1},                           // bad CIDR
	}
	for i, p := range bad {
		if _, err := p.BuildRoE(now); !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("bad provisioning %d = %v, want ErrNotConfigured", i, err)
		}
	}
}

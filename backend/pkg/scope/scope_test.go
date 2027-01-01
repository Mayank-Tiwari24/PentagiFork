package scope

import (
	"errors"
	"testing"
	"time"
)

func testRoE() *RoE {
	return &RoE{
		Version:    1,
		AllowHosts: []string{"app.example.com", "*.staging.example.com"},
		DenyHosts:  []string{"admin.app.example.com", "*.internal.example.com"},
		AllowCIDRs: []string{"203.0.113.0/24"},
		DenyCIDRs:  []string{"203.0.113.128/25"},
		AllowPorts: []int{80, 443},
		StartsAt:   time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		EndsAt:     time.Date(2027, 1, 9, 0, 0, 0, 0, time.UTC),
	}
}

func TestScope_Check(t *testing.T) {
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name string
		host string
		port int
		want error
	}{
		{"exact host allowed", "app.example.com", 443, nil},
		{"exact host case and trailing dot", "APP.Example.COM.", 80, nil},
		{"wildcard subdomain allowed", "api.staging.example.com", 443, nil},
		{"wildcard does not admit apex", "staging.example.com", 443, ErrOutOfScope},
		{"exact rule does not admit subdomain", "admin.app.example.com", 443, ErrOutOfScope},
		{"unlisted host refused", "example.com", 443, ErrOutOfScope},
		{"lookalike suffix refused", "app.example.com.evil.com", 443, ErrOutOfScope},
		{"prefix lookalike refused", "evilapp.example.com", 443, ErrOutOfScope},
		{"unauthorized port refused", "app.example.com", 22, ErrOutOfScope},
		{"missing port refused when ports restricted", "app.example.com", 0, ErrOutOfScope},
		{"ip in allow range", "203.0.113.10", 443, nil},
		{"ip in deny range wins", "203.0.113.200", 443, ErrOutOfScope},
		{"ip outside range refused", "198.51.100.10", 443, ErrOutOfScope},
		{"metadata ip refused", "169.254.169.254", 80, ErrOutOfScope},
		{"loopback refused", "127.0.0.1", 80, ErrOutOfScope},
		{"private ip refused", "10.0.0.5", 443, ErrOutOfScope},
		{"ipv6 loopback refused", "::1", 443, ErrOutOfScope},
		{"hex ip form refused", "0x7f000001", 80, ErrOutOfScope},
		{"decimal ip form refused", "2130706433", 80, ErrOutOfScope},
		{"octal ip form refused", "0177.0.0.1", 80, ErrOutOfScope},
		{"userinfo refused", "user@app.example.com", 443, ErrOutOfScope},
		{"percent encoded host refused", "app%2eexample.com", 443, ErrOutOfScope},
		{"embedded port refused", "app.example.com:443", 443, ErrOutOfScope},
		{"empty host refused", "", 443, ErrOutOfScope},
		{"underscore host refused", "app_example.com", 443, ErrOutOfScope},
	}

	roe := testRoE()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := roe.Check(tt.host, tt.port, now)
			if tt.want == nil && err != nil {
				t.Fatalf("Check(%q, %d) = %v, want nil", tt.host, tt.port, err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("Check(%q, %d) = %v, want %v", tt.host, tt.port, err, tt.want)
			}
		})
	}
}

func TestScope_WindowAndConfiguration(t *testing.T) {
	roe := testRoE()
	before := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	if err := roe.Check("app.example.com", 443, before); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("before window = %v, want ErrOutsideWindow", err)
	}
	if err := roe.Check("app.example.com", 443, after); !errors.Is(err, ErrOutsideWindow) {
		t.Fatalf("after window = %v, want ErrOutsideWindow", err)
	}

	var nilRoE *RoE
	if err := nilRoE.Check("app.example.com", 443, time.Now()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil RoE = %v, want ErrNotConfigured", err)
	}
	empty := &RoE{}
	if err := empty.Check("app.example.com", 443, time.Now()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty RoE = %v, want ErrNotConfigured", err)
	}
	noWindow := &RoE{AllowHosts: []string{"app.example.com"}}
	if err := noWindow.Validate(); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("windowless RoE = %v, want ErrNotConfigured", err)
	}
	badCIDR := testRoE()
	badCIDR.AllowCIDRs = []string{"not-a-cidr"}
	if err := badCIDR.Validate(); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("bad CIDR RoE = %v, want ErrNotConfigured", err)
	}
}

func TestScope_PrivateAllowedOnlyWhenExplicit(t *testing.T) {
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	roe := testRoE()
	roe.AllowCIDRs = append(roe.AllowCIDRs, "10.0.0.0/24")
	if err := roe.Check("10.0.0.5", 443, now); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("private without AllowPrivate = %v, want ErrOutOfScope", err)
	}
	roe.AllowPrivate = true
	if err := roe.Check("10.0.0.5", 443, now); err != nil {
		t.Fatalf("private with AllowPrivate = %v, want nil", err)
	}
	// Metadata stays refused unless it is itself inside an allow range.
	if err := roe.Check("169.254.169.254", 80, now); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("metadata with AllowPrivate = %v, want ErrOutOfScope", err)
	}
}

func TestScope_SplitHostPort(t *testing.T) {
	host, port, err := SplitHostPort("app.example.com:8443")
	if err != nil || host != "app.example.com" || port != 8443 {
		t.Fatalf("SplitHostPort = %q, %d, %v", host, port, err)
	}
	if _, _, err := SplitHostPort("user@app.example.com:443"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("userinfo authority = %v, want ErrOutOfScope", err)
	}
}

package egress

import (
	"strings"
	"testing"
	"time"

	"pentagi/pkg/scope"
)

func testRoE() *scope.RoE {
	return &scope.RoE{
		Version:    3,
		AllowHosts: []string{"app.example.com", "*.staging.example.com"},
		DenyHosts:  []string{"admin.app.example.com"},
		AllowCIDRs: []string{"203.0.113.0/24"},
		DenyCIDRs:  []string{"203.0.113.128/25"},
		AllowPorts: []int{80, 443},
		StartsAt:   time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		EndsAt:     time.Date(2027, 1, 9, 0, 0, 0, 0, time.UTC),
	}
}

func TestEgress_GeneratePolicy(t *testing.T) {
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	policy, err := Generate(testRoE(), map[string][]string{
		"app.example.com": {"203.0.113.10", "2001:db8::10"},
	}, now)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	nft := policy.NFTables
	for _, want := range []string{
		"policy drop",
		"ip daddr 203.0.113.128/25 drop", // deny first
		"169.254.0.0/16",                 // metadata blocked
		"ip daddr 203.0.113.0/24 tcp dport { 80, 443 } accept",
		"ip daddr 203.0.113.10/32 tcp dport { 80, 443 } accept",
		"ip6 daddr 2001:db8::10/128 tcp dport { 80, 443 } accept",
		"udp dport 53 drop",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("nftables missing %q\n%s", want, nft)
		}
	}
	if strings.Index(nft, "203.0.113.128/25 drop") > strings.Index(nft, "203.0.113.0/24") {
		t.Error("deny rule must come before allow rules")
	}
	if len(policy.ResolvedIPs) != 2 {
		t.Fatalf("resolved pins = %v", policy.ResolvedIPs)
	}
	script := policy.ApplyScript("pentagi-flow-1")
	if !strings.Contains(script, "nft -f") || !strings.Contains(script, "RoE v3") {
		t.Fatalf("apply script incomplete:\n%s", script)
	}
}

func TestEgress_DNSAllowlist(t *testing.T) {
	now := time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	policy, err := Generate(testRoE(), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"app.example.com":         true,
		"api.staging.example.com": true,
		"staging.example.com":     false, // wildcard does not admit apex
		"admin.app.example.com":   false, // deny wins
		"evil.example.net":        false,
		"app.example.com.evil.io": false,
	}
	for host, want := range cases {
		if got := policy.DNSAllowed(host); got != want {
			t.Errorf("DNSAllowed(%s) = %v, want %v", host, got, want)
		}
	}
}

func TestEgress_InvalidRoERefused(t *testing.T) {
	if _, err := Generate(&scope.RoE{}, nil, time.Now()); err == nil {
		t.Fatal("empty RoE must not generate a policy")
	}
	roe := testRoE()
	roe.AllowPrivate = true
	policy, err := Generate(roe, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(policy.NFTables, "private/metadata blocked") {
		t.Fatal("AllowPrivate should omit the private block")
	}
}

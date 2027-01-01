package egress

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pentagi/pkg/scope"
)

func testPolicy(t *testing.T) *Policy {
	t.Helper()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	roe := &scope.RoE{
		Version:    3,
		AllowHosts: []string{"app.example.com"},
		AllowCIDRs: []string{"203.0.113.0/24"},
		AllowPorts: []int{443},
		StartsAt:   now.Add(-time.Hour),
		EndsAt:     now.Add(24 * time.Hour),
	}
	policy, err := Generate(roe, map[string][]string{"app.example.com": {"203.0.113.10"}}, now)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return policy
}

func TestPlan_ContainerCommands(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	commands, err := Plan(testPolicy(t),
		ApplyOptions{Container: "pentagi-sandbox", ResolverIP: "172.30.0.53"}, now)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(commands) != 4 {
		t.Fatalf("commands = %d, want 4", len(commands))
	}
	first := commands[0].String()
	if !strings.HasPrefix(first, "docker exec -i pentagi-sandbox nft -f -") {
		t.Fatalf("first command = %q", first)
	}
	if !strings.Contains(commands[0].Stdin, "policy resolver") ||
		!strings.Contains(commands[0].Stdin, "table inet pentagi_egress") {
		t.Fatal("ruleset missing resolver allow or table")
	}
	if !strings.Contains(commands[1].Stdin, "app.example.com") {
		t.Fatal("dns allowlist missing host")
	}
}

func TestPlan_Refusals(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	policy := testPolicy(t)
	if _, err := Plan(policy, ApplyOptions{}, now); err == nil {
		t.Fatal("no target accepted")
	}
	if _, err := Plan(policy, ApplyOptions{Container: "c", NetNS: "n"}, now); err == nil {
		t.Fatal("both targets accepted")
	}
	if _, err := Plan(policy, ApplyOptions{Container: "c"}, now.Add(48*time.Hour)); err == nil {
		t.Fatal("expired policy accepted")
	}
	if _, err := Plan(nil, ApplyOptions{Container: "c"}, now); err == nil {
		t.Fatal("nil policy accepted")
	}
}

type fakeExecutor struct {
	ran  int
	fail int
}

func (f *fakeExecutor) Run(_ context.Context, _ Command) (string, error) {
	f.ran++
	if f.fail == f.ran {
		return "", errors.New("boom")
	}
	return "ok", nil
}

func TestApply_DryRunAndFailure(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	policy := testPolicy(t)
	exec := &fakeExecutor{}

	commands, err := Apply(context.Background(), policy,
		ApplyOptions{NetNS: "sandbox", DryRun: true}, exec, now)
	if err != nil || exec.ran != 0 || len(commands) == 0 {
		t.Fatalf("dry run: commands=%d ran=%d err=%v", len(commands), exec.ran, err)
	}
	if !strings.HasPrefix(commands[0].String(), "ip netns exec sandbox nft") {
		t.Fatalf("netns command = %q", commands[0].String())
	}

	exec.fail = 2
	if _, err := Apply(context.Background(), policy,
		ApplyOptions{NetNS: "sandbox"}, exec, now); err == nil ||
		!strings.Contains(err.Error(), "half-applied") {
		t.Fatalf("failure not reported as half-applied: %v", err)
	}
}

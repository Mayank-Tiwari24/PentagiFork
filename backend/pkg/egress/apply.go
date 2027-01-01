package egress

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ApplyOptions selects where a generated Policy is enforced. Exactly one
// of Container or NetNS names the sandbox network namespace.
type ApplyOptions struct {
	// Container is a Docker container name/ID; policy is applied with
	// `docker exec` (needs CAP_NET_ADMIN in the container).
	Container string
	// NetNS is a named network namespace (`ip netns exec`).
	NetNS string
	// ResolverIP is the policy DNS resolver the sandbox may query. When
	// set, resolv.conf is pointed at it and nftables allows DNS to it.
	ResolverIP string
	// DryRun plans commands without executing them.
	DryRun bool
}

// Command is one planned host-side command. Stdin carries file content
// (ruleset/config) so nothing is interpolated into a shell string.
type Command struct {
	Name        string   `json:"name"`
	Args        []string `json:"args"`
	Stdin       string   `json:"stdin,omitempty"`
	Description string   `json:"description"`
}

// String renders the command for dry-run display. Stdin is summarized,
// never dumped in full.
func (c Command) String() string {
	s := c.Name + " " + strings.Join(c.Args, " ")
	if c.Stdin != "" {
		s += fmt.Sprintf("  # stdin: %d bytes", len(c.Stdin))
	}
	return s
}

// Plan builds the apply commands for a policy. Pure logic: no execution,
// unit-tested. An expired or malformed policy is refused — applying a
// stale boundary is worse than applying none and saying so.
func Plan(policy *Policy, opts ApplyOptions, now time.Time) ([]Command, error) {
	if policy == nil {
		return nil, fmt.Errorf("egress: no policy to apply")
	}
	if !policy.ExpiresAt.IsZero() && !now.Before(policy.ExpiresAt) {
		return nil, fmt.Errorf("egress: policy for RoE v%d expired at %s, refusing to apply",
			policy.RoEVersion, policy.ExpiresAt.Format(time.RFC3339))
	}
	if !strings.Contains(policy.NFTables, "table inet pentagi_egress") {
		return nil, fmt.Errorf("egress: policy has no pentagi_egress nftables table")
	}
	if (opts.Container == "") == (opts.NetNS == "") {
		return nil, fmt.Errorf("egress: exactly one of container or netns is required")
	}

	prefix := []string{}
	if opts.Container != "" {
		prefix = []string{"docker", "exec", "-i", opts.Container}
	} else {
		prefix = []string{"ip", "netns", "exec", opts.NetNS}
	}
	inNS := func(args ...string) []string {
		return append(append([]string{}, prefix...), args...)
	}

	ruleset := policy.NFTables
	if opts.ResolverIP != "" {
		// Allow DNS only to the policy resolver, before the blanket
		// DNS drop lines the generator emits.
		allow := fmt.Sprintf("    ip daddr %s udp dport 53 accept comment \"policy resolver\"\n"+
			"    ip daddr %s tcp dport 53 accept comment \"policy resolver\"\n",
			opts.ResolverIP, opts.ResolverIP)
		ruleset = strings.Replace(ruleset,
			"    udp dport 53 drop", allow+"    udp dport 53 drop", 1)
	}

	commands := []Command{
		{
			Name:        prefix[0],
			Args:        inNS("nft", "-f", "-")[1:],
			Stdin:       ruleset,
			Description: "load default-deny nftables egress ruleset into sandbox netns",
		},
		{
			Name:        prefix[0],
			Args:        inNS("tee", "/etc/pentagi-dns-allowlist")[1:],
			Stdin:       strings.Join(policy.DNSAllowlist, "\n") + "\n",
			Description: "install DNS allowlist for the policy resolver",
		},
	}
	if opts.ResolverIP != "" {
		commands = append(commands, Command{
			Name:        prefix[0],
			Args:        inNS("tee", "/etc/resolv.conf")[1:],
			Stdin:       "nameserver " + opts.ResolverIP + "\n",
			Description: "point sandbox DNS at the policy resolver only",
		})
	}
	commands = append(commands, Command{
		Name:        prefix[0],
		Args:        inNS("nft", "list", "table", "inet", "pentagi_egress")[1:],
		Description: "verify the egress table is loaded",
	})
	return commands, nil
}

// Executor runs one planned command. Injectable for tests.
type Executor interface {
	Run(ctx context.Context, cmd Command) (string, error)
}

// Apply plans and, unless DryRun, executes the commands in order. It
// stops at the first failure; a half-applied policy is reported as such.
func Apply(ctx context.Context, policy *Policy, opts ApplyOptions, exec Executor, now time.Time) ([]Command, error) {
	commands, err := Plan(policy, opts, now)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return commands, nil
	}
	if exec == nil {
		return commands, fmt.Errorf("egress: no executor for live apply")
	}
	for i, cmd := range commands {
		if _, err := exec.Run(ctx, cmd); err != nil {
			return commands, fmt.Errorf("egress: apply step %d (%s) failed, policy may be half-applied: %w",
				i+1, cmd.Description, err)
		}
	}
	return commands, nil
}

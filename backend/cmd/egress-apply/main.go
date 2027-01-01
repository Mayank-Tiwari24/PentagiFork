// egress-apply installs a generated egress policy into a sandbox network
// namespace on the Docker host.
//
// Usage:
//
//	egress-apply -policy policy.json -container <name> [-resolver 172.30.0.53]
//	egress-apply -policy policy.json -netns <name> -apply
//
// Dry-run is the default: commands are printed, nothing executes. Live
// apply needs -apply plus privileges (CAP_NET_ADMIN in the container or
// root for ip netns). This helper has not been live-verified without a
// Docker host; dry-run output is the review surface.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"pentagi/pkg/egress"
)

type shellExecutor struct{}

func (shellExecutor) Run(ctx context.Context, cmd egress.Command) (string, error) {
	c := exec.CommandContext(ctx, cmd.Name, cmd.Args...)
	if cmd.Stdin != "" {
		c.Stdin = strings.NewReader(cmd.Stdin)
	}
	out, err := c.CombinedOutput()
	return string(out), err
}

func main() {
	policyPath := flag.String("policy", "", "path to egress policy JSON (pkg/egress.Policy)")
	container := flag.String("container", "", "sandbox Docker container name/ID")
	netns := flag.String("netns", "", "sandbox network namespace name")
	resolver := flag.String("resolver", "", "policy DNS resolver IP")
	apply := flag.Bool("apply", false, "execute commands (default is dry-run)")
	flag.Parse()

	if *policyPath == "" {
		fmt.Fprintln(os.Stderr, "egress-apply: -policy is required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*policyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var policy egress.Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		fmt.Fprintf(os.Stderr, "egress-apply: invalid policy JSON: %v\n", err)
		os.Exit(1)
	}

	opts := egress.ApplyOptions{
		Container:  *container,
		NetNS:      *netns,
		ResolverIP: *resolver,
		DryRun:     !*apply,
	}
	commands, err := egress.Apply(context.Background(), &policy, opts, shellExecutor{}, time.Now())
	for _, cmd := range commands {
		fmt.Printf("# %s\n%s\n", cmd.Description, cmd.String())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if opts.DryRun {
		fmt.Println("# dry-run only; re-run with -apply on the Docker host to enforce")
	}
}

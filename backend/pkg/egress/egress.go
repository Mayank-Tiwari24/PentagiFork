// Package egress generates the sandbox network policy from an RoE.
//
// The application scope gate cannot stop a shell-capable agent from
// reaching a target that never appears in its arguments. Real confinement
// is network-level: a DNS allowlist (only in-scope names resolve) plus a
// default-deny nftables ruleset (only in-scope CIDRs/ports leave, private
// and metadata space blocked unless explicitly authorized).
//
// This package generates those artifacts deterministically and testably.
// Applying them needs a privileged helper on the Docker host (nftables in
// the container netns or a sidecar); generation here does not by itself
// prove live enforcement.
package egress

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"pentagi/pkg/scope"
)

// Policy is the generated egress artifact set for one RoE version.
type Policy struct {
	RoEVersion int `json:"roe_version"`
	// DNSAllowlist: exact hosts and wildcard suffixes the resolver may
	// answer for. Everything else returns NXDOMAIN/REFUSED.
	DNSAllowlist []string `json:"dns_allowlist"`
	DNSDenylist  []string `json:"dns_denylist,omitempty"`
	// NFTables is a complete nftables ruleset for the sandbox netns.
	NFTables string `json:"nftables"`
	// ResolvedIPs are operator-resolved A/AAAA records for allowlisted
	// hosts, pinned with a TTL so DNS rebinding cannot move the target.
	ResolvedIPs []ResolvedIP `json:"resolved_ips,omitempty"`
	GeneratedAt time.Time    `json:"generated_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

// ResolvedIP pins one hostname resolution.
type ResolvedIP struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
}

// Generate builds the policy. resolved maps allowlisted hostnames to IPs
// the operator resolver observed; they become explicit nftables allows.
// Wildcard hosts cannot be pinned by IP and rely on the DNS allowlist
// plus the proxy layer; that limitation is stated in the ruleset comment.
func Generate(roe *scope.RoE, resolved map[string][]string, now time.Time) (*Policy, error) {
	if err := roe.Validate(); err != nil {
		return nil, err
	}
	policy := &Policy{
		RoEVersion:   roe.Version,
		DNSAllowlist: append([]string{}, roe.AllowHosts...),
		DNSDenylist:  append([]string{}, roe.DenyHosts...),
		GeneratedAt:  now,
		ExpiresAt:    roe.EndsAt,
	}
	sort.Strings(policy.DNSAllowlist)
	sort.Strings(policy.DNSDenylist)

	var allowCIDRs []string
	allowCIDRs = append(allowCIDRs, roe.AllowCIDRs...)
	hosts := make([]string, 0, len(resolved))
	for host := range resolved {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		for _, ip := range resolved[host] {
			policy.ResolvedIPs = append(policy.ResolvedIPs, ResolvedIP{Host: host, IP: ip})
			if strings.Contains(ip, ":") {
				allowCIDRs = append(allowCIDRs, ip+"/128")
			} else {
				allowCIDRs = append(allowCIDRs, ip+"/32")
			}
		}
	}

	policy.NFTables = renderNFTables(roe, allowCIDRs, now)
	return policy, nil
}

func renderNFTables(roe *scope.RoE, allowCIDRs []string, now time.Time) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# PentagiFork sandbox egress policy, RoE v%d, generated %s\n", roe.Version, now.Format(time.RFC3339))
	sb.WriteString("# Default-deny. Wildcard hostnames are confined by the DNS allowlist\n")
	sb.WriteString("# and proxy layer; only pinned IPs/CIDRs below may leave directly.\n")
	sb.WriteString("table inet pentagi_egress {\n")
	sb.WriteString("  chain output {\n")
	sb.WriteString("    type filter hook output priority 0; policy drop;\n")
	sb.WriteString("    oifname \"lo\" accept\n")
	sb.WriteString("    ct state established,related accept\n")

	// Deny always wins, and comes first.
	for _, cidr := range roe.DenyCIDRs {
		fmt.Fprintf(&sb, "    ip daddr %s drop comment \"RoE deny\"\n", cidr)
	}
	if !roe.AllowPrivate {
		sb.WriteString("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10 } drop comment \"private/metadata blocked\"\n")
		sb.WriteString("    ip6 daddr { ::1/128, fe80::/10, fc00::/7 } drop comment \"private/metadata blocked\"\n")
	}

	ports := ""
	if len(roe.AllowPorts) > 0 {
		parts := make([]string, len(roe.AllowPorts))
		for i, p := range roe.AllowPorts {
			parts[i] = fmt.Sprint(p)
		}
		ports = " tcp dport { " + strings.Join(parts, ", ") + " }"
	}
	seen := map[string]bool{}
	for _, cidr := range allowCIDRs {
		if seen[cidr] {
			continue
		}
		seen[cidr] = true
		family := "ip"
		if strings.Contains(cidr, ":") {
			family = "ip6"
		}
		fmt.Fprintf(&sb, "    %s daddr %s%s accept comment \"RoE allow\"\n", family, cidr, ports)
	}

	// DNS only to the policy resolver (operator-configured), nothing else.
	sb.WriteString("    udp dport 53 drop comment \"DNS via policy resolver only\"\n")
	sb.WriteString("    tcp dport 53 drop comment \"DNS via policy resolver only\"\n")
	sb.WriteString("  }\n}\n")
	return sb.String()
}

// DNSAllowed reports whether the policy resolver may answer for host.
// Deny rules win; wildcards admit subdomains, not the apex.
func (p *Policy) DNSAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, rule := range p.DNSDenylist {
		if hostMatches(host, rule) {
			return false
		}
	}
	for _, rule := range p.DNSAllowlist {
		if hostMatches(host, rule) {
			return true
		}
	}
	return false
}

func hostMatches(host, rule string) bool {
	rule = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule), "."))
	if strings.HasPrefix(rule, "*.") {
		return strings.HasSuffix(host, rule[1:]) && host != rule[2:]
	}
	return host == rule
}

// ApplyScript renders the host-side commands that install the policy into
// a container network namespace. It is a documented hook for the operator
// or a privileged sidecar; the agent itself never runs it.
func (p *Policy) ApplyScript(containerNetNS string) string {
	return fmt.Sprintf(`#!/bin/sh
# Install PentagiFork egress policy (RoE v%d) into netns %s.
# Run on the Docker host as root, or from a privileged sidecar sharing
# the sandbox network namespace. Re-run on every RoE version change;
# the ruleset expires with the RoE window (%s).
set -eu
cat > /tmp/pentagi-egress.nft <<'EOF'
%sEOF
ip netns exec %s nft -f /tmp/pentagi-egress.nft
ip netns exec %s nft list table inet pentagi_egress
`, p.RoEVersion, containerNetNS, p.ExpiresAt.Format(time.RFC3339), p.NFTables, containerNetNS, containerNetNS)
}

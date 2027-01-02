// Package scope is the machine-readable Rules of Engagement (RoE) kernel.
//
// It decides whether a target may be touched at all. It is deliberately
// fail-closed: an empty, expired or ambiguous RoE refuses every target.
// This package is the application-level gate; DNS rebinding, redirect
// chains and direct-IP egress must additionally be confined by the sandbox
// egress policy (DNS proxy + firewall/proxy allowlist), because a
// shell-capable agent can bypass any check that only parses strings.
package scope

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	// ErrNotConfigured means no usable RoE was provisioned. Fail closed.
	ErrNotConfigured = errors.New("scope: no rules of engagement configured")
	// ErrOutOfScope means the target is not inside the authorized boundary.
	ErrOutOfScope = errors.New("scope: target is outside the authorized scope")
	// ErrOutsideWindow means the engagement time window does not cover now.
	ErrOutsideWindow = errors.New("scope: outside the authorized time window")
)

// RoE is one immutable, operator-approved scope version. Agents never edit
// it; a scope change creates a new version and is audit-logged by callers.
type RoE struct {
	Version int `json:"version"`
	// AllowHosts holds exact hosts ("app.example.com") and subdomain
	// wildcards ("*.example.com", which does not admit the apex).
	AllowHosts []string `json:"allow_hosts"`
	// DenyHosts always wins over AllowHosts.
	DenyHosts []string `json:"deny_hosts"`
	// AllowCIDRs holds authorized IP ranges, e.g. "203.0.113.0/24".
	AllowCIDRs []string `json:"allow_cidrs"`
	// DenyCIDRs always wins over AllowCIDRs.
	DenyCIDRs []string `json:"deny_cidrs"`
	// AllowPorts, when non-empty, restricts target ports. A target check
	// without a port is refused while this list is set.
	AllowPorts []int `json:"allow_ports"`
	// StartsAt/EndsAt bound the authorized window. Zero means unbounded on
	// that side; both zero is refused as unconfigured.
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
	// AllowPrivate permits private/metadata addresses only when they are
	// also explicitly inside AllowCIDRs. Default false: internal and cloud
	// metadata addresses are always refused.
	AllowPrivate bool `json:"allow_private"`
	// Mode is the attack mode inside this scope: "safe" (default) or
	// "fullpower". Empty is safe, so RoEs stored before modes existed
	// keep the least-privilege behavior.
	Mode AttackMode `json:"mode,omitempty"`
	// FullPowerAck is the operator's explicit acknowledgement that full
	// power depth (authenticated testing, chains, canary proof) is
	// authorized for this engagement. Full power without it is invalid.
	FullPowerAck bool `json:"fullpower_ack,omitempty"`
	// SafeWriteAllowlist holds exact URL path prefixes (e.g. "/login")
	// where safe mode may still send state-changing requests, for the
	// few writes a safe engagement cannot avoid. Empty means none.
	SafeWriteAllowlist []string `json:"safe_write_allowlist,omitempty"`
}

// Validate reports whether the RoE is usable at all. An RoE that fails
// validation must refuse every target (fail closed).
func (r *RoE) Validate() error {
	if r == nil {
		return ErrNotConfigured
	}
	if len(r.AllowHosts) == 0 && len(r.AllowCIDRs) == 0 {
		return fmt.Errorf("%w: no allow rules", ErrNotConfigured)
	}
	if r.StartsAt.IsZero() && r.EndsAt.IsZero() {
		return fmt.Errorf("%w: no authorized time window", ErrNotConfigured)
	}
	if !r.StartsAt.IsZero() && !r.EndsAt.IsZero() && !r.EndsAt.After(r.StartsAt) {
		return fmt.Errorf("%w: time window ends before it starts", ErrNotConfigured)
	}
	for _, rule := range append(append([]string{}, r.AllowHosts...), r.DenyHosts...) {
		if _, err := normalizeHostRule(rule); err != nil {
			return err
		}
	}
	for _, cidr := range append(append([]string{}, r.AllowCIDRs...), r.DenyCIDRs...) {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("%w: invalid CIDR %q", ErrNotConfigured, cidr)
		}
	}
	for _, port := range r.AllowPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("%w: invalid port %d", ErrNotConfigured, port)
		}
	}
	mode, err := NormalizeMode(string(r.Mode))
	if err != nil {
		return err
	}
	if mode == ModeFullPower && !r.FullPowerAck {
		return fmt.Errorf("%w: fullpower mode requires operator acknowledgement (fullpower_ack)", ErrNotConfigured)
	}
	for _, path := range r.SafeWriteAllowlist {
		if !strings.HasPrefix(strings.TrimSpace(path), "/") {
			return fmt.Errorf("%w: safe write allowlist entry %q must be an absolute path prefix", ErrNotConfigured, path)
		}
	}
	return nil
}

// Check decides whether host:port may be touched at time now. port may be
// 0 only when the RoE does not restrict ports. Any doubt refuses.
func (r *RoE) Check(host string, port int, now time.Time) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if !r.StartsAt.IsZero() && now.Before(r.StartsAt) {
		return ErrOutsideWindow
	}
	if !r.EndsAt.IsZero() && !now.Before(r.EndsAt) {
		return ErrOutsideWindow
	}
	if len(r.AllowPorts) > 0 {
		allowed := false
		for _, p := range r.AllowPorts {
			if p == port {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: port %d is not authorized", ErrOutOfScope, port)
		}
	}

	normalized, err := normalizeHost(host)
	if err != nil {
		return err
	}

	if addr, err := netip.ParseAddr(normalized); err == nil {
		return r.checkIP(addr)
	}
	return r.checkHostname(normalized)
}

func (r *RoE) checkIP(addr netip.Addr) error {
	addr = addr.Unmap()
	for _, cidr := range r.DenyCIDRs {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil && prefix.Contains(addr) {
			return fmt.Errorf("%w: %s is in a denied range", ErrOutOfScope, addr)
		}
	}
	for _, rule := range r.DenyHosts {
		if denied, err := netip.ParseAddr(strings.TrimSpace(rule)); err == nil && denied.Unmap() == addr {
			return fmt.Errorf("%w: %s is denied", ErrOutOfScope, addr)
		}
	}

	inAllowRange := false
	for _, cidr := range r.AllowCIDRs {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil && prefix.Contains(addr) {
			inAllowRange = true
			break
		}
	}
	exactAllowed := false
	for _, rule := range r.AllowHosts {
		if allowed, err := netip.ParseAddr(strings.TrimSpace(rule)); err == nil && allowed.Unmap() == addr {
			exactAllowed = true
			break
		}
	}
	if !inAllowRange && !exactAllowed {
		return fmt.Errorf("%w: %s is not in an authorized range", ErrOutOfScope, addr)
	}
	if isPrivateOrMetadata(addr) && !r.AllowPrivate {
		return fmt.Errorf("%w: %s is private or metadata space", ErrOutOfScope, addr)
	}
	return nil
}

func (r *RoE) checkHostname(host string) error {
	for _, rule := range r.DenyHosts {
		if normalized, err := normalizeHostRule(rule); err == nil && hostMatchesRule(host, normalized) {
			return fmt.Errorf("%w: %s matches a deny rule", ErrOutOfScope, host)
		}
	}
	for _, rule := range r.AllowHosts {
		if normalized, err := normalizeHostRule(rule); err == nil && hostMatchesRule(host, normalized) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s does not match any allow rule", ErrOutOfScope, host)
}

func hostMatchesRule(host, rule string) bool {
	if strings.HasPrefix(rule, "*.") {
		suffix := rule[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && host != rule[2:]
	}
	return host == rule
}

func isPrivateOrMetadata(addr netip.Addr) bool {
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	// Cloud metadata endpoints that are not covered above on every stack.
	metadata := []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}
	for _, m := range metadata {
		if parsed, err := netip.ParseAddr(m); err == nil && parsed == addr {
			return true
		}
	}
	return false
}

// normalizeHost canonicalizes a target host and rejects ambiguous forms
// (userinfo, percent-encoding, whitespace, embedded ports/paths) instead
// of guessing what the caller meant.
func normalizeHost(host string) (string, error) {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return "", fmt.Errorf("%w: empty host", ErrOutOfScope)
	}
	if strings.ContainsAny(h, " \t\r\n/@%_\\") {
		return "", fmt.Errorf("%w: ambiguous host %q", ErrOutOfScope, host)
	}
	// Strip a single trailing dot (FQDN root) so "example.com." cannot
	// dodge an exact-host rule in either direction.
	h = strings.TrimSuffix(h, ".")

	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	} else if strings.Count(h, ":") == 1 {
		// host:port form: the port must travel in Check's port argument so
		// it can be authorized separately.
		return "", fmt.Errorf("%w: host %q embeds a port", ErrOutOfScope, host)
	}
	if h == "" || strings.Contains(h, "..") {
		return "", fmt.Errorf("%w: ambiguous host %q", ErrOutOfScope, host)
	}
	// Reject non-canonical IPv4 forms (0x7f000001, 2130706433, 0177.0.0.1)
	// that resolvers accept but string rules would miss.
	if looksLikeNumericIP(h) {
		if _, err := netip.ParseAddr(h); err != nil {
			return "", fmt.Errorf("%w: non-canonical IP %q", ErrOutOfScope, host)
		}
	}
	return h, nil
}

func normalizeHostRule(rule string) (string, error) {
	r := strings.TrimSpace(strings.ToLower(rule))
	if strings.HasPrefix(r, "*.") {
		base, err := normalizeHost(r[2:])
		if err != nil {
			return "", err
		}
		if _, err := netip.ParseAddr(base); err == nil {
			return "", fmt.Errorf("%w: wildcard rule over an IP %q", ErrNotConfigured, rule)
		}
		return "*." + base, nil
	}
	return normalizeHost(r)
}

func looksLikeNumericIP(host string) bool {
	if strings.HasPrefix(host, "0x") {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// SplitHostPort is a small helper for callers holding "host:port" or a URL
// authority. It refuses userinfo instead of silently dropping it.
func SplitHostPort(authority string) (string, int, error) {
	if strings.Contains(authority, "@") {
		return "", 0, fmt.Errorf("%w: authority %q carries userinfo", ErrOutOfScope, authority)
	}
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		// No port present: treat the whole value as the host.
		return authority, 0, nil
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%w: invalid port in %q", ErrOutOfScope, authority)
	}
	return host, port, nil
}

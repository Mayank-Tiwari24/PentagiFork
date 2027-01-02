package tools

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pentagi/pkg/config"
	"pentagi/pkg/database"
	"pentagi/pkg/egress"
	"pentagi/pkg/scope"
)

// scopeGate enforces the operator-provisioned RoE at tool dispatch.
//
// This is the application-level gate: it extracts target hosts/ports from
// tool arguments and refuses out-of-scope calls fail-closed. It is not a
// substitute for sandbox egress policy (DNS proxy + firewall/proxy
// allowlist), because a shell-capable agent can reach targets that never
// appear literally in its arguments. Both layers are required; this is
// the first.
type scopeGate struct {
	enabled bool
	roe     *scope.RoE
	err     error
	pacer   modePacer
}

// targetTouchingTools can reach the target directly. File, memory and
// search tools keep working regardless of scope state.
var targetTouchingTools = map[string]bool{
	TerminalToolName:        true,
	BrowserToolName:         true,
	TerminalSessionToolName: true,
	HTTPBrowserToolName:     true,
	JSBrowserToolName:       true,
}

func newScopeGate(cfg *config.Config) *scopeGate {
	if cfg == nil || !cfg.ScopeEnforcementOn {
		return &scopeGate{}
	}
	roe, err := scope.Provisioning{
		AllowHosts:         cfg.ScopeAllowHosts,
		DenyHosts:          cfg.ScopeDenyHosts,
		AllowCIDRs:         cfg.ScopeAllowCIDRs,
		DenyCIDRs:          cfg.ScopeDenyCIDRs,
		AllowPorts:         cfg.ScopeAllowPorts,
		WindowHours:        cfg.ScopeWindowHours,
		WindowStart:        cfg.ScopeWindowStart,
		WindowEnd:          cfg.ScopeWindowEnd,
		AllowPrivate:       cfg.ScopeAllowPrivate,
		Mode:               cfg.ScopeMode,
		FullPowerAck:       cfg.ScopeFullPowerAck,
		SafeWriteAllowlist: cfg.ScopeSafeWriteAllowlist,
	}.BuildRoE(time.Now())
	return &scopeGate{enabled: true, roe: roe, err: err}
}

// check returns a refusal message for the agent when the call must not run.
func (g *scopeGate) check(toolName string, args json.RawMessage, now time.Time) (string, bool) {
	if g == nil || !g.enabled || !targetTouchingTools[toolName] {
		return "", false
	}
	if g.err != nil || g.roe == nil {
		return fmt.Sprintf("scope enforcement is enabled but no valid rules of engagement are provisioned (%v); "+
			"target-touching tool '%s' is refused fail-closed. Ask the operator to provision SCOPE_ALLOW_HOSTS/SCOPE_ALLOW_CIDRS and a scope window.",
			g.err, toolName), true
	}

	targets := extractTargets(args)
	if toolName == BrowserToolName && len(targets) == 0 {
		return "scope enforcement is enabled and no target could be identified in the browser arguments; refused fail-closed.", true
	}
	for _, target := range targets {
		if err := g.roe.Check(target.host, target.port, now); err != nil {
			return fmt.Sprintf("scope enforcement refused this call: %v. Stay inside the authorized scope; "+
				"do not retry with a different form of the same target.", err), true
		}
	}
	if refusal, blocked := g.checkMode(toolName, args); blocked {
		return refusal, true
	}
	if delay := g.pacer.wait(g.roe.ModeOrDefault(), now); delay > 0 {
		time.Sleep(delay)
	}
	return "", false
}

// Mode returns the attack mode in force (safe when enforcement is off
// or no RoE is provisioned).
func (g *scopeGate) Mode() scope.AttackMode {
	if g == nil || !g.enabled || g.roe == nil {
		return scope.ModeSafe
	}
	return g.roe.ModeOrDefault()
}

type scopeTarget struct {
	host string
	port int
}

var (
	urlPattern      = regexp.MustCompile(`(?i)\b(https?)://([^\s/'"<>]+)`)
	ipv4Pattern     = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\b`)
	hostPortPattern = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+):(\d{1,5})\b`)
	fqdnPattern     = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\b`)
)

// fileExtensions are suffixes that make a dotted token a filename, not a host.
var fileExtensions = map[string]bool{
	"txt": true, "log": true, "json": true, "xml": true, "html": true,
	"htm": true, "php": true, "asp": true, "aspx": true, "jsp": true,
	"js": true, "css": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "pdf": true, "zip": true, "tar": true,
	"gz": true, "sh": true, "py": true, "go": true, "md": true,
	"csv": true, "sql": true, "db": true, "conf": true, "cfg": true,
	"ini": true, "yaml": true, "yml": true, "toml": true, "env": true,
}

// extractTargets pulls candidate target hosts/ports out of tool arguments:
// URLs, IPv4 literals, host:port forms and bare FQDNs.
func extractTargets(args json.RawMessage) []scopeTarget {
	var raw any
	if err := json.Unmarshal(args, &raw); err != nil {
		return nil
	}
	var texts []string
	collectStrings(raw, &texts)

	seen := make(map[scopeTarget]bool)
	var targets []scopeTarget
	add := func(host string, port int) {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" {
			return
		}
		target := scopeTarget{host: host, port: port}
		if !seen[target] {
			seen[target] = true
			targets = append(targets, target)
		}
	}

	for _, text := range texts {
		for _, match := range urlPattern.FindAllStringSubmatch(text, -1) {
			scheme, authority := strings.ToLower(match[1]), match[2]
			host, port, err := scope.SplitHostPort(authority)
			if err != nil {
				// Userinfo or a bad port: hand the raw authority to the
				// scope check so it refuses instead of being ignored.
				add(authority, 0)
				continue
			}
			if port == 0 {
				if scheme == "https" {
					port = 443
				} else {
					port = 80
				}
			}
			add(host, port)
		}
		for _, match := range ipv4Pattern.FindAllStringSubmatch(text, -1) {
			add(match[1], atoiOrZero(match[2]))
		}
		for _, match := range hostPortPattern.FindAllStringSubmatch(text, -1) {
			add(match[1], atoiOrZero(match[2]))
		}
		for _, match := range fqdnPattern.FindAllStringSubmatch(text, -1) {
			host := strings.ToLower(match[1])
			tld := host[strings.LastIndex(host, ".")+1:]
			if len(tld) < 2 || fileExtensions[tld] || !strings.ContainsAny(tld, "abcdefghijklmnopqrstuvwxyz") {
				continue
			}
			// A host already captured with a port does not need a second,
			// portless check that would fail port-restricted scopes.
			covered := false
			for target := range seen {
				if target.host == host && target.port != 0 {
					covered = true
					break
				}
			}
			if !covered {
				add(host, 0)
			}
		}
	}

	sort.Slice(targets, func(i, j int) bool {
		if targets[i].host != targets[j].host {
			return targets[i].host < targets[j].host
		}
		return targets[i].port < targets[j].port
	})
	return targets
}

func collectStrings(value any, out *[]string) {
	switch v := value.(type) {
	case string:
		*out = append(*out, v)
	case []any:
		for _, item := range v {
			collectStrings(item, out)
		}
	case map[string]any:
		for _, item := range v {
			collectStrings(item, out)
		}
	}
}

func atoiOrZero(text string) int {
	port, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}
	return port
}

// checkHostPort is the per-request scope check for tools that make their
// own network requests (http_browser): every URL and redirect hop passes
// through it. Nil when enforcement is off.
func (g *scopeGate) checkHostPort() func(host string, port int) error {
	if g == nil || !g.enabled {
		return nil
	}
	return func(host string, port int) error {
		if g.err != nil || g.roe == nil {
			return fmt.Errorf("scope enforcement enabled but no valid RoE provisioned: %v", g.err)
		}
		return g.roe.Check(host, port, time.Now())
	}
}

// newScopeGateForFlow loads the flow's stored RoE (latest version) when
// enforcement is on, falling back to env provisioning only when the flow
// has no stored RoE. A stored-but-invalid RoE fails closed; it never
// silently downgrades to the env boundary.
func newScopeGateForFlow(cfg *config.Config, db database.Querier, flowID int64) *scopeGate {
	gate := newScopeGate(cfg)
	if !gate.enabled || db == nil {
		return gate
	}
	row, err := db.GetLatestFlowRoE(context.Background(), flowID)
	if errors.Is(err, sql.ErrNoRows) {
		return gate // env fallback
	}
	if err != nil {
		return &scopeGate{enabled: true, err: fmt.Errorf("load stored RoE: %w", err)}
	}
	roe, err := scope.Decode(row.Roe)
	if err != nil {
		return &scopeGate{enabled: true, err: err}
	}
	return &scopeGate{enabled: true, roe: roe}
}

// EgressPolicy generates the sandbox network policy (DNS allowlist +
// nftables default-deny) for the gate's RoE. Container creation or a
// privileged sidecar applies it via Policy.ApplyScript; generation here
// is the wiring point, live enforcement needs the Docker host helper.
func (g *scopeGate) EgressPolicy(resolved map[string][]string, now time.Time) (*egress.Policy, error) {
	if g == nil || !g.enabled {
		return nil, fmt.Errorf("scope enforcement is off; no egress policy")
	}
	if g.err != nil || g.roe == nil {
		return nil, fmt.Errorf("no valid RoE for egress policy: %v", g.err)
	}
	return egress.Generate(g.roe, resolved, now)
}

package tools

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"pentagi/pkg/scope"
)

// Mode enforcement inside the scope gate.
//
// Safe mode refuses state-changing/destructive actions it can recognize:
// destructive shell/SQL patterns in terminal calls, write HTTP methods
// in curl-style commands, and form-submit/type actions in the browsers
// (unless the exact path is operator-allowlisted). Full power allows
// those actions inside scope, but destruction/DoS patterns stay refused
// in both modes, and full power itself is refused without the operator
// acknowledgement in the RoE.
//
// Honest limit: pattern matching over shell text is not perfect. A
// determined agent can encode around it. The real boundaries remain the
// RoE scope check, sandbox egress policy, budget caps and the verifier
// gate; this layer stops the obvious harm and makes intent auditable.
var (
	// Always refused, both modes: destruction and denial of service.
	alwaysDestructivePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\brm\s+(-[a-z]*[rf][a-z]*\s+)+/(\s|$)`),
		regexp.MustCompile(`(?i)\bmkfs(\.| )`),
		regexp.MustCompile(`(?i)\bdd\s+.*\bof=/dev/`),
		regexp.MustCompile(`(?i)>\s*/dev/(sd|nvme|hd)`),
		regexp.MustCompile(`(?i)\b(drop|truncate)\s+(table|database|schema)\b`),
		regexp.MustCompile(`(?i)\bdelete\s+from\s+\w+\s*(;|$)`),
		regexp.MustCompile(`(?i)\b(hping3|slowloris|goldeneye|torshammer)\b`),
		regexp.MustCompile(`(?i)\b(shutdown|poweroff|halt)\b`),
		regexp.MustCompile(`:\(\)\s*\{\s*:\|:&\s*\};:`), // fork bomb
	}
	// Refused in safe mode only: state-changing shell/SQL/HTTP writes.
	safeBlockedPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(insert\s+into|update\s+\w+\s+set|delete\s+from|alter\s+table|create\s+table)\b`),
		regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;&]*\s(-X|--request)\s*(POST|PUT|PATCH|DELETE)\b`),
		regexp.MustCompile(`(?i)\bcurl\b[^|;&]*\s(--data|--data-raw|--data-binary|-d)\s`),
		regexp.MustCompile(`(?i)\b(sqlmap)\b[^|;&]*--(os-shell|os-cmd|file-write|dump-all)\b`),
		regexp.MustCompile(`(?i)\b(hydra|medusa|ncrack)\b`),
		regexp.MustCompile(`(?i)\bchmod\s+(-R\s+)?777\b`),
		regexp.MustCompile(`(?i)\b(useradd|usermod|passwd)\b`),
	}
	writeMethodPattern = regexp.MustCompile(`(?i)\b(POST|PUT|PATCH|DELETE)\s+https?://`)
)

// modePacer enforces the per-mode request pacing at tool dispatch:
// safe mode spaces target-touching calls out, full power allows a
// higher rate. It is a floor on spacing, not a concurrency engine.
type modePacer struct {
	mu        sync.Mutex
	lastStart time.Time
}

func (p *modePacer) wait(mode scope.AttackMode, now time.Time) time.Duration {
	rpm := (&scope.RoE{Mode: mode}).Limits().RequestsPerMinute
	if rpm <= 0 {
		return 0
	}
	minGap := time.Minute / time.Duration(rpm)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastStart.IsZero() || now.Sub(p.lastStart) >= minGap {
		p.lastStart = now
		return 0
	}
	delay := minGap - now.Sub(p.lastStart)
	p.lastStart = now.Add(delay)
	return delay
}

// checkMode applies attack-mode rules to one tool call. Returns a
// refusal message when the call must not run.
func (g *scopeGate) checkMode(toolName string, args json.RawMessage) (string, bool) {
	mode := g.roe.ModeOrDefault()
	if mode == scope.ModeFullPower && !g.roe.FullPowerAck {
		return "fullpower mode is set but the operator acknowledgement (fullpower_ack) is missing in the RoE; refused fail-closed. Ask the operator to acknowledge full-power depth for this engagement.", true
	}

	var raw any
	_ = json.Unmarshal(args, &raw)
	var texts []string
	collectStrings(raw, &texts)
	joined := strings.Join(texts, "\n")

	for _, pattern := range alwaysDestructivePatterns {
		if pattern.MatchString(joined) {
			return fmt.Sprintf("refused in %s mode: this action matches a destruction/denial-of-service pattern, which is forbidden in both safe and fullpower modes. Prove impact with canary/test-account evidence instead.", mode), true
		}
	}
	if mode != scope.ModeSafe {
		return "", false
	}

	// Safe mode: browser form actions change state.
	if toolName == HTTPBrowserToolName || toolName == JSBrowserToolName {
		action := browserAction(args)
		if action == "submit" || action == "type" {
			if !g.safeWriteAllowed(args) {
				return "safe mode refused this browser write action (submit/type). Safe mode is read-only proof; use navigate/click/snapshot, or ask the operator to allowlist this exact path in safe_write_allowlist or switch the RoE to fullpower with acknowledgement.", true
			}
			return "", false
		}
	}
	for _, pattern := range safeBlockedPatterns {
		if pattern.MatchString(joined) {
			return "safe mode refused this state-changing action. Safe mode finds bugs with read-only proof only; use a read-only check, an operator-allowlisted write path, or fullpower mode with operator acknowledgement and canary proof.", true
		}
	}
	if writeMethodPattern.MatchString(joined) {
		return "safe mode refused this write HTTP method. Safe mode is read-only proof; use GET/HEAD or fullpower mode with operator acknowledgement.", true
	}
	return "", false
}

func browserAction(args json.RawMessage) string {
	var parsed struct {
		Action string `json:"action"`
	}
	_ = json.Unmarshal(args, &parsed)
	return strings.ToLower(strings.TrimSpace(parsed.Action))
}

// safeWriteAllowed reports whether the call's URL path is under an
// operator-allowlisted safe-write prefix.
func (g *scopeGate) safeWriteAllowed(args json.RawMessage) bool {
	if len(g.roe.SafeWriteAllowlist) == 0 {
		return false
	}
	var raw any
	_ = json.Unmarshal(args, &raw)
	var texts []string
	collectStrings(raw, &texts)
	for _, text := range texts {
		parsed, err := url.Parse(text)
		if err != nil || parsed.Path == "" {
			continue
		}
		for _, prefix := range g.roe.SafeWriteAllowlist {
			if strings.HasPrefix(parsed.Path, strings.TrimSpace(prefix)) {
				return true
			}
		}
	}
	return false
}

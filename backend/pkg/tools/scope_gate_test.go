package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pentagi/pkg/config"
	"pentagi/pkg/scope"
)

func testGate(t *testing.T) *scopeGate {
	t.Helper()
	roe, err := scope.Provisioning{
		AllowHosts:  "app.example.com, *.staging.example.com",
		AllowCIDRs:  "203.0.113.0/24",
		WindowHours: 48,
	}.BuildRoE(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildRoE = %v", err)
	}
	return &scopeGate{enabled: true, roe: roe}
}

var gateNow = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

func TestScopeGate_Check(t *testing.T) {
	gate := testGate(t)
	tests := []struct {
		name    string
		tool    string
		args    string
		blocked bool
	}{
		{"terminal in-scope url", TerminalToolName, `{"input":"curl https://app.example.com/login"}`, false},
		{"terminal out-of-scope url", TerminalToolName, `{"input":"curl https://evil.example.net/"}`, true},
		{"terminal in-scope bare host", TerminalToolName, `{"input":"nmap -sV app.example.com"}`, false},
		{"terminal out-of-scope bare host", TerminalToolName, `{"input":"nmap -sV other.example.org"}`, true},
		{"terminal in-scope ip", TerminalToolName, `{"input":"nmap 203.0.113.10"}`, false},
		{"terminal metadata ip", TerminalToolName, `{"input":"curl http://169.254.169.254/latest/meta-data/"}`, true},
		{"terminal local command no target", TerminalToolName, `{"input":"ls -la /work && cat notes.txt"}`, false},
		{"terminal mixed targets one out", TerminalToolName, `{"input":"curl https://app.example.com/ https://evil.example.net/"}`, true},
		{"browser in-scope", BrowserToolName, `{"url":"https://api.staging.example.com/"}`, false},
		{"browser out-of-scope", BrowserToolName, `{"url":"https://example.com/"}`, true},
		{"browser no target fail closed", BrowserToolName, `{"url":""}`, true},
		{"file tool untouched", FileToolName, `{"path":"/work/evil.example.net.txt"}`, false},
		{"search tool untouched", WebSearchToolName, `{"query":"evil.example.net"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, blocked := gate.check(tt.tool, json.RawMessage(tt.args), gateNow)
			if blocked != tt.blocked {
				t.Fatalf("check = blocked %v (%q), want %v", blocked, msg, tt.blocked)
			}
			if blocked && !strings.Contains(msg, "scope") {
				t.Fatalf("refusal message should explain scope: %q", msg)
			}
		})
	}
}

func TestScopeGate_DisabledAndUnprovisioned(t *testing.T) {
	args := json.RawMessage(`{"input":"curl https://evil.example.net/"}`)

	disabled := newScopeGate(&config.Config{})
	if _, blocked := disabled.check(TerminalToolName, args, gateNow); blocked {
		t.Fatal("disabled gate must not block")
	}
	var nilGate *scopeGate
	if _, blocked := nilGate.check(TerminalToolName, args, gateNow); blocked {
		t.Fatal("nil gate must not block")
	}

	unprovisioned := newScopeGate(&config.Config{ScopeEnforcementOn: true})
	if _, blocked := unprovisioned.check(TerminalToolName, args, gateNow); !blocked {
		t.Fatal("enforcement on without RoE must refuse terminal fail-closed")
	}
	if _, blocked := unprovisioned.check(BrowserToolName, args, gateNow); !blocked {
		t.Fatal("enforcement on without RoE must refuse browser fail-closed")
	}
	if _, blocked := unprovisioned.check(FileToolName, args, gateNow); blocked {
		t.Fatal("file tool must keep working without RoE")
	}
}

func TestExtractTargets(t *testing.T) {
	targets := extractTargets(json.RawMessage(
		`{"input":"sqlmap -u 'https://app.example.com/item?id=1' --batch; nmap -p 8443 api.staging.example.com:8443 203.0.113.10"}`))
	want := map[scopeTarget]bool{
		{host: "app.example.com", port: 443}:          true,
		{host: "api.staging.example.com", port: 8443}: true,
		{host: "203.0.113.10", port: 0}:               true,
	}
	if len(targets) != len(want) {
		t.Fatalf("targets = %v, want %v", targets, want)
	}
	for _, target := range targets {
		if !want[target] {
			t.Fatalf("unexpected target %v in %v", target, targets)
		}
	}
}

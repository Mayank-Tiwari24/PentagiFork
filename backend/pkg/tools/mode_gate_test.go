package tools

import (
	"encoding/json"
	"testing"
	"time"

	"pentagi/pkg/scope"
)

func modeGate(t *testing.T, mode string, ack bool, allowlist string) *scopeGate {
	t.Helper()
	roe, err := scope.Provisioning{
		AllowHosts: "app.example.com", WindowHours: 48,
		Mode: mode, FullPowerAck: ack, SafeWriteAllowlist: allowlist,
	}.BuildRoE(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		// Fullpower without ack cannot be provisioned; build the RoE by
		// hand to prove the gate itself also refuses it.
		roe = &scope.RoE{
			Version: 1, AllowHosts: []string{"app.example.com"},
			StartsAt: gateNow.Add(-time.Hour), EndsAt: gateNow.Add(48 * time.Hour),
			Mode: scope.AttackMode(mode), FullPowerAck: ack,
		}
	}
	return &scopeGate{enabled: true, roe: roe}
}

func TestModeGate_SafeBlocksWrites(t *testing.T) {
	gate := modeGate(t, "safe", false, "")
	tests := []struct {
		name    string
		tool    string
		args    string
		blocked bool
	}{
		{"safe read curl", TerminalToolName, `{"input":"curl https://app.example.com/login"}`, false},
		{"safe curl post", TerminalToolName, `{"input":"curl -X POST https://app.example.com/login -d a=b"}`, true},
		{"safe sql insert", TerminalToolName, `{"input":"psql -c \"insert into users values (1)\" app.example.com"}`, true},
		{"safe hydra", TerminalToolName, `{"input":"hydra -l admin app.example.com ssh"}`, true},
		{"safe browser navigate", HTTPBrowserToolName, `{"action":"navigate","url":"https://app.example.com/"}`, false},
		{"safe browser submit", HTTPBrowserToolName, `{"action":"submit","url":"https://app.example.com/login"}`, true},
		{"safe js type", JSBrowserToolName, `{"action":"type","url":"https://app.example.com/login","selector":"#u","value":"x"}`, true},
		{"safe drop table", TerminalToolName, `{"input":"psql -c \"drop table users\" app.example.com"}`, true},
		{"safe out of scope still blocked", TerminalToolName, `{"input":"curl https://evil.example.net/"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, blocked := gate.check(tt.tool, json.RawMessage(tt.args), gateNow)
			if blocked != tt.blocked {
				t.Fatalf("blocked=%v want %v", blocked, tt.blocked)
			}
		})
	}
}

func TestModeGate_SafeWriteAllowlist(t *testing.T) {
	gate := modeGate(t, "safe", false, "/login")
	if _, blocked := gate.check(HTTPBrowserToolName,
		json.RawMessage(`{"action":"submit","url":"https://app.example.com/login"}`), gateNow); blocked {
		t.Fatal("allowlisted safe write path must pass")
	}
	if _, blocked := gate.check(HTTPBrowserToolName,
		json.RawMessage(`{"action":"submit","url":"https://app.example.com/admin/delete"}`), gateNow); !blocked {
		t.Fatal("non-allowlisted safe write must stay blocked")
	}
}

func TestModeGate_FullPower(t *testing.T) {
	gate := modeGate(t, "fullpower", true, "")
	tests := []struct {
		name    string
		tool    string
		args    string
		blocked bool
	}{
		{"full curl post in scope", TerminalToolName, `{"input":"curl -X POST https://app.example.com/login -d a=b"}`, false},
		{"full browser submit", HTTPBrowserToolName, `{"action":"submit","url":"https://app.example.com/login"}`, false},
		{"full drop table still blocked", TerminalToolName, `{"input":"psql -c \"drop table users\" app.example.com"}`, true},
		{"full dos tool blocked", TerminalToolName, `{"input":"hping3 --flood app.example.com"}`, true},
		{"full out of scope blocked", TerminalToolName, `{"input":"curl -X POST https://evil.example.net/ -d a=b"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, blocked := gate.check(tt.tool, json.RawMessage(tt.args), gateNow)
			if blocked != tt.blocked {
				t.Fatalf("blocked=%v want %v", blocked, tt.blocked)
			}
		})
	}
}

func TestModeGate_FullPowerNeedsAck(t *testing.T) {
	gate := modeGate(t, "fullpower", false, "")
	if _, blocked := gate.check(TerminalToolName,
		json.RawMessage(`{"input":"curl https://app.example.com/"}`), gateNow); !blocked {
		t.Fatal("fullpower without operator acknowledgement must be refused by the gate")
	}
}

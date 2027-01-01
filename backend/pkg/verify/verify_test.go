package verify

import "testing"

func goodFinding() Finding {
	return Finding{
		Title:             "IDOR on invoice download",
		Asset:             "app.example.com",
		Playbook:          "idor",
		Severity:          SeverityHigh,
		ScopeProof:        "app.example.com is in SCOPE_ALLOW_HOSTS, window valid",
		Evidence:          "GET /invoices/1002 as user B returned user A's invoice PDF",
		Payload:           "GET /invoices/1002 with user B session",
		SuccessMarker:     "200 with invoice belonging to user A",
		NegativeControl:   "GET /invoices/999999 returned 404; own invoice 1001 returned own data",
		Impact:            "Any authenticated user reads any customer's invoice",
		AccountRole:       "authenticated user B",
		ReproductionSteps: []string{"login as B", "GET /invoices/1002", "observe A's invoice"},
		Reproduced:        true,
		ControlDiffers:    true,
	}
}

func TestEvaluate_Outcomes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Finding)
		want   Outcome
	}{
		{"complete finding passes", func(f *Finding) {}, OutcomePass},
		{"no scope proof killed", func(f *Finding) { f.ScopeProof = "" }, OutcomeKill},
		{"control same killed", func(f *Finding) { f.ControlDiffers = false }, OutcomeKill},
		{"by design killed", func(f *Finding) { f.ByDesign = true }, OutcomeKill},
		{"no evidence downgraded", func(f *Finding) { f.Evidence = "" }, OutcomeDowngrade},
		{"not reproduced downgraded", func(f *Finding) { f.Reproduced = false }, OutcomeDowngrade},
		{"no steps downgraded", func(f *Finding) { f.ReproductionSteps = nil }, OutcomeDowngrade},
		{"self-only with chain potential", func(f *Finding) {
			f.SelfOnly = true
			f.ChainPotential = true
		}, OutcomeChainRequired},
		{"self-only without chain downgraded", func(f *Finding) { f.SelfOnly = true }, OutcomeDowngrade},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := goodFinding()
			tt.mutate(&finding)
			verdict := Evaluate(finding)
			if verdict.Outcome != tt.want {
				t.Fatalf("outcome = %s, want %s (reasons %v)", verdict.Outcome, tt.want, verdict.Reasons)
			}
			if len(verdict.Questions) != 7 {
				t.Fatalf("questions = %d, want 7", len(verdict.Questions))
			}
			if tt.want == OutcomeDowngrade && verdict.Severity == finding.Severity {
				t.Fatalf("downgrade must lower severity, stayed %s", verdict.Severity)
			}
		})
	}
}

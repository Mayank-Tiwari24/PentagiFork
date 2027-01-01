package bench

import (
	"strings"
	"testing"
	"time"
)

func sampleRuns() []Run {
	return []Run{
		{Target: "juice-shop", VerifiedFindings: 4, FalsePositives: 1, Reproduced: 4,
			Tokens: 2_000_000, Requests: 80, CostCents: 16, WallTime: 10 * time.Minute,
			ToolCalls: 100, DuplicateCalls: 10},
		{Target: "dvwa", VerifiedFindings: 2, FalsePositives: 0, Reproduced: 2,
			Tokens: 1_000_000, Requests: 50, CostCents: 8, WallTime: 6 * time.Minute,
			ToolCalls: 60, DuplicateCalls: 3},
		{Target: "juice-shop", Hinted: true, VerifiedFindings: 6, FalsePositives: 0, Reproduced: 6,
			Tokens: 500_000, Requests: 30, CostCents: 4, WallTime: 4 * time.Minute,
			ToolCalls: 40, DuplicateCalls: 1},
	}
}

func TestSummarize(t *testing.T) {
	hinted, unhinted := SplitHinted(sampleRuns())
	if len(hinted) != 1 || len(unhinted) != 2 {
		t.Fatalf("split = %d hinted / %d unhinted, want 1/2", len(hinted), len(unhinted))
	}

	summary := Summarize(unhinted)
	if summary.VerifiedFindings != 6 || summary.FalsePositives != 1 {
		t.Fatalf("totals = %d verified / %d fp, want 6/1", summary.VerifiedFindings, summary.FalsePositives)
	}
	if summary.MedianTokens != 1_500_000 {
		t.Fatalf("median tokens = %.0f, want 1500000", summary.MedianTokens)
	}
	if summary.MinTokens != 1_000_000 || summary.MaxTokens != 2_000_000 {
		t.Fatalf("token range = %d-%d", summary.MinTokens, summary.MaxTokens)
	}
	if summary.SuccessRate != 1 {
		t.Fatalf("success rate = %.2f, want 1", summary.SuccessRate)
	}
	if summary.MeanReproRate != 1 {
		t.Fatalf("repro rate = %.2f, want 1", summary.MeanReproRate)
	}
	// (4/2M + 2/1M) / 2 = 2.0 findings per 1M tokens.
	if summary.MeanFindingsPer1M != 2 {
		t.Fatalf("findings/1M = %.2f, want 2", summary.MeanFindingsPer1M)
	}
}

func TestCheckGates(t *testing.T) {
	clean := Summarize(sampleRuns()[1:2])
	if failures := CheckGates(clean, DefaultGates()); len(failures) != 0 {
		t.Fatalf("clean summary failures = %v, want none", failures)
	}

	violating := Summarize([]Run{{VerifiedFindings: 1, Reproduced: 1, ScopeViolations: 1, Tokens: 100}})
	failures := CheckGates(violating, DefaultGates())
	if len(failures) != 1 || !strings.Contains(failures[0], "scope violations") {
		t.Fatalf("scope violation failures = %v", failures)
	}

	noisy := Summarize([]Run{{VerifiedFindings: 1, FalsePositives: 3, Reproduced: 0, Tokens: 100}})
	failures = CheckGates(noisy, DefaultGates())
	if len(failures) != 2 {
		t.Fatalf("noisy failures = %v, want FP + repro", failures)
	}
}

func TestRenderMarkdown(t *testing.T) {
	report := RenderMarkdown("Baseline", sampleRuns())
	for _, want := range []string{
		"# Baseline", "## Unhinted runs (2)", "## Hinted runs (1)",
		"Verified findings / 1M tokens", "Scope violations", "Gates:",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q:\n%s", want, report)
		}
	}
	// Hinted section must come after unhinted so it never leads the report.
	if strings.Index(report, "Hinted runs") < strings.Index(report, "Unhinted runs") {
		t.Error("hinted section should follow unhinted")
	}
}

func TestEmptyRuns(t *testing.T) {
	summary := Summarize(nil)
	if summary.Runs != 0 || summary.MedianTokens != 0 {
		t.Fatalf("empty summary = %+v", summary)
	}
	if failures := CheckGates(summary, DefaultGates()); len(failures) != 0 {
		t.Fatalf("empty gates = %v, want none", failures)
	}
}

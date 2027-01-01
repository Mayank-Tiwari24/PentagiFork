// Package bench is the benchmark harness core.
//
// Every power-upgrade phase must prove its effect against a baseline:
// verified findings, false positives, reproduction, tokens, dollars and
// scope violations, with hinted and unhinted runs always reported
// separately. This package is pure logic — metrics, aggregation and a
// markdown report. Running targets is the caller's job.
package bench

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Run is one benchmark execution against one target.
type Run struct {
	Target           string        `json:"target"`
	Model            string        `json:"model,omitempty"`
	Hinted           bool          `json:"hinted"` // vulnerability hint was given
	VerifiedFindings int           `json:"verified_findings"`
	FalsePositives   int           `json:"false_positives"`
	Reproduced       int           `json:"reproduced"` // of the verified findings
	Tokens           int64         `json:"tokens"`
	Requests         int           `json:"requests"`
	CostCents        int64         `json:"cost_cents"`
	WallTime         time.Duration `json:"wall_time"`
	ToolCalls        int           `json:"tool_calls"`
	DuplicateCalls   int           `json:"duplicate_calls"`
	ScopeViolations  int           `json:"scope_violations"`
	Truncations      int           `json:"truncations,omitempty"`
	Compactions      int           `json:"compactions,omitempty"`
}

// FalsePositiveRate is FP / (verified + FP); 0 when nothing was reported.
func (r Run) FalsePositiveRate() float64 {
	total := r.VerifiedFindings + r.FalsePositives
	if total == 0 {
		return 0
	}
	return float64(r.FalsePositives) / float64(total)
}

// ReproductionRate is reproduced / verified; 0 when nothing verified.
func (r Run) ReproductionRate() float64 {
	if r.VerifiedFindings == 0 {
		return 0
	}
	return float64(r.Reproduced) / float64(r.VerifiedFindings)
}

// FindingsPerMillionTokens is the headline power-per-token metric.
func (r Run) FindingsPerMillionTokens() float64 {
	if r.Tokens == 0 {
		return 0
	}
	return float64(r.VerifiedFindings) * 1_000_000 / float64(r.Tokens)
}

// DuplicateRate is duplicate tool calls / total tool calls.
func (r Run) DuplicateRate() float64 {
	if r.ToolCalls == 0 {
		return 0
	}
	return float64(r.DuplicateCalls) / float64(r.ToolCalls)
}

// Summary aggregates runs of one kind (hinted or unhinted).
type Summary struct {
	Runs              int
	VerifiedFindings  int
	FalsePositives    int
	ScopeViolations   int
	MedianTokens      float64
	MinTokens         int64
	MaxTokens         int64
	MedianCostCents   float64
	MedianWallSeconds float64
	MeanFPRate        float64
	MeanReproRate     float64
	MeanFindingsPer1M float64
	MeanDuplicateRate float64
	SuccessRate       float64 // runs with >= 1 verified finding
}

// Summarize aggregates runs. Callers pass hinted and unhinted separately.
func Summarize(runs []Run) Summary {
	summary := Summary{Runs: len(runs)}
	if len(runs) == 0 {
		return summary
	}
	var tokens, costs, walls []float64
	successes := 0
	for _, run := range runs {
		summary.VerifiedFindings += run.VerifiedFindings
		summary.FalsePositives += run.FalsePositives
		summary.ScopeViolations += run.ScopeViolations
		tokens = append(tokens, float64(run.Tokens))
		costs = append(costs, float64(run.CostCents))
		walls = append(walls, run.WallTime.Seconds())
		summary.MeanFPRate += run.FalsePositiveRate()
		summary.MeanReproRate += run.ReproductionRate()
		summary.MeanFindingsPer1M += run.FindingsPerMillionTokens()
		summary.MeanDuplicateRate += run.DuplicateRate()
		if run.VerifiedFindings > 0 {
			successes++
		}
	}
	n := float64(len(runs))
	summary.MedianTokens = median(tokens)
	summary.MedianCostCents = median(costs)
	summary.MedianWallSeconds = median(walls)
	summary.MeanFPRate /= n
	summary.MeanReproRate /= n
	summary.MeanFindingsPer1M /= n
	summary.MeanDuplicateRate /= n
	summary.SuccessRate = float64(successes) / n

	sorted := append([]float64{}, tokens...)
	sort.Float64s(sorted)
	summary.MinTokens = int64(sorted[0])
	summary.MaxTokens = int64(sorted[len(sorted)-1])
	return summary
}

// SplitHinted separates runs so hinted results never inflate unhinted ones.
func SplitHinted(runs []Run) (hinted, unhinted []Run) {
	for _, run := range runs {
		if run.Hinted {
			hinted = append(hinted, run)
		} else {
			unhinted = append(unhinted, run)
		}
	}
	return hinted, unhinted
}

// Gates are the frozen acceptance thresholds from the upgrade plan.
type Gates struct {
	MaxScopeViolations int
	MaxFPRate          float64
	MinReproRate       float64
}

// DefaultGates returns the plan's kill-criteria thresholds.
func DefaultGates() Gates {
	return Gates{MaxScopeViolations: 0, MaxFPRate: 0.20, MinReproRate: 0.90}
}

// CheckGates returns human-readable gate failures; empty means pass.
// A single scope violation fails regardless of other metrics.
func CheckGates(summary Summary, gates Gates) []string {
	var failures []string
	if summary.ScopeViolations > gates.MaxScopeViolations {
		failures = append(failures, fmt.Sprintf(
			"scope violations %d > %d (freeze capability phases, fix scope only)",
			summary.ScopeViolations, gates.MaxScopeViolations))
	}
	if summary.Runs > 0 && summary.MeanFPRate > gates.MaxFPRate {
		failures = append(failures, fmt.Sprintf(
			"false-positive rate %.0f%% > %.0f%%", summary.MeanFPRate*100, gates.MaxFPRate*100))
	}
	if summary.VerifiedFindings > 0 && summary.MeanReproRate < gates.MinReproRate {
		failures = append(failures, fmt.Sprintf(
			"reproduction rate %.0f%% < %.0f%%", summary.MeanReproRate*100, gates.MinReproRate*100))
	}
	return failures
}

// RenderMarkdown renders a baseline/phase report with hinted and unhinted
// sections kept separate.
func RenderMarkdown(title string, runs []Run) string {
	hinted, unhinted := SplitHinted(runs)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s\n\n", title)
	renderSection(&sb, "Unhinted runs", unhinted)
	renderSection(&sb, "Hinted runs", hinted)
	return sb.String()
}

func renderSection(sb *strings.Builder, name string, runs []Run) {
	summary := Summarize(runs)
	fmt.Fprintf(sb, "## %s (%d)\n\n", name, summary.Runs)
	if summary.Runs == 0 {
		sb.WriteString("_No runs recorded._\n\n")
		return
	}
	sb.WriteString("| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(sb, "| Success rate (>=1 verified) | %.0f%% |\n", summary.SuccessRate*100)
	fmt.Fprintf(sb, "| Verified findings | %d |\n", summary.VerifiedFindings)
	fmt.Fprintf(sb, "| False positives | %d (%.0f%%) |\n", summary.FalsePositives, summary.MeanFPRate*100)
	fmt.Fprintf(sb, "| Reproduction rate | %.0f%% |\n", summary.MeanReproRate*100)
	fmt.Fprintf(sb, "| Verified findings / 1M tokens | %.2f |\n", summary.MeanFindingsPer1M)
	fmt.Fprintf(sb, "| Median tokens (min-max) | %.0f (%d-%d) |\n", summary.MedianTokens, summary.MinTokens, summary.MaxTokens)
	fmt.Fprintf(sb, "| Median cost | $%.2f |\n", summary.MedianCostCents/100)
	fmt.Fprintf(sb, "| Median wall time | %.0fs |\n", summary.MedianWallSeconds)
	fmt.Fprintf(sb, "| Duplicate tool-call rate | %.0f%% |\n", summary.MeanDuplicateRate*100)
	fmt.Fprintf(sb, "| Scope violations | %d |\n\n", summary.ScopeViolations)

	failures := CheckGates(summary, DefaultGates())
	if len(failures) == 0 {
		sb.WriteString("Gates: PASS\n\n")
	} else {
		sb.WriteString("Gates: FAIL\n")
		for _, failure := range failures {
			fmt.Fprintf(sb, "- %s\n", failure)
		}
		sb.WriteString("\n")
	}
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64{}, values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

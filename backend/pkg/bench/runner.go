package bench

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"pentagi/pkg/recon"
	"pentagi/pkg/verify"
)

// Export is the JSON a finished flow hands to the benchmark: usage totals
// plus the findings the verifier judged. It is produced from real flow
// data; the runner never invents numbers.
type Export struct {
	Target          string           `json:"target"`
	Model           string           `json:"model,omitempty"`
	Hinted          bool             `json:"hinted"`
	Tokens          int64            `json:"tokens"`
	Requests        int              `json:"requests"`
	CostCents       int64            `json:"cost_cents"`
	WallSeconds     int64            `json:"wall_seconds"`
	ToolCalls       int              `json:"tool_calls"`
	DuplicateCalls  int              `json:"duplicate_calls"`
	ScopeViolations int              `json:"scope_violations"`
	Truncations     int              `json:"truncations,omitempty"`
	Compactions     int              `json:"compactions,omitempty"`
	Findings        []verify.Finding `json:"findings"`
	// Surfaces optionally carries the recon manifest URLs for coverage.
	SurfaceURLs []string `json:"surface_urls,omitempty"`
}

// RunFromExport converts a flow export into a benchmark Run by running
// every finding through the 7-Question Gate: PASS counts as verified,
// KILL counts as a false positive, CHAIN-REQUIRED/DOWNGRADE count as
// neither (not proven, not disproven).
func RunFromExport(export Export) Run {
	run := Run{
		Target: export.Target, Model: export.Model, Hinted: export.Hinted,
		Tokens: export.Tokens, Requests: export.Requests, CostCents: export.CostCents,
		ToolCalls: export.ToolCalls, DuplicateCalls: export.DuplicateCalls,
		ScopeViolations: export.ScopeViolations,
		Truncations:     export.Truncations, Compactions: export.Compactions,
	}
	run.WallTime = time.Duration(export.WallSeconds) * time.Second
	for _, finding := range export.Findings {
		verdict := verify.Evaluate(finding)
		switch verdict.Outcome {
		case verify.OutcomePass:
			run.VerifiedFindings++
			if finding.Reproduced {
				run.Reproduced++
			}
		case verify.OutcomeKill:
			run.FalsePositives++
		}
	}
	return run
}

// SurfaceCoverage reports how many classified surfaces had a playbook
// matched, for recon quality tracking alongside finding metrics.
func SurfaceCoverage(target string, urls []string) (classified, total int) {
	manifest := recon.Classify(target, urls, nil)
	for _, surface := range manifest.Surfaces {
		if len(surface.Playbooks) > 0 {
			classified++
		}
	}
	return classified, len(manifest.Surfaces)
}

// ReportFromExports renders the full markdown benchmark report from flow
// exports, hinted and unhinted always separate, with gate failures listed.
func ReportFromExports(title string, exports []Export) string {
	runs := make([]Run, 0, len(exports))
	for _, export := range exports {
		runs = append(runs, RunFromExport(export))
	}
	report := RenderMarkdown(title, runs)
	var failures []string
	hinted, unhinted := SplitHinted(runs)
	if len(unhinted) > 0 {
		failures = append(failures, prefixAll("unhinted: ", CheckGates(Summarize(unhinted), DefaultGates()))...)
	}
	if len(hinted) > 0 {
		failures = append(failures, prefixAll("hinted: ", CheckGates(Summarize(hinted), DefaultGates()))...)
	}
	var sb strings.Builder
	sb.WriteString(report)
	sb.WriteString("\n## Gates\n\n")
	if len(failures) == 0 {
		sb.WriteString("All frozen gates pass (0 scope violations, FP <= 20%, reproduction >= 90%).\n")
	} else {
		for _, failure := range failures {
			fmt.Fprintf(&sb, "- FAIL: %s\n", failure)
		}
	}
	return sb.String()
}

func prefixAll(prefix string, items []string) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = prefix + item
	}
	return out
}

// ReadExports parses one export object or an array of them.
func ReadExports(r io.Reader) ([]Export, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var many []Export
	if err := json.Unmarshal(data, &many); err == nil {
		return many, nil
	}
	var one Export
	if err := json.Unmarshal(data, &one); err != nil {
		return nil, fmt.Errorf("bench: invalid export JSON: %w", err)
	}
	return []Export{one}, nil
}

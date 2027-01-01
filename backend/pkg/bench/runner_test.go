package bench

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pentagi/pkg/recon"
	"pentagi/pkg/verify"
)

func goodFinding() verify.Finding {
	return verify.Finding{
		Title: "IDOR", Asset: "https://app.example.com/api/users/124", Severity: verify.SeverityHigh,
		ScopeProof: "app.example.com in RoE", Evidence: "other user data returned",
		Payload: "124", SuccessMarker: "other email", NegativeControl: "own id own data",
		Impact: "profile disclosure", ReproductionSteps: []string{"login", "GET /api/users/124"},
		Reproduced: true, ControlDiffers: true,
	}
}

func TestRunner_RunFromExport(t *testing.T) {
	kill := goodFinding()
	kill.ScopeProof = ""
	export := Export{
		Target: "app.example.com", Tokens: 2_000_000, Requests: 100, CostCents: 40,
		WallSeconds: 600, ToolCalls: 50, DuplicateCalls: 5,
		Findings: []verify.Finding{goodFinding(), kill},
	}
	run := RunFromExport(export)
	if run.VerifiedFindings != 1 || run.FalsePositives != 1 || run.Reproduced != 1 {
		t.Fatalf("run = %+v", run)
	}
	if run.FindingsPerMillionTokens() != 0.5 {
		t.Fatalf("findings/1M = %v", run.FindingsPerMillionTokens())
	}
	report := ReportFromExports("Baseline", []Export{export})
	if !strings.Contains(report, "Gates") || !strings.Contains(report, "FAIL") {
		t.Fatalf("report should flag FP gate failure:\n%s", report)
	}
}

// End-to-end dry run: a local mock target, deterministic recon over its
// URLs, a verifier-judged finding, and the benchmark report. No LLM, no
// Docker, no invented numbers — this proves the pipeline wiring only.
func TestRunner_MockTargetDryRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":124,"email":"other@example.com"}`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>results for %s</body></html>", r.URL.Query().Get("q"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	urls := []string{server.URL + "/api/users/124", server.URL + "/search?q=test"}
	manifest := recon.Classify(server.URL, urls, nil)
	if len(manifest.Surfaces) != 2 {
		t.Fatalf("manifest surfaces = %d", len(manifest.Surfaces))
	}
	classified, total := SurfaceCoverage(server.URL, urls)
	if classified == 0 || total != 2 {
		t.Fatalf("coverage = %d/%d", classified, total)
	}

	resp, err := http.Get(urls[0])
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("mock target GET: %v %v", resp, err)
	}
	_ = resp.Body.Close()

	export := Export{
		Target: server.URL, Tokens: 1_000_000, Requests: 10, CostCents: 10,
		WallSeconds: 60, ToolCalls: 10, Findings: []verify.Finding{goodFinding()},
		SurfaceURLs: urls,
	}
	report := ReportFromExports("Mock dry run", []Export{export})
	if !strings.Contains(report, "All frozen gates pass") {
		t.Fatalf("mock report gates should pass:\n%s", report)
	}
}

func TestRunner_ReadExports(t *testing.T) {
	exports, err := ReadExports(strings.NewReader(`{"target":"a","tokens":5}`))
	if err != nil || len(exports) != 1 {
		t.Fatalf("single export = %v, %v", exports, err)
	}
	exports, err = ReadExports(strings.NewReader(`[{"target":"a"},{"target":"b"}]`))
	if err != nil || len(exports) != 2 {
		t.Fatalf("array export = %v, %v", exports, err)
	}
	if _, err := ReadExports(strings.NewReader(`{bad`)); err == nil {
		t.Fatal("bad JSON should error")
	}
}

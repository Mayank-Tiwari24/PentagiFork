package tools

import (
	"strings"
	"testing"

	"pentagi/pkg/verify"
)

func passFinding() verify.Finding {
	return verify.Finding{
		Title:             "IDOR on invoice export",
		Asset:             "app.example.com",
		Severity:          verify.SeverityHigh,
		ScopeProof:        "app.example.com is in the signed RoE allow list",
		Evidence:          "GET /invoices/1002 as user A returned user B invoice PDF",
		Payload:           "invoice id 1002",
		SuccessMarker:     "other tenant invoice number INV-1002 in response",
		NegativeControl:   "own invoice 1001 and random id 9999 returned 404",
		Impact:            "any authenticated user reads other tenants invoices",
		ReproductionSteps: []string{"login as A", "GET /invoices/1002"},
		Reproduced:        true,
		ControlDiffers:    true,
	}
}

func TestReportGate_NoFindingsUnaffected(t *testing.T) {
	success := Bool(true)
	tr := TaskResult{Success: &success, Result: "done", Message: "done"}
	if err := tr.Validate(); err != nil {
		t.Fatalf("report without findings refused: %v", err)
	}
}

func TestReportGate_PassFindingAccepted(t *testing.T) {
	success := Bool(true)
	tr := TaskResult{Success: &success, Result: "done", Message: "done",
		Findings: []verify.Finding{passFinding()}}
	if err := tr.Validate(); err != nil {
		t.Fatalf("PASS finding refused: %v", err)
	}
}

func TestReportGate_NonPassFindingsRefused(t *testing.T) {
	success := Bool(true)

	killed := passFinding()
	killed.ScopeProof = ""
	downgraded := passFinding()
	downgraded.Evidence = ""
	byDesign := passFinding()
	byDesign.ByDesign = true

	for name, finding := range map[string]verify.Finding{
		"out of scope": killed,
		"no evidence":  downgraded,
		"by design":    byDesign,
	} {
		tr := TaskResult{Success: &success, Result: "done", Message: "done",
			Findings: []verify.Finding{passFinding(), finding}}
		err := tr.Validate()
		if err == nil {
			t.Fatalf("%s: non-PASS finding accepted", name)
		}
		if !strings.Contains(err.Error(), "report refused") ||
			!strings.Contains(err.Error(), "IDOR on invoice export") {
			t.Fatalf("%s: refusal lacks verdict detail: %v", name, err)
		}
	}
}

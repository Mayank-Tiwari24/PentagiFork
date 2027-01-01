package opplan

import "testing"

func TestOpplan_Validate(t *testing.T) {
	valid := []Objective{
		{ID: "recon"},
		{ID: "hunt-idor", DependsOn: []string{"recon"}},
		{ID: "report", DependsOn: []string{"hunt-idor"}},
	}
	if err := Validate(valid); err != nil {
		t.Fatalf("valid plan: %v", err)
	}
	if err := Validate([]Objective{{ID: "a", DependsOn: []string{"b"}}, {ID: "b", DependsOn: []string{"a"}}}); err == nil {
		t.Fatal("cycle should fail")
	}
	if err := Validate([]Objective{{ID: "a", DependsOn: []string{"ghost"}}}); err == nil {
		t.Fatal("unknown dependency should fail")
	}
	if err := Validate([]Objective{{ID: "a"}, {ID: "a"}}); err == nil {
		t.Fatal("duplicate id should fail")
	}
}

func TestOpplan_Ready(t *testing.T) {
	plan := []Objective{
		{ID: "recon"},
		{ID: "hunt", DependsOn: []string{"recon"}},
		{ID: "report", DependsOn: []string{"hunt"}},
	}
	ready := Ready(plan, map[string]bool{})
	if len(ready) != 1 || ready[0].ID != "recon" {
		t.Fatalf("ready initially = %v", ready)
	}
	ready = Ready(plan, map[string]bool{"recon": true})
	if len(ready) != 1 || ready[0].ID != "hunt" {
		t.Fatalf("ready after recon = %v", ready)
	}
}

func TestOpplan_CanComplete(t *testing.T) {
	obj := Objective{ID: "hunt", RequiredEvidence: []string{"request-response", "negative-control"}}
	ok, missing := CanComplete(obj, map[string]bool{"request-response": true})
	if ok || len(missing) != 1 {
		t.Fatalf("incomplete evidence: ok=%v missing=%v", ok, missing)
	}
	ok, _ = CanComplete(obj, map[string]bool{"request-response": true, "negative-control": true})
	if !ok {
		t.Fatal("full evidence should complete")
	}
	downgraded := Objective{ID: "hunt", VerificationOutcome: "DOWNGRADE"}
	if ok, _ := CanComplete(downgraded, nil); ok {
		t.Fatal("downgraded finding must not complete as done")
	}
	killed := Objective{ID: "hunt", VerificationOutcome: "KILL"}
	if ok, _ := CanComplete(killed, nil); !ok {
		t.Fatal("killed finding completes as verified non-finding")
	}
}

func TestOpplan_EncodeDecode(t *testing.T) {
	obj := Objective{ID: "hunt", DependsOn: []string{"recon"}, Role: "pentester", BudgetTokens: 500000, Playbook: "idor"}
	decoded, ok := Decode(Encode(obj))
	if !ok || decoded.ID != "hunt" || decoded.BudgetTokens != 500000 {
		t.Fatalf("round trip = %+v ok=%v", decoded, ok)
	}
	if _, ok := Decode("legacy free text context"); ok {
		t.Fatal("legacy context should not decode as objective")
	}
	if _, ok := Decode(""); ok {
		t.Fatal("empty context should not decode")
	}
}

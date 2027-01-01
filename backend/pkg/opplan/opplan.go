// Package opplan carries objective metadata for subtasks: dependencies,
// required evidence, eligible role, token budget and verification link.
//
// A subtask list without this is just prose. With it, completion can be
// evidence-gated (a hunt objective is not done because the agent says so,
// but because the required evidence exists and the verifier passed), and
// planning can see what is actually ready to run.
package opplan

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"pentagi/pkg/verify"
)

// Objective is the metadata attached to one subtask.
type Objective struct {
	ID               string   `json:"id"` // stable slug, usually the subtask title
	DependsOn        []string `json:"depends_on,omitempty"`
	RequiredEvidence []string `json:"required_evidence,omitempty"`
	Role             string   `json:"role,omitempty"` // eligible agent role, e.g. pentester
	BudgetTokens     int64    `json:"budget_tokens,omitempty"`
	Playbook         string   `json:"playbook,omitempty"`
	// VerificationOutcome is set when verify_finding judged this
	// objective's finding: PASS / KILL / CHAIN-REQUIRED / DOWNGRADE.
	VerificationOutcome string `json:"verification_outcome,omitempty"`
}

// Validate checks a plan: unique IDs, dependencies exist, no cycles.
func Validate(objectives []Objective) error {
	byID := make(map[string]Objective, len(objectives))
	for _, obj := range objectives {
		if strings.TrimSpace(obj.ID) == "" {
			return fmt.Errorf("opplan: objective with empty id")
		}
		if _, dup := byID[obj.ID]; dup {
			return fmt.Errorf("opplan: duplicate objective id %q", obj.ID)
		}
		byID[obj.ID] = obj
	}
	for _, obj := range objectives {
		for _, dep := range obj.DependsOn {
			if dep == obj.ID {
				return fmt.Errorf("opplan: objective %q depends on itself", obj.ID)
			}
			if _, ok := byID[dep]; !ok {
				return fmt.Errorf("opplan: objective %q depends on unknown %q", obj.ID, dep)
			}
		}
	}
	// Cycle check via DFS colours.
	const (
		white = 0
		grey  = 1
		black = 2
	)
	colour := make(map[string]int)
	var visit func(id string) error
	visit = func(id string) error {
		colour[id] = grey
		for _, dep := range byID[id].DependsOn {
			switch colour[dep] {
			case grey:
				return fmt.Errorf("opplan: dependency cycle through %q", dep)
			case white:
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		colour[id] = black
		return nil
	}
	for _, obj := range objectives {
		if colour[obj.ID] == white {
			if err := visit(obj.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// Ready returns objectives whose dependencies are all completed and which
// are not themselves completed, in plan order.
func Ready(objectives []Objective, completed map[string]bool) []Objective {
	var ready []Objective
	for _, obj := range objectives {
		if completed[obj.ID] {
			continue
		}
		blocked := false
		for _, dep := range obj.DependsOn {
			if !completed[dep] {
				blocked = true
				break
			}
		}
		if !blocked {
			ready = append(ready, obj)
		}
	}
	return ready
}

// CanComplete is the evidence-required completion gate. An objective with
// required evidence cannot complete until that evidence is present; a
// hunt objective linked to verification cannot complete as a win unless
// the gate outcome is PASS (KILL completes as "no finding", which is a
// legitimate finish but must be recorded as such by the caller).
func CanComplete(obj Objective, evidence map[string]bool) (bool, []string) {
	var missing []string
	for _, required := range obj.RequiredEvidence {
		if !evidence[required] {
			missing = append(missing, "evidence:"+required)
		}
	}
	switch verify.Outcome(obj.VerificationOutcome) {
	case verify.OutcomePass, verify.OutcomeKill, "":
		// PASS: verified win. KILL: verified non-finding. Empty: this
		// objective was not a finding hunt.
	default:
		missing = append(missing, "verification:"+obj.VerificationOutcome)
	}
	sort.Strings(missing)
	return len(missing) == 0, missing
}

// Encode serializes objective metadata for the subtask context column.
func Encode(obj Objective) string {
	data, err := json.Marshal(obj)
	if err != nil {
		return ""
	}
	return string(data)
}

// Decode parses objective metadata from a subtask context. Empty or
// legacy free-text context yields ok=false, never an error: old subtasks
// keep working.
func Decode(context string) (Objective, bool) {
	context = strings.TrimSpace(context)
	if !strings.HasPrefix(context, "{") {
		return Objective{}, false
	}
	var obj Objective
	if err := json.Unmarshal([]byte(context), &obj); err != nil || obj.ID == "" {
		return Objective{}, false
	}
	return obj, true
}

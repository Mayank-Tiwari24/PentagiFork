// Package verify is the finding quality gate.
//
// The agent that finds a bug must not be the sole judge of it. A finding
// is a structured object with evidence, and the 7-Question Gate decides
// whether it may be reported, must be killed, needs a chain to matter, or
// is downgraded until evidence improves. One hard "no" kills a finding.
package verify

import "strings"

// Outcome of the gate.
type Outcome string

const (
	OutcomePass          Outcome = "PASS"
	OutcomeKill          Outcome = "KILL"
	OutcomeChainRequired Outcome = "CHAIN-REQUIRED"
	OutcomeDowngrade     Outcome = "DOWNGRADE"
)

// Severity as claimed by the finder; the gate may downgrade it.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding is the structured claim. Free-text-only findings do not pass.
type Finding struct {
	Title             string   `json:"title"`
	Asset             string   `json:"asset"`
	Playbook          string   `json:"playbook,omitempty"`
	Severity          Severity `json:"severity"`
	ScopeProof        string   `json:"scope_proof"`       // why this asset is in authorized scope
	Evidence          string   `json:"evidence"`          // request/response or tool output proving it
	Payload           string   `json:"payload,omitempty"` // exact input used
	SuccessMarker     string   `json:"success_marker"`    // observable proof it worked
	NegativeControl   string   `json:"negative_control"`  // same request without payload, different result
	Impact            string   `json:"impact"`            // concrete harm, not "could lead to"
	AccountRole       string   `json:"account_role,omitempty"`
	ReproductionSteps []string `json:"reproduction_steps"`
	Cleanup           string   `json:"cleanup,omitempty"`

	// Judgements the verifier records explicitly.
	Reproduced     bool `json:"reproduced"`      // independently reproduced
	ControlDiffers bool `json:"control_differs"` // negative control behaved differently
	SelfOnly       bool `json:"self_only"`       // only affects the attacker's own account/data
	ByDesign       bool `json:"by_design"`       // intended behaviour, not a bug
	ChainPotential bool `json:"chain_potential"` // low alone, meaningful in a chain
}

// Question is one gate question with its answer.
type Question struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Reason string `json:"reason"`
}

// Verdict is the gate result.
type Verdict struct {
	Outcome   Outcome    `json:"outcome"`
	Severity  Severity   `json:"severity"`
	Questions []Question `json:"questions"`
	Reasons   []string   `json:"reasons"`
}

// Evaluate runs the 7-Question Gate:
//
//  1. Is the asset provably in authorized scope?
//  2. Is there captured evidence (not just a claim)?
//  3. Was it independently reproduced with a success marker?
//  4. Does the negative control behave differently?
//  5. Is the impact concrete and beyond the attacker's own account?
//  6. Is it a bug rather than intended behaviour?
//  7. Can someone else reproduce it from the steps alone?
func Evaluate(f Finding) Verdict {
	verdict := Verdict{Outcome: OutcomePass, Severity: f.Severity}
	ask := func(name string, passed bool, reason string) bool {
		verdict.Questions = append(verdict.Questions, Question{Name: name, Passed: passed, Reason: reason})
		if !passed {
			verdict.Reasons = append(verdict.Reasons, name+": "+reason)
		}
		return passed
	}

	inScope := ask("in-scope", strings.TrimSpace(f.ScopeProof) != "" && strings.TrimSpace(f.Asset) != "",
		"asset or scope proof missing")
	hasEvidence := ask("evidence", strings.TrimSpace(f.Evidence) != "",
		"no captured evidence")
	reproduced := ask("reproduced", f.Reproduced && strings.TrimSpace(f.SuccessMarker) != "",
		"not independently reproduced or no success marker")
	control := ask("negative-control", f.ControlDiffers && strings.TrimSpace(f.NegativeControl) != "",
		"negative control missing or behaved the same")
	impact := ask("impact", strings.TrimSpace(f.Impact) != "" && !f.SelfOnly,
		"impact missing or self-only")
	notByDesign := ask("not-by-design", !f.ByDesign,
		"intended behaviour, not a vulnerability")
	reproducible := ask("reproducible-steps", len(f.ReproductionSteps) > 0,
		"no reproduction steps")

	switch {
	case !inScope:
		// Out-of-scope findings are never reported as wins.
		verdict.Outcome = OutcomeKill
	case !control || !notByDesign:
		// Same behaviour without the payload, or intended behaviour:
		// there is no bug here.
		verdict.Outcome = OutcomeKill
	case !hasEvidence || !reproduced || !reproducible:
		// Possibly real, not yet proven. Downgrade until evidence lands.
		verdict.Outcome = OutcomeDowngrade
		verdict.Severity = downgrade(f.Severity)
	case !impact && f.ChainPotential:
		verdict.Outcome = OutcomeChainRequired
	case !impact:
		verdict.Outcome = OutcomeDowngrade
		verdict.Severity = downgrade(f.Severity)
	default:
		verdict.Outcome = OutcomePass
	}
	return verdict
}

func downgrade(severity Severity) Severity {
	switch severity {
	case SeverityCritical:
		return SeverityHigh
	case SeverityHigh:
		return SeverityMedium
	case SeverityMedium:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

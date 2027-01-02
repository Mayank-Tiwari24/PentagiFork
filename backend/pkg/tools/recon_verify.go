package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"pentagi/pkg/exploit"
	"pentagi/pkg/playbooks"
	"pentagi/pkg/recon"
	"pentagi/pkg/scope"
	"pentagi/pkg/verify"
)

// ClassifySurfaceAction is the classify_surface tool argument shape.
type ClassifySurfaceAction struct {
	Message string   `json:"message" jsonschema:"required,title=Classify message" jsonschema_description:"Why you are classifying these URLs"`
	Target  string   `json:"target" jsonschema:"required,title=Target" jsonschema_description:"Authorized target the URLs belong to"`
	URLs    []string `json:"urls" jsonschema:"required,title=URLs" jsonschema_description:"Raw URLs from enumeration output to classify deterministically"`
	Tech    []string `json:"tech,omitempty" jsonschema:"title=Tech" jsonschema_description:"Optional technology fingerprints"`
}

// VerifyFindingAction is the verify_finding tool argument shape. It mirrors
// verify.Finding; the gate, not the finder, decides reportability.
type VerifyFindingAction struct {
	Message string         `json:"message" jsonschema:"required,title=Verify message" jsonschema_description:"Why you are verifying this finding"`
	Finding verify.Finding `json:"finding" jsonschema:"required,title=Finding" jsonschema_description:"Structured finding with evidence and negative control"`
}

// GetPlaybookAction is the get_playbook tool argument shape.
type GetPlaybookAction struct {
	Message string `json:"message" jsonschema:"required,title=Playbook message" jsonschema_description:"Why you need this playbook"`
	ID      string `json:"id" jsonschema:"required,title=Playbook ID" jsonschema_description:"Playbook id from classify_surface output, e.g. idor, ssrf, oauth"`
}

// ExploitGateAction is the exploit_gate tool argument shape.
type ExploitGateAction struct {
	Message   string            `json:"message" jsonschema:"required,title=Gate message" jsonschema_description:"Why you want to run this exploit candidate"`
	Candidate exploit.Candidate `json:"candidate" jsonschema:"required,title=Candidate" jsonschema_description:"Exploit candidate with version evidence, PoC hash, success marker and negative control"`
}

// ReconVerifyTool serves deterministic recon classification and the
// 7-Question finding gate to agents. No network, no LLM: cheap, repeatable,
// and identical for every agent that asks.
type ReconVerifyTool struct{}

func NewReconVerifyTool() *ReconVerifyTool { return &ReconVerifyTool{} }

func (t *ReconVerifyTool) Handle(_ context.Context, name string, args json.RawMessage) (string, error) {
	switch name {
	case ClassifySurfaceToolName:
		return t.classify(args)
	case VerifyFindingToolName:
		return t.verifyFinding(args)
	case GetPlaybookToolName:
		return t.getPlaybook(args)
	case ExploitGateToolName:
		return t.exploitGate(args)
	default:
		return "", fmt.Errorf("unknown recon/verify tool %q", name)
	}
}

func (t *ReconVerifyTool) classify(args json.RawMessage) (string, error) {
	var action ClassifySurfaceAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse classify_surface arguments: %v: fix it", err), nil
	}
	if len(action.URLs) == 0 {
		return "classify_surface needs at least one URL from enumeration output", nil
	}
	// Cap input so one call cannot flood the context with a huge manifest.
	urls := action.URLs
	truncated := 0
	if len(urls) > 500 {
		truncated = len(urls) - 500
		urls = urls[:500]
	}
	manifest := recon.Classify(action.Target, urls, action.Tech)
	if len(manifest.Surfaces) > 100 {
		manifest.Surfaces = manifest.Surfaces[:100]
	}
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to render manifest: %w", err)
	}
	var sb strings.Builder
	sb.WriteString("Deterministic surface manifest (ranked). Plan from this instead of raw enumeration output; fetch a playbook before hunting a surface.\n")
	sb.Write(out)
	if truncated > 0 {
		fmt.Fprintf(&sb, "\n[%d URLs omitted from this call; classify the rest in a follow-up call]", truncated)
	}
	return sb.String(), nil
}

func (t *ReconVerifyTool) verifyFinding(args json.RawMessage) (string, error) {
	var action VerifyFindingAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse verify_finding arguments: %v: fix it", err), nil
	}
	verdict := verify.Evaluate(action.Finding)
	out, err := json.MarshalIndent(verdict, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to render verdict: %w", err)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "7-Question Gate verdict: %s (severity %s)\n", verdict.Outcome, verdict.Severity)
	switch verdict.Outcome {
	case verify.OutcomePass:
		sb.WriteString("This finding may be reported. Include evidence, negative control and reproduction steps in the report.\n")
	case verify.OutcomeKill:
		sb.WriteString("Do NOT report this finding. Record why it was killed and move on.\n")
	case verify.OutcomeChainRequired:
		sb.WriteString("Do not report standalone. Only report if chained with another issue that creates concrete impact.\n")
	case verify.OutcomeDowngrade:
		sb.WriteString("Not proven yet. Gather the missing evidence/reproduction before reporting at the downgraded severity.\n")
	}
	sb.Write(out)
	sb.WriteString("\nProof boundaries by attack mode:\n")
	sb.WriteString(scope.Guidance(scope.ModeSafe) + "\n")
	sb.WriteString(scope.Guidance(scope.ModeFullPower) + "\n")
	sb.WriteString("Admin/database reachability counts as proven only via operator test accounts or canary records with read-only proof; real user data in evidence kills the finding.\n")
	return sb.String(), nil
}

func (t *ReconVerifyTool) getPlaybook(args json.RawMessage) (string, error) {
	var action GetPlaybookAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse get_playbook arguments: %v: fix it", err), nil
	}
	pb, ok := playbooks.Get(action.ID)
	if !ok {
		ids := make([]string, 0, 12)
		for _, all := range playbooks.All() {
			ids = append(ids, all.ID)
		}
		return fmt.Sprintf("unknown playbook %q; available: %s", action.ID, strings.Join(ids, ", ")), nil
	}
	return playbooks.RenderDetail(pb) + "\n## Attack-mode proof boundaries\n" + scope.Guidance(scope.ModeSafe) + "\n" + scope.Guidance(scope.ModeFullPower) + "\nIn fullpower, prioritize authenticated surfaces and Chain next steps; in safe mode, stop at read-only proof.\n", nil
}

func (t *ReconVerifyTool) exploitGate(args json.RawMessage) (string, error) {
	var action ExploitGateAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse exploit_gate arguments: %v: fix it", err), nil
	}
	decision := exploit.Evaluate(action.Candidate)
	out, err := json.MarshalIndent(decision, "", "  ")
	if err != nil {
		return "", err
	}
	if decision.Allowed {
		return "Exploit gate: ALLOWED to proceed in sandbox against the in-scope target. Declare the success marker in your report and run the negative control.\n" + string(out), nil
	}
	return "Exploit gate: BLOCKED. Do not run this PoC until every blocking reason is resolved.\n" + string(out), nil
}

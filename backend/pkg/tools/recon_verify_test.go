package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestReconVerify_Classify(t *testing.T) {
	tool := NewReconVerifyTool()
	args, _ := json.Marshal(ClassifySurfaceAction{
		Message: "classify",
		Target:  "app.example.com",
		URLs: []string{
			"https://app.example.com/api/users/123",
			"https://app.example.com/search?q=test",
			"not a url",
		},
	})
	out, err := tool.Handle(context.Background(), ClassifySurfaceToolName, args)
	if err != nil {
		t.Fatalf("classify error: %v", err)
	}
	if !strings.Contains(out, "manifest") || !strings.Contains(out, "app.example.com") {
		t.Fatalf("unexpected classify output: %s", out)
	}
}

func TestReconVerify_ClassifyEmpty(t *testing.T) {
	tool := NewReconVerifyTool()
	out, err := tool.Handle(context.Background(), ClassifySurfaceToolName, json.RawMessage(`{"message":"x","target":"a","urls":[]}`))
	if err != nil || !strings.Contains(out, "at least one URL") {
		t.Fatalf("empty classify = %q, %v", out, err)
	}
}

func TestReconVerify_VerifyPassAndKill(t *testing.T) {
	tool := NewReconVerifyTool()
	pass := `{"message":"v","finding":{"title":"IDOR","asset":"https://app.example.com/api/users/124","severity":"high","scope_proof":"app.example.com in RoE v1","evidence":"GET /api/users/124 returned another user","payload":"124","success_marker":"other user email in response","negative_control":"own id returns own data","impact":"any user reads any profile","reproduction_steps":["login as A","GET /api/users/124"],"reproduced":true,"control_differs":true}}`
	out, err := tool.Handle(context.Background(), VerifyFindingToolName, json.RawMessage(pass))
	if err != nil || !strings.Contains(out, "PASS") {
		t.Fatalf("pass verdict = %q, %v", out, err)
	}

	kill := `{"message":"v","finding":{"title":"x","asset":"https://evil.example.net/","severity":"high","evidence":"e","success_marker":"m","negative_control":"c","impact":"i","reproduction_steps":["s"],"reproduced":true,"control_differs":true}}`
	out, err = tool.Handle(context.Background(), VerifyFindingToolName, json.RawMessage(kill))
	if err != nil || !strings.Contains(out, "KILL") || !strings.Contains(out, "Do NOT report") {
		t.Fatalf("kill verdict = %q, %v", out, err)
	}
}

func TestReconVerify_BadArgs(t *testing.T) {
	tool := NewReconVerifyTool()
	out, err := tool.Handle(context.Background(), VerifyFindingToolName, json.RawMessage(`{bad`))
	if err != nil || !strings.Contains(out, "failed to parse") {
		t.Fatalf("bad args = %q, %v", out, err)
	}
	if _, err := tool.Handle(context.Background(), "nope", json.RawMessage(`{}`)); err == nil {
		t.Fatal("unknown tool should error")
	}
}

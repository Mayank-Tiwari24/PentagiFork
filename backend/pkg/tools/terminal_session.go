package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	termsession "pentagi/pkg/terminal"
)

// TerminalSessionAction is the terminal_session tool argument shape.
type TerminalSessionAction struct {
	Message string `json:"message" jsonschema:"required,title=Session message" jsonschema_description:"Why you are using the persistent session"`
	Action  string `json:"action" jsonschema:"required,type=string,enum=create,enum=send,enum=read,enum=interrupt,enum=kill,enum=list" jsonschema_description:"create starts a named tmux session, send types input, read returns only new output, interrupt sends Ctrl-C, kill ends it, list shows sessions"`
	Name    string `json:"name,omitempty" jsonschema:"title=Session name" jsonschema_description:"Session name (letters, digits, dash, underscore)"`
	Input   string `json:"input,omitempty" jsonschema:"title=Input" jsonschema_description:"Command/input to type into the session (create: initial command, send: input line)"`
}

// terminalSessionTool exposes persistent tmux sessions to the pentester.
// The manager lives on the flow executor so sessions survive across
// subtasks of the same flow; the runner is the existing Docker exec path.
type terminalSessionTool struct {
	manager *termsession.Manager
}

func (t *terminalSessionTool) Handle(ctx context.Context, _ string, args json.RawMessage) (string, error) {
	var action TerminalSessionAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse terminal_session arguments: %v: fix it", err), nil
	}
	now := time.Now()
	switch action.Action {
	case "create":
		if err := t.manager.Create(ctx, action.Name, action.Input, now); err != nil {
			return fmt.Sprintf("terminal_session create failed: %v", err), nil
		}
		return fmt.Sprintf("session %q created; use action=read for output, action=send for more input", action.Name), nil
	case "send":
		if err := t.manager.Send(ctx, action.Name, action.Input, now); err != nil {
			return fmt.Sprintf("terminal_session send failed: %v", err), nil
		}
		return "input sent; use action=read to collect new output", nil
	case "read":
		delta, stale, err := t.manager.Read(ctx, action.Name, now)
		if err != nil {
			return fmt.Sprintf("terminal_session read failed: %v", err), nil
		}
		if delta == "" {
			if stale {
				return "[no new output; pane unchanged across reads — the process may be waiting for input or stuck. Send input, interrupt, or pivot.]", nil
			}
			return "[no new output yet]", nil
		}
		if stale {
			delta += "\n[pane unchanged across reads — possibly waiting for input]"
		}
		return delta, nil
	case "interrupt":
		if err := t.manager.Interrupt(ctx, action.Name, now); err != nil {
			return fmt.Sprintf("terminal_session interrupt failed: %v", err), nil
		}
		return "Ctrl-C sent", nil
	case "kill":
		if err := t.manager.Kill(ctx, action.Name); err != nil {
			return fmt.Sprintf("terminal_session kill failed: %v", err), nil
		}
		return fmt.Sprintf("session %q killed", action.Name), nil
	case "list":
		names := t.manager.List(now)
		if len(names) == 0 {
			return "no live sessions", nil
		}
		return "live sessions: " + strings.Join(names, ", "), nil
	default:
		return fmt.Sprintf("unknown terminal_session action %q; use create/send/read/interrupt/kill/list", action.Action), nil
	}
}

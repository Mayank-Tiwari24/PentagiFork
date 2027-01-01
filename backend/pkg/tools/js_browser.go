package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"pentagi/pkg/jsbrowser"
)

// JSBrowserAction is the js_browser tool argument shape. There is
// deliberately no evaluate action.
type JSBrowserAction struct {
	Message  string `json:"message" jsonschema:"required,title=Browser message" jsonschema_description:"Why you are using the JS browser"`
	Action   string `json:"action" jsonschema:"required,type=string,enum=navigate,enum=click,enum=type,enum=submit,enum=wait,enum=snapshot,enum=screenshot" jsonschema_description:"navigate opens a URL, click/type/submit act on a CSS selector, wait polls for text, snapshot returns page text, screenshot captures the page"`
	URL      string `json:"url,omitempty" jsonschema:"title=URL" jsonschema_description:"URL for navigate"`
	Selector string `json:"selector,omitempty" jsonschema:"title=CSS selector" jsonschema_description:"CSS selector for click/type/submit"`
	Value    string `json:"value,omitempty" jsonschema:"title=Value" jsonschema_description:"Value to type; never echoed back"`
	Target   string `json:"target,omitempty" jsonschema:"title=Target" jsonschema_description:"Text to wait for in wait"`
}

// jsBrowserTool wraps pkg/jsbrowser with the flow scope gate. The Chrome
// session (cookies) lives on the flow executor and is never returned.
type jsBrowserTool struct {
	browser *jsbrowser.Browser
}

func (t *jsBrowserTool) Handle(ctx context.Context, _ string, args json.RawMessage) (string, error) {
	var action JSBrowserAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse js_browser arguments: %v: fix it", err), nil
	}

	if action.Action == "screenshot" {
		png, err := t.browser.Screenshot(ctx)
		if err != nil {
			return fmt.Sprintf("js_browser screenshot failed: %v", err), nil
		}
		sum := sha256.Sum256(png)
		return fmt.Sprintf("screenshot captured: %d bytes, sha256 %s (image bytes are not returned to context)",
			len(png), hex.EncodeToString(sum[:])), nil
	}

	var snap jsbrowser.Snapshot
	var err error
	switch action.Action {
	case "navigate":
		snap, err = t.browser.Navigate(ctx, action.URL)
	case "click":
		snap, err = t.browser.Click(ctx, action.Selector)
	case "type":
		snap, err = t.browser.Type(ctx, action.Selector, action.Value)
	case "submit":
		snap, err = t.browser.Submit(ctx, action.Selector)
	case "wait":
		snap, err = t.browser.WaitText(ctx, action.Target, 15*time.Second)
	case "snapshot":
		snap, err = t.browser.Snapshot(ctx)
	default:
		return fmt.Sprintf("unknown js_browser action %q; use navigate/click/type/submit/wait/snapshot/screenshot", action.Action), nil
	}
	if err != nil {
		return fmt.Sprintf("js_browser %s failed: %v", action.Action, err), nil
	}
	out, marshalErr := json.MarshalIndent(snap, "", "  ")
	if marshalErr != nil {
		return "", marshalErr
	}
	return string(out), nil
}

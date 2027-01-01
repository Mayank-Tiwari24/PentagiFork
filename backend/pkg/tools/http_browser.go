package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"pentagi/pkg/httpbrowser"
)

// HTTPBrowserAction is the http_browser tool argument shape.
type HTTPBrowserAction struct {
	Message string            `json:"message" jsonschema:"required,title=Browser message" jsonschema_description:"Why you are using the HTTP browser"`
	Action  string            `json:"action" jsonschema:"required,type=string,enum=navigate,enum=click,enum=submit,enum=wait,enum=snapshot" jsonschema_description:"navigate opens a URL, click follows a link by text or index, submit fills and submits a form, wait polls for text, snapshot returns the current page"`
	URL     string            `json:"url,omitempty" jsonschema:"title=URL" jsonschema_description:"URL for navigate"`
	Target  string            `json:"target,omitempty" jsonschema:"title=Target" jsonschema_description:"Link text or index for click; text to wait for in wait"`
	Form    int               `json:"form,omitempty" jsonschema:"title=Form index" jsonschema_description:"Form index from the snapshot for submit"`
	Values  map[string]string `json:"values,omitempty" jsonschema:"title=Form values" jsonschema_description:"Field values to submit; hidden defaults such as CSRF tokens are filled automatically and never shown"`
}

// httpBrowserTool wraps pkg/httpbrowser with the flow scope gate. The
// browser instance (cookie jar) lives on the flow executor so an
// authenticated session survives across subtasks; cookies themselves are
// never returned to the agent.
type httpBrowserTool struct {
	browser *httpbrowser.Browser
}

func (t *httpBrowserTool) Handle(ctx context.Context, _ string, args json.RawMessage) (string, error) {
	var action HTTPBrowserAction
	if err := json.Unmarshal(args, &action); err != nil {
		return fmt.Sprintf("failed to parse http_browser arguments: %v: fix it", err), nil
	}
	var page *httpbrowser.Page
	var err error
	switch action.Action {
	case "navigate":
		page, err = t.browser.Navigate(ctx, action.URL)
	case "click":
		page, err = t.browser.Click(ctx, action.Target)
	case "submit":
		page, err = t.browser.Submit(ctx, action.Form, action.Values)
	case "wait":
		page, err = t.browser.WaitFor(ctx, action.Target, 15*time.Second)
	case "snapshot":
		page = t.browser.Snapshot()
		if page == nil {
			return "no page loaded; navigate first", nil
		}
	default:
		return fmt.Sprintf("unknown http_browser action %q; use navigate/click/submit/wait/snapshot", action.Action), nil
	}
	if err != nil {
		return fmt.Sprintf("http_browser %s failed: %v", action.Action, err), nil
	}
	out, marshalErr := json.MarshalIndent(page, "", "  ")
	if marshalErr != nil {
		return "", marshalErr
	}
	return string(out), nil
}

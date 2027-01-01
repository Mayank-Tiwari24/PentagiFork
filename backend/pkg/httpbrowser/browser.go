// Package httpbrowser is the safe HTTP-level browser: navigate, follow
// links, fill and submit forms, and snapshot pages as text.
//
// It exists because the scraper browser is read-only and full browser
// automation (Playwright/chromedp) is heavy. This tool covers authenticated
// form flows with three hard rules:
//   - every request, including every redirect hop, passes the scope check;
//   - session cookies live in the jar and are never returned to the agent;
//   - there is no JavaScript evaluation at all.
package httpbrowser

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// ScopeCheck refuses a host:port outside the authorized RoE.
type ScopeCheck func(host string, port int) error

// Link is one anchor on the current page.
type Link struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

// Form is one form on the current page.
type Form struct {
	Index  int               `json:"index"`
	Action string            `json:"action"`
	Method string            `json:"method"`
	Fields map[string]string `json:"fields"`
}

// Page is a text snapshot of the current page (screenshot equivalent).
type Page struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Links  []Link `json:"links,omitempty"`
	Forms  []Form `json:"forms,omitempty"`
}

// Browser holds one cookie jar (one authenticated session) per instance.
type Browser struct {
	client *http.Client
	check  ScopeCheck
	page   *Page
	forms  []formState
}

type formState struct {
	action string
	method string
	fields map[string]string
}

// New builds a browser. check may be nil only when scope enforcement is
// off; when set, it gates the initial URL and every redirect.
func New(check ScopeCheck) *Browser {
	jar, _ := cookiejar.New(nil)
	b := &Browser{check: check}
	b.client = &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("httpbrowser: too many redirects")
			}
			return b.checkURL(req.URL)
		},
	}
	return b
}

func (b *Browser) checkURL(u *url.URL) error {
	if b.check == nil {
		return nil
	}
	port := 0
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	} else if u.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	if err := b.check(u.Hostname(), port); err != nil {
		return fmt.Errorf("httpbrowser: scope refused %s: %w", u.Host, err)
	}
	return nil
}

// Navigate GETs a URL and snapshots the page.
func (b *Browser) Navigate(ctx context.Context, rawURL string) (*Page, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("httpbrowser: invalid URL %q", rawURL)
	}
	if err := b.checkURL(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return b.do(req)
}

// Click follows the link whose text contains the given string
// (case-insensitive), or a numeric link index.
func (b *Browser) Click(ctx context.Context, target string) (*Page, error) {
	if b.page == nil {
		return nil, fmt.Errorf("httpbrowser: no page loaded; navigate first")
	}
	if idx, err := strconv.Atoi(strings.TrimSpace(target)); err == nil {
		if idx < 0 || idx >= len(b.page.Links) {
			return nil, fmt.Errorf("httpbrowser: link index %d out of range", idx)
		}
		return b.Navigate(ctx, b.page.Links[idx].URL)
	}
	for _, link := range b.page.Links {
		if strings.Contains(strings.ToLower(link.Text), strings.ToLower(target)) {
			return b.Navigate(ctx, link.URL)
		}
	}
	return nil, fmt.Errorf("httpbrowser: no link matching %q", target)
}

// Submit fills form fields (merged over the form's defaults, including
// hidden CSRF fields) and submits it. Field values are sent to the target
// only; they are not echoed back in the snapshot.
func (b *Browser) Submit(ctx context.Context, formIndex int, values map[string]string) (*Page, error) {
	if b.page == nil || formIndex < 0 || formIndex >= len(b.forms) {
		return nil, fmt.Errorf("httpbrowser: form index %d out of range", formIndex)
	}
	form := b.forms[formIndex]
	data := url.Values{}
	for k, v := range form.fields {
		data.Set(k, v)
	}
	for k, v := range values {
		data.Set(k, v)
	}
	action, err := url.Parse(form.action)
	if err != nil {
		return nil, err
	}
	if err := b.checkURL(action); err != nil {
		return nil, err
	}

	var req *http.Request
	if form.method == http.MethodGet {
		action.RawQuery = data.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, action.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, action.String(), strings.NewReader(data.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, err
	}
	return b.do(req)
}

// WaitFor polls the current URL until the page text contains needle or the
// timeout expires. Returns the last snapshot either way.
func (b *Browser) WaitFor(ctx context.Context, needle string, timeout time.Duration) (*Page, error) {
	if b.page == nil {
		return nil, fmt.Errorf("httpbrowser: no page loaded; navigate first")
	}
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(b.page.Text, needle) {
			return b.page, nil
		}
		if time.Now().After(deadline) {
			return b.page, fmt.Errorf("httpbrowser: %q not found within %s", needle, timeout)
		}
		select {
		case <-ctx.Done():
			return b.page, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if _, err := b.Navigate(ctx, b.page.URL); err != nil {
			return b.page, err
		}
	}
}

// Snapshot returns the current page without a network request.
func (b *Browser) Snapshot() *Page { return b.page }

func (b *Browser) do(req *http.Request) (*Page, error) {
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	page, forms := parsePage(resp.Request.URL, resp.StatusCode, body)
	b.page = page
	b.forms = forms
	return page, nil
}

func parsePage(base *url.URL, status int, body []byte) (*Page, []formState) {
	page := &Page{URL: base.String(), Status: status}
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		page.Text = truncate(string(body), 8000)
		return page, nil
	}
	var text strings.Builder
	var forms []formState
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "title":
				if n.FirstChild != nil {
					page.Title = strings.TrimSpace(n.FirstChild.Data)
				}
			case "a":
				href := attr(n, "href")
				if href != "" {
					if resolved, err := base.Parse(href); err == nil {
						page.Links = append(page.Links, Link{Text: strings.TrimSpace(nodeText(n)), URL: resolved.String()})
					}
				}
			case "form":
				action := attr(n, "action")
				resolved := base
				if action != "" {
					if r, err := base.Parse(action); err == nil {
						resolved = r
					}
				}
				method := strings.ToUpper(attr(n, "method"))
				if method == "" {
					method = http.MethodGet
				}
				form := formState{action: resolved.String(), method: method, fields: map[string]string{}}
				collectFields(n, form.fields)
				forms = append(forms, form)
				page.Forms = append(page.Forms, Form{
					Index: len(forms) - 1, Action: form.action, Method: method,
					Fields: fieldNames(form.fields),
				})
			case "script", "style", "noscript":
				return // never surface script/style bodies
			}
		}
		if n.Type == html.TextNode {
			if trimmed := strings.TrimSpace(n.Data); trimmed != "" {
				text.WriteString(trimmed)
				text.WriteString("\n")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	page.Text = truncate(text.String(), 8000)
	return page, forms
}

// fieldNames exposes field names with empty values: defaults (CSRF tokens
// included) are submitted by the browser but never shown to the agent.
func fieldNames(fields map[string]string) map[string]string {
	out := make(map[string]string, len(fields))
	for k := range fields {
		out[k] = ""
	}
	return out
}

func collectFields(n *html.Node, fields map[string]string) {
	if n.Type == html.ElementNode && (n.Data == "input" || n.Data == "textarea" || n.Data == "select") {
		if name := attr(n, "name"); name != "" {
			fields[name] = attr(n, "value")
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectFields(c, fields)
	}
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func nodeText(n *html.Node) string {
	var sb strings.Builder
	var walk func(*html.Node)
	walk = func(c *html.Node) {
		if c.Type == html.TextNode {
			sb.WriteString(c.Data)
		}
		for child := c.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return sb.String()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n[truncated]"
}

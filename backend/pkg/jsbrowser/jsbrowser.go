// Package jsbrowser is the JavaScript-capable browser automation tool
// (headless Chrome via chromedp), for JS-heavy targets the HTTP browser
// cannot drive.
//
// Hard rules, same as pkg/httpbrowser:
//   - every navigation target passes the scope check before loading, and
//     the landed URL is checked again after click/submit (redirects);
//   - network requests observed during a page load are scope-checked and
//     a violation aborts the session;
//   - cookies/session state live in Chrome and are never returned;
//   - there is no agent-facing JavaScript evaluation action at all.
//
// The Driver interface keeps the gate logic unit-testable with a fake;
// live Chrome verification happens on the operator's host.
package jsbrowser

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// ScopeCheck refuses a host:port outside the authorized RoE.
type ScopeCheck func(host string, port int) error

// Snapshot is the agent-visible page view. No cookies, no storage.
type Snapshot struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Driver is the browser engine surface the gate logic drives.
type Driver interface {
	Navigate(ctx context.Context, url string) error
	Click(ctx context.Context, selector string) error
	Type(ctx context.Context, selector, value string) error
	Submit(ctx context.Context, selector string) error
	WaitText(ctx context.Context, text string, timeout time.Duration) error
	Snapshot(ctx context.Context) (Snapshot, error)
	Screenshot(ctx context.Context) ([]byte, error)
	// Violation returns the first out-of-scope request observed, if any.
	Violation() string
	Close()
}

// Browser wraps a Driver with scope enforcement.
type Browser struct {
	driver Driver
	check  ScopeCheck
}

// New builds a Browser over a driver. A nil check refuses everything
// (fail closed): JS browsing without a scope boundary is not offered.
func New(driver Driver, check ScopeCheck) *Browser {
	return &Browser{driver: driver, check: check}
}

// CheckURL validates one URL against the scope check. Pure logic.
func CheckURL(raw string, check ScopeCheck) error {
	if check == nil {
		return fmt.Errorf("jsbrowser: no scope check configured, refusing")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("jsbrowser: invalid URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("jsbrowser: scheme %q is not allowed", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("jsbrowser: URL userinfo is not allowed")
	}
	port := 0
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil {
			return fmt.Errorf("jsbrowser: invalid port in %q", raw)
		}
	} else if u.Scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return check(u.Hostname(), port)
}

func (b *Browser) guard(ctx context.Context) (Snapshot, error) {
	if v := b.driver.Violation(); v != "" {
		b.driver.Close()
		return Snapshot{}, fmt.Errorf("jsbrowser: out-of-scope request observed (%s); session aborted", v)
	}
	snap, err := b.driver.Snapshot(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if snap.URL != "" && snap.URL != "about:blank" {
		if err := CheckURL(snap.URL, b.check); err != nil {
			b.driver.Close()
			return Snapshot{}, fmt.Errorf("jsbrowser: landed out of scope: %w; session aborted", err)
		}
	}
	return snap, nil
}

// Navigate scope-checks the target before loading it.
func (b *Browser) Navigate(ctx context.Context, rawURL string) (Snapshot, error) {
	if err := CheckURL(rawURL, b.check); err != nil {
		return Snapshot{}, err
	}
	if err := b.driver.Navigate(ctx, rawURL); err != nil {
		return Snapshot{}, err
	}
	return b.guard(ctx)
}

// Click clicks a CSS selector, then re-checks where the page landed.
func (b *Browser) Click(ctx context.Context, selector string) (Snapshot, error) {
	if err := b.driver.Click(ctx, selector); err != nil {
		return Snapshot{}, err
	}
	return b.guard(ctx)
}

// Type fills a field. The value is never echoed back.
func (b *Browser) Type(ctx context.Context, selector, value string) (Snapshot, error) {
	if err := b.driver.Type(ctx, selector, value); err != nil {
		return Snapshot{}, err
	}
	return b.guard(ctx)
}

// Submit submits the form matching the selector, then re-checks landing.
func (b *Browser) Submit(ctx context.Context, selector string) (Snapshot, error) {
	if err := b.driver.Submit(ctx, selector); err != nil {
		return Snapshot{}, err
	}
	return b.guard(ctx)
}

// WaitText waits for visible text, then re-checks landing.
func (b *Browser) WaitText(ctx context.Context, text string, timeout time.Duration) (Snapshot, error) {
	if err := b.driver.WaitText(ctx, text, timeout); err != nil {
		return Snapshot{}, err
	}
	return b.guard(ctx)
}

// Snapshot returns the current page view after a landing check.
func (b *Browser) Snapshot(ctx context.Context) (Snapshot, error) {
	return b.guard(ctx)
}

// Screenshot returns PNG bytes. Callers hash/summarize; raw bytes are not
// dumped into agent context by the tool layer.
func (b *Browser) Screenshot(ctx context.Context) ([]byte, error) {
	if _, err := b.guard(ctx); err != nil {
		return nil, err
	}
	return b.driver.Screenshot(ctx)
}

// Close ends the browser session.
func (b *Browser) Close() { b.driver.Close() }

// ChromeDriver is the chromedp-backed Driver. Chrome starts lazily on
// first use; execPath empty means chromedp's default lookup.
type ChromeDriver struct {
	execPath string
	check    ScopeCheck

	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	violation string
}

// NewChromeDriver creates a driver that scope-checks every observed
// network request during page loads.
func NewChromeDriver(execPath string, check ScopeCheck) *ChromeDriver {
	return &ChromeDriver{execPath: execPath, check: check}
}

func (d *ChromeDriver) ensure(ctx context.Context) (context.Context, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx != nil {
		return d.ctx, nil
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-first-run", true),
	)
	if d.execPath != "" {
		opts = append(opts, chromedp.ExecPath(d.execPath))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	browserCtx, browserCancel := chromedp.NewContext(allocCtx)
	d.ctx = browserCtx
	d.cancel = func() { browserCancel(); allocCancel() }

	chromedp.ListenTarget(browserCtx, func(ev any) {
		req, ok := ev.(*network.EventRequestWillBeSent)
		if !ok || req.Request == nil {
			return
		}
		raw := req.Request.URL
		if strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "blob:") {
			return
		}
		if err := CheckURL(raw, d.check); err != nil {
			d.mu.Lock()
			if d.violation == "" {
				d.violation = raw
			}
			d.mu.Unlock()
		}
	})
	if err := chromedp.Run(browserCtx, network.Enable()); err != nil {
		d.cancel()
		d.ctx = nil
		d.cancel = nil
		return nil, fmt.Errorf("jsbrowser: starting headless Chrome failed (is Chrome/Chromium installed?): %w", err)
	}
	return d.ctx, nil
}

func (d *ChromeDriver) run(ctx context.Context, actions ...chromedp.Action) error {
	browserCtx, err := d.ensure(ctx)
	if err != nil {
		return err
	}
	return chromedp.Run(browserCtx, actions...)
}

func (d *ChromeDriver) Navigate(ctx context.Context, rawURL string) error {
	return d.run(ctx, chromedp.Navigate(rawURL))
}

func (d *ChromeDriver) Click(ctx context.Context, selector string) error {
	return d.run(ctx, chromedp.Click(selector, chromedp.ByQuery))
}

func (d *ChromeDriver) Type(ctx context.Context, selector, value string) error {
	return d.run(ctx, chromedp.SendKeys(selector, value, chromedp.ByQuery))
}

func (d *ChromeDriver) Submit(ctx context.Context, selector string) error {
	return d.run(ctx, chromedp.Submit(selector, chromedp.ByQuery))
}

func (d *ChromeDriver) WaitText(ctx context.Context, text string, timeout time.Duration) error {
	browserCtx, err := d.ensure(ctx)
	if err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(browserCtx, timeout)
	defer cancel()
	// Internal poll only; the agent has no evaluate action.
	expr := fmt.Sprintf(`!!document.body && document.body.innerText.includes(%q)`, text)
	return chromedp.Run(waitCtx, chromedp.Poll(expr, nil))
}

func (d *ChromeDriver) Snapshot(ctx context.Context) (Snapshot, error) {
	var snap Snapshot
	err := d.run(ctx,
		chromedp.Location(&snap.URL),
		chromedp.Title(&snap.Title),
		chromedp.Text("body", &snap.Text, chromedp.ByQuery),
	)
	if len(snap.Text) > 20000 {
		snap.Text = snap.Text[:20000] + "\n[truncated]"
	}
	return snap, err
}

func (d *ChromeDriver) Screenshot(ctx context.Context) ([]byte, error) {
	var buf []byte
	err := d.run(ctx, chromedp.CaptureScreenshot(&buf))
	return buf, err
}

func (d *ChromeDriver) Violation() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.violation
}

func (d *ChromeDriver) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	d.ctx = nil
	d.cancel = nil
	d.violation = ""
}

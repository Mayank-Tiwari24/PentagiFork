package jsbrowser

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeDriver struct {
	url       string
	violation string
	closed    bool
	typed     string
}

func (f *fakeDriver) Navigate(_ context.Context, url string) error { f.url = url; return nil }
func (f *fakeDriver) Click(_ context.Context, _ string) error      { return nil }
func (f *fakeDriver) Type(_ context.Context, _, value string) error {
	f.typed = value
	return nil
}
func (f *fakeDriver) Submit(_ context.Context, _ string) error { return nil }
func (f *fakeDriver) WaitText(_ context.Context, _ string, _ time.Duration) error {
	return nil
}
func (f *fakeDriver) Snapshot(_ context.Context) (Snapshot, error) {
	return Snapshot{URL: f.url, Title: "t", Text: "hello"}, nil
}
func (f *fakeDriver) Screenshot(_ context.Context) ([]byte, error) { return []byte("png"), nil }
func (f *fakeDriver) Violation() string                            { return f.violation }
func (f *fakeDriver) Close()                                       { f.closed = true }

func allowExample(host string, _ int) error {
	if host == "app.example.com" {
		return nil
	}
	return errors.New("out of scope")
}

func TestCheckURL(t *testing.T) {
	if err := CheckURL("https://app.example.com/login", allowExample); err != nil {
		t.Fatalf("allowed URL refused: %v", err)
	}
	for _, raw := range []string{
		"https://evil.com/",
		"file:///etc/passwd",
		"https://user:pass@app.example.com/",
		"not a url",
	} {
		if err := CheckURL(raw, allowExample); err == nil {
			t.Fatalf("%q accepted", raw)
		}
	}
	if err := CheckURL("https://app.example.com/", nil); err == nil {
		t.Fatal("nil scope check accepted; must fail closed")
	}
}

func TestBrowser_NavigateGateAndLanding(t *testing.T) {
	ctx := context.Background()
	driver := &fakeDriver{}
	browser := New(driver, allowExample)

	if _, err := browser.Navigate(ctx, "https://evil.com/"); err == nil {
		t.Fatal("out-of-scope navigate accepted")
	}
	snap, err := browser.Navigate(ctx, "https://app.example.com/app")
	if err != nil || snap.Text != "hello" {
		t.Fatalf("navigate = %+v, %v", snap, err)
	}

	// Redirect landing out of scope aborts the session.
	driver.url = "https://evil.com/landing"
	if _, err := browser.Click(ctx, "#go"); err == nil || !driver.closed {
		t.Fatalf("out-of-scope landing not aborted: err=%v closed=%v", err, driver.closed)
	}
}

func TestBrowser_ViolationAbortsAndTypeNotEchoed(t *testing.T) {
	ctx := context.Background()
	driver := &fakeDriver{url: "https://app.example.com/"}
	browser := New(driver, allowExample)

	snap, err := browser.Type(ctx, "#password", "s3cret-value")
	if err != nil {
		t.Fatalf("type: %v", err)
	}
	if strings.Contains(snap.Text+snap.Title+snap.URL, "s3cret-value") {
		t.Fatal("typed secret echoed in snapshot")
	}

	driver.violation = "https://evil.com/track"
	if _, err := browser.Snapshot(ctx); err == nil || !driver.closed {
		t.Fatalf("violation not aborted: err=%v closed=%v", err, driver.closed)
	}
}

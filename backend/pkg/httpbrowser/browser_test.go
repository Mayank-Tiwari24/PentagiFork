package httpbrowser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("csrf") != "secret-csrf-value" {
				http.Error(w, "bad csrf", http.StatusForbidden)
				return
			}
			if r.Form.Get("user") == "alice" && r.Form.Get("pass") == "wonderland" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "top-secret-session", Path: "/"})
				http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
				return
			}
			http.Error(w, "bad login", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `<html><head><title>Login</title></head><body>
			<form action="/login" method="post">
			<input type="hidden" name="csrf" value="secret-csrf-value">
			<input name="user"><input name="pass" type="password">
			<button>Sign in</button></form>
			<a href="/about">About us</a></body></html>`)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "top-secret-session" {
			http.Error(w, "not logged in", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `<html><head><title>Dash</title></head><body>Welcome alice</body></html>`)
	})
	mux.HandleFunc("/escape", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.net/steal", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func scopeFor(t *testing.T, serverURL string) ScopeCheck {
	u, _ := url.Parse(serverURL)
	port, _ := strconv.Atoi(u.Port())
	return func(host string, p int) error {
		if host == u.Hostname() && p == port {
			return nil
		}
		return fmt.Errorf("out of scope: %s:%d", host, p)
	}
}

func TestBrowser_LoginFlowCookiesNotLeaked(t *testing.T) {
	server := testServer(t)
	defer server.Close()
	b := New(scopeFor(t, server.URL))
	ctx := context.Background()

	page, err := b.Navigate(ctx, server.URL+"/login")
	if err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if page.Title != "Login" || len(page.Forms) != 1 || len(page.Links) != 1 {
		t.Fatalf("page = %+v", page)
	}
	if strings.Contains(fmt.Sprintf("%+v", page), "secret-csrf-value") {
		t.Fatal("CSRF default value leaked into snapshot")
	}

	page, err = b.Submit(ctx, 0, map[string]string{"user": "alice", "pass": "wonderland"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if !strings.Contains(page.Text, "Welcome alice") {
		t.Fatalf("dashboard not reached: %+v", page)
	}
	if strings.Contains(fmt.Sprintf("%+v", page), "top-secret-session") {
		t.Fatal("session cookie leaked into snapshot")
	}
}

func TestBrowser_RedirectOutOfScopeRefused(t *testing.T) {
	server := testServer(t)
	defer server.Close()
	b := New(scopeFor(t, server.URL))
	if _, err := b.Navigate(context.Background(), server.URL+"/escape"); err == nil ||
		!strings.Contains(err.Error(), "scope refused") {
		t.Fatalf("escape redirect err = %v", err)
	}
	if _, err := b.Navigate(context.Background(), "https://evil.example.net/"); err == nil {
		t.Fatal("direct out-of-scope navigate should refuse")
	}
}

func TestBrowser_ClickAndWait(t *testing.T) {
	server := testServer(t)
	defer server.Close()
	b := New(scopeFor(t, server.URL))
	ctx := context.Background()
	if _, err := b.Navigate(ctx, server.URL+"/login"); err != nil {
		t.Fatal(err)
	}
	// About link 404s on the mux default; click resolves and navigates.
	page, err := b.Click(ctx, "About")
	if err != nil {
		t.Fatalf("click: %v", err)
	}
	if !strings.HasSuffix(page.URL, "/about") {
		t.Fatalf("click landed on %s", page.URL)
	}
	if _, err := b.WaitFor(ctx, "never-appears", 100*time.Millisecond); err == nil {
		t.Fatal("wait should time out")
	}
}

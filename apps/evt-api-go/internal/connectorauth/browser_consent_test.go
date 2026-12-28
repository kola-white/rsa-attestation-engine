package connectorauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// Exercise a native browser form, including browser-generated Origin. Accounts,
// sessions, consent and callbacks here are synthetic and confined to localhost.
// The test-only script clicks the existing button; it does not rewrite headers,
// pending state, CSRF values or the production consent handler.
func TestBrowserAuthenticatedConsentOriginAndCodeExchange(t *testing.T) {
	chrome := os.Getenv("CVERA_TEST_CHROME")
	if chrome == "" {
		for _, name := range []string{"google-chrome", "google-chrome-stable", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"} {
			if path, err := exec.LookPath(name); err == nil {
				chrome = path
				break
			}
		}
	}
	if chrome == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("Chrome required for authenticated native-form regression in CI")
		}
		t.Skip("Chrome unavailable; native browser regression requires Chrome")
	}
	type observation struct {
		origin  string
		referer string
		status  int
	}
	posts := make(chan observation, 1)
	codes := make(chan string, 1)
	policies := make(chan string, 1)
	var f fixture
	var query url.Values
	var callback string
	var initialized sync.Mutex
	initialized.Lock()
	f = setupWithHandler(t, func(original http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/synthetic/") && r.URL.Path != prefix+"/authorize" {
				original.ServeHTTP(w, r)
				return
			}
			initialized.Lock()
			defer initialized.Unlock()
			switch r.URL.Path {
			case "/synthetic/sign-in":
				http.SetCookie(w, &http.Cookie{Name: "synthetic_account", Value: account, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				http.Redirect(w, r, prefix+"/authorize?"+query.Encode(), http.StatusSeeOther)
				return
			case "/synthetic/callback":
				if r.URL.Query().Get("state") != strings.Repeat("s", 32) || r.URL.Query().Get("code") == "" {
					w.WriteHeader(400)
					return
				}
				codes <- r.URL.Query().Get("code")
				_, _ = io.WriteString(w, "<html><body>SYNTHETIC_CONSENT_ACCEPTED</body></html>")
				return
			}
			if cookie, e := r.Cookie("synthetic_account"); e == nil && cookie.Value == account {
				r.Header.Set("X-Synthetic-Test-Account", account)
			}
			rec := httptest.NewRecorder()
			original.ServeHTTP(rec, r)
			if r.URL.Path == prefix+"/authorize" && r.Method == "GET" && rec.Code == 200 {
				policies <- rec.Header().Get("Referrer-Policy")
				// Script exists only in this isolated fixture to activate the native form.
				rec.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-synthetic-local-only'; form-action 'self'; base-uri 'none'")
				rec.Body.WriteString(`<script nonce="synthetic-local-only">document.querySelector('button[value="allow"]').click()</script>`)
			}
			if r.URL.Path == prefix+"/authorize" && r.Method == "POST" {
				posts <- observation{r.Header.Get("Origin"), r.Referer(), rec.Code}
			}
			for key, values := range rec.Header() {
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		})
	})
	callback = f.tls.URL + "/synthetic/callback"
	registration, _ := json.Marshal(map[string]any{"client_name": "Synthetic localhost browser", "redirect_uris": []string{callback}, "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"})
	resp, err := f.client.Post(f.tls.URL+prefix+"/register", "application/json", bytes.NewReader(registration))
	if err != nil {
		t.Fatal("synthetic registration transport")
	}
	var registered map[string]any
	err = json.NewDecoder(resp.Body).Decode(&registered)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatal("synthetic registration rejected", resp.StatusCode)
	}
	f.id = registered["client_id"].(string)
	query = f.query()
	query.Set("redirect_uri", callback)
	query.Set("ui_locales", "en-US")
	initialized.Unlock()
	pin := sha256.Sum256(f.tls.Certificate().RawSubjectPublicKeyInfo)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-gpu", "--no-first-run", "--disable-background-networking", "--disable-component-update", "--disable-extensions", "--disable-sync", "--user-data-dir="+t.TempDir(), "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(pin[:]), "--dump-dom", f.tls.URL+"/synthetic/sign-in")
	var output, stderr bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatal("isolated Chrome execution failed (browser output withheld)", err)
	}
	select {
	case post := <-posts:
		if post.origin != f.tls.URL || post.referer != f.tls.URL+"/" || post.status != http.StatusSeeOther {
			t.Fatalf("native browser consent rejected: Origin=%q status=%d", post.origin, post.status)
		}
	default:
		t.Fatal("native browser did not submit consent")
	}
	select {
	case policy := <-policies:
		if policy != "strict-origin" {
			t.Fatal("consent referrer policy", policy)
		}
	default:
		t.Fatal("no consent page observed")
	}
	if !strings.Contains(output.String(), "SYNTHETIC_CONSENT_ACCEPTED") {
		t.Fatal("browser did not reach validated synthetic callback")
	}
	select {
	case code := <-codes:
		form := f.codeForm(code)
		form.Set("redirect_uri", callback)
		status, tokens := f.exchange(t, form)
		if status != 200 {
			t.Fatal("native browser authorization code exchange", status)
		}
		access, _ := tokens["access_token"].(string)
		request, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
		info, err := f.server.TokenVerifier(context.Background(), access, request)
		if err != nil || info == nil || info.UserID == "" || info.UserID == account {
			t.Fatal("native browser grant tenant isolation failed")
		}
	default:
		t.Fatal("no browser authorization code")
	}
}

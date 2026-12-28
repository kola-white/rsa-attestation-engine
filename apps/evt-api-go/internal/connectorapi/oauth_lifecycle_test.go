package connectorapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This is an isolated protocol regression, not OpenAI acceptance or genuine
// holder consent. It uses the real encrypted SQL store, OAuth server and MCP
// adapter; only the existing-account login and unused workflow are synthetic.
func TestExpiredRegistrationReplacementThroughOAuthAndMCPDiscovery(t *testing.T) {
	for _, governed := range []bool{false, true} {
		name := "anonymous-DCR"
		if governed {
			name = "governed-public-registration"
		}
		t.Run(name, func(t *testing.T) { oauthLifecycle(t, governed) })
	}
}

func oauthLifecycle(t *testing.T, governed bool) {
	ctx := context.Background()
	db := connectortest.Postgres(t)
	state, err := cs.NewSQL(db.Runtime, bytes.Repeat([]byte{7}, 32), db.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	const account = "ff000000-0000-4000-8000-000000000001"
	const expectedState = "fresh_authorization_state_32_chars"
	callback := ts.URL + "/synthetic/callback"
	var registrations []ca.RegisteredClient
	governedID := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	if governed {
		registrations = []ca.RegisteredClient{{ID: governedID, RedirectURIs: []string{callback}, Enabled: true}}
	}
	oauth, err := ca.New(ca.Config{Origin: ts.URL, Resource: ts.URL + "/mcp", LoginURL: ts.URL + "/synthetic/login", Secret: bytes.Repeat([]byte{8}, 32), State: state, RegisteredClients: registrations,
		BrowserAccount: func(r *http.Request) (string, error) {
			c, e := r.Cookie("synthetic_session")
			if e != nil || c.Value != account {
				return "", cs.ErrNotFound
			}
			return account, nil
		},
		AccountActive: func(_ context.Context, id string) bool { return id == account }})
	if err != nil {
		t.Fatal(err)
	}
	oauth.Register(mux)
	workflow := new(recordingWorkflow)
	adapter, err := New(Config{Origin: ts.URL, Version: "synthetic-registration-lifecycle", Workflow: workflow, TokenVerifier: oauth.TokenVerifier})
	if err != nil {
		t.Fatal(err)
	}
	adapter.Register(mux)
	mux.HandleFunc("GET /synthetic/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "synthetic_session", Value: account, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /synthetic/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != expectedState || r.URL.Query().Get("code") == "" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	})
	client := ts.Client()
	client.Jar, _ = cookiejar.New(nil)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(req *http.Request) (int, []byte, http.Header) {
		t.Helper()
		r, e := client.Do(req)
		if e != nil {
			t.Fatal("synthetic HTTP transport")
		}
		defer r.Body.Close()
		b, e := io.ReadAll(io.LimitReader(r.Body, 65537))
		if e != nil || len(b) > 65536 {
			t.Fatal("bounded response")
		}
		return r.StatusCode, b, r.Header.Clone()
	}
	register := func() string {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"client_name": "Synthetic registered public client", "redirect_uris": []string{callback}, "token_endpoint_auth_method": "none"})
		r, _ := http.NewRequest("POST", ts.URL+"/mcp03/oauth/register", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		status, b, _ := do(r)
		var result struct {
			ID string `json:"client_id"`
		}
		if status != 201 || json.Unmarshal(b, &result) != nil || result.ID == "" {
			t.Fatal("registration rejected", status)
		}
		return result.ID
	}
	query := func(id, nonce, verifier string) url.Values {
		sum := sha256.Sum256([]byte(verifier))
		return url.Values{"client_id": {id}, "redirect_uri": {callback}, "response_type": {"code"}, "state": {nonce}, "scope": {ca.VerifyScope + " " + ca.TransactionScope + " offline_access"}, "resource": {ts.URL + "/mcp"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "ui_locales": {"en-US"}}
	}
	oldID := register()
	rec, err := state.Get(ctx, "client", oldID)
	if err != nil || time.Until(rec.Expires) < 59*time.Minute || time.Until(rec.Expires) > time.Hour {
		t.Fatal("anonymous registration lifetime changed")
	}
	// Re-seal a short-lived fixture record through the native store, then let it
	// expire normally. No production clock, TTL or privileged policy is changed.
	rec.Expires = time.Now().Add(200 * time.Millisecond)
	if err = state.Put(ctx, rec); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	r, _ := http.NewRequest("GET", ts.URL+"/synthetic/login", nil)
	if status, _, _ := do(r); status != 204 {
		t.Fatal("synthetic login")
	}
	for _, nonce := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
		q := query(oldID, nonce, strings.Repeat(nonce[:1], 43))
		r, _ := http.NewRequest("GET", ts.URL+"/mcp03/oauth/authorize?"+q.Encode(), nil)
		status, body, _ := do(r)
		if status != 400 || !bytes.Contains(body, []byte(`"invalid_request"`)) {
			t.Fatal("fresh state revived expired registration", status)
		}
	}
	if _, err = state.Get(ctx, "client", oldID); err == nil {
		t.Fatal("expired client accepted")
	}
	if count, err := state.Prune(ctx); err != nil || count < 1 {
		t.Fatal("native expired registration pruning")
	}
	newID := governedID
	if !governed {
		newID = register()
	}
	if newID == oldID {
		t.Fatal("registration identifier reused")
	}
	// The registered public identifier is usable by the documented provided-client
	// configuration as well as DCR; neither mode confers account or consent rights.
	verifier := strings.Repeat("v", 43)
	q := query(newID, expectedState, verifier)
	r, _ = http.NewRequest("GET", ts.URL+"/mcp03/oauth/authorize?"+q.Encode(), nil)
	status, body, headers := do(r)
	if status != 200 || headers.Get("Referrer-Policy") != "strict-origin" {
		t.Fatal("authenticated consent page", status)
	}
	field := func(name string) string {
		t.Helper()
		m := regexp.MustCompile(`name="` + name + `" value="([A-Za-z0-9_-]+)"`).FindSubmatch(body)
		if len(m) != 2 {
			t.Fatal("explicit consent field missing")
		}
		return string(m[1])
	}
	form := url.Values{"pending": {field("pending")}, "csrf": {field("csrf")}, "decision": {"allow"}}
	r, _ = http.NewRequest("POST", ts.URL+"/mcp03/oauth/authorize", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", ts.URL)
	status, _, headers = do(r)
	if status != 303 {
		t.Fatal("explicit synthetic consent", status)
	}
	location, err := url.Parse(headers.Get("Location"))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != callback || location.Query().Get("state") != expectedState || location.Query().Get("code") == "" {
		t.Fatal("exact callback or state binding failed")
	}
	r, _ = http.NewRequest("GET", location.String(), nil)
	if status, _, _ := do(r); status != 204 {
		t.Fatal("callback delivery")
	}
	exchange := func(form url.Values) map[string]any {
		t.Helper()
		r, _ := http.NewRequest("POST", ts.URL+"/mcp03/oauth/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		status, b, _ := do(r)
		var v map[string]any
		if status != 200 || json.Unmarshal(b, &v) != nil {
			t.Fatal("token exchange", status)
		}
		return v
	}
	tokens := exchange(url.Values{"client_id": {newID}, "grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {callback}, "resource": {ts.URL + "/mcp"}})
	access, _ := tokens["access_token"].(string)
	refresh, _ := tokens["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatal("missing tokens")
	}
	rec, err = state.Get(ctx, "client", newID)
	if err != nil || time.Until(rec.Expires) < 29*24*time.Hour {
		t.Fatal("explicit consent did not promote existing connection lease")
	}
	sdkHTTP := *ts.Client()
	sdkHTTP.Transport = transport{sdkHTTP.Transport, access}
	sdk := mcp.NewClient(&mcp.Implementation{Name: "synthetic-real-OAuth-client", Version: "1"}, nil)
	session, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: &sdkHTTP}, nil)
	if err != nil {
		t.Fatal("authenticated MCP initialize")
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatal("authenticated MCP tools discovery")
	}
	expected := map[string]bool{"create_verification_request": false, "get_verification_request": false, "verify_presentation": false}
	for _, tool := range tools.Tools {
		if _, ok := expected[tool.Name]; !ok || tool.InputSchema == nil {
			t.Fatal("unexpected discovered tool")
		}
		expected[tool.Name] = true
	}
	for _, seen := range expected {
		if !seen {
			t.Fatal("missing tool")
		}
	}
	updated := exchange(url.Values{"client_id": {newID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {ts.URL + "/mcp"}})
	resource, _ := http.NewRequest("POST", ts.URL+"/mcp", nil)
	info, err := oauth.TokenVerifier(ctx, updated["access_token"].(string), resource)
	if err != nil || info == nil || info.UserID == account || !info.Expiration.After(time.Now()) || info.Expiration.After(time.Now().Add(61*time.Minute)) {
		t.Fatal("refreshed scoped grant rejected or lifetime changed")
	}
	if updated["refresh_token"] == refresh {
		t.Fatal("refresh token did not rotate")
	}
	workflow.mu.Lock()
	defer workflow.mu.Unlock()
	if len(workflow.tenants) != 0 {
		t.Fatal("discovery executed a credential workflow")
	}
}

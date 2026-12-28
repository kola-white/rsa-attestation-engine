package connectorauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/golang-jwt/jwt/v5"
	"github.com/ory/fosite"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
)

const account = "ff000000-0000-4000-8000-000000000001"

type fixture struct {
	server       *Server
	tls          *httptest.Server
	client       *http.Client
	id, verifier string
}

func setup(t *testing.T) fixture {
	t.Helper()
	return setupWithHandler(t, nil)
}

func setupWithHandler(t *testing.T, wrap func(http.Handler) http.Handler) fixture {
	t.Helper()
	return setupConfigured(t, wrap, nil)
}

func setupConfigured(t *testing.T, wrap func(http.Handler) http.Handler, registered []RegisteredClient) fixture {
	t.Helper()
	db := connectortest.Postgres(t)
	state, e := cs.NewSQL(db.Runtime, bytes.Repeat([]byte{3}, 32), db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)
	s, e := New(Config{Origin: ts.URL, Resource: ts.URL + "/mcp", LoginURL: "https://cvera.invalid/login", Secret: bytes.Repeat([]byte{9}, 32), State: state, RegisteredClients: registered,
		BrowserAccount: func(r *http.Request) (string, error) {
			if r.Header.Get("X-Synthetic-Test-Account") == account {
				return account, nil
			}
			return "", cs.ErrNotFound
		},
		AccountActive: func(_ context.Context, s string) bool { return s == account }})
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	s.Register(mux)
	var handler http.Handler = mux
	if wrap != nil {
		handler = wrap(handler)
	}
	ts.Config.Handler = handler
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Jar, _ = cookiejar.New(nil)
	reg := []byte(`{"client_name":"Synthetic independent client","redirect_uris":["https://verifier.invalid/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`)
	r, e := client.Post(ts.URL+prefix+"/register", "application/json", bytes.NewReader(reg))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	var v map[string]any
	if e = json.NewDecoder(r.Body).Decode(&v); e != nil || r.StatusCode != 201 {
		t.Fatal("registration", r.StatusCode, v, e)
	}
	return fixture{s, ts, client, v["client_id"].(string), strings.Repeat("v", 43)}
}
func (f fixture) query() url.Values {
	h := sha256.Sum256([]byte(f.verifier))
	return url.Values{"client_id": {f.id}, "redirect_uri": {"https://verifier.invalid/callback"}, "response_type": {"code"}, "state": {strings.Repeat("s", 32)}, "scope": {VerifyScope + " " + TransactionScope + " offline_access"}, "resource": {f.server.cfg.Resource}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(h[:])}}
}
func (f fixture) authorize(t *testing.T, decision string) string {
	t.Helper()
	return f.authorizeQuery(t, decision, f.query())
}
func (f fixture) authorizeQuery(t *testing.T, decision string, query url.Values) string {
	t.Helper()
	r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+query.Encode(), nil)
	r.Header.Set("X-Synthetic-Test-Account", account)
	resp, e := f.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("authorize", resp.StatusCode, string(body))
	}
	value := func(name string) string {
		m := regexp.MustCompile(`name="` + name + `" value="([A-Za-z0-9_-]+)"`).FindSubmatch(body)
		if len(m) != 2 {
			t.Fatal("missing consent field", name, string(body))
		}
		return string(m[1])
	}
	form := url.Values{"pending": {value("pending")}, "csrf": {value("csrf")}, "decision": {decision}}
	r, _ = http.NewRequest("POST", f.tls.URL+prefix+"/authorize", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", f.tls.URL)
	r.Header.Set("X-Synthetic-Test-Account", account)
	resp, e = f.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 302 && resp.StatusCode != 303 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatal("explicit consent", resp.StatusCode, string(b))
	}
	u, e := url.Parse(resp.Header.Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	if u.Scheme != "https" || u.Host != "verifier.invalid" || u.Query().Get("state") != strings.Repeat("s", 32) {
		t.Fatal("redirect/context changed", u)
	}
	if decision == "decline" {
		if u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
			t.Fatal("decline issued code", u)
		}
		return ""
	}
	if u.Query().Get("code") == "" {
		t.Fatal("no code", u)
	}
	return u.Query().Get("code")
}
func (f fixture) exchange(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, e := f.client.PostForm(f.tls.URL+prefix+"/token", form)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	var v map[string]any
	if e = json.NewDecoder(resp.Body).Decode(&v); e != nil {
		t.Fatal(e)
	}
	return resp.StatusCode, v
}
func (f fixture) codeForm(code string) url.Values {
	return url.Values{"client_id": {f.id}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {f.verifier}, "redirect_uri": {"https://verifier.invalid/callback"}, "resource": {f.server.cfg.Resource}}
}
func TestOAuthExplicitConnectionPKCEAudienceRefreshAndRevocation(t *testing.T) {
	f := setup(t)
	code := f.authorize(t, "allow")
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != 200 {
		t.Fatal("code exchange", status, tokens)
	}
	access, ok := tokens["access_token"].(string)
	if !ok || access == "" {
		t.Fatal("no access token", tokens)
	}
	r, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	info, e := f.server.TokenVerifier(context.Background(), access, r)
	if e != nil || info == nil || info.UserID == "" || info.UserID == account || !info.Expiration.After(time.Now()) || info.Expiration.After(time.Now().Add(61*time.Minute)) {
		t.Fatal("bound token", info, e)
	}
	if _, e = f.server.TokenVerifier(context.Background(), "not-an-access-token", r); e == nil {
		t.Fatal("foreign token accepted")
	}
	foreign, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": f.tls.URL, "aud": f.server.cfg.Resource, "sub": account, "scope": VerifyScope, "exp": time.Now().Add(time.Hour).Unix()}).SignedString(f.server.cfg.Secret)
	if _, e = f.server.TokenVerifier(context.Background(), foreign, r); e == nil {
		t.Fatal("JWT passed through as OAuth resource token")
	}
	refresh, ok := tokens["refresh_token"].(string)
	if !ok {
		t.Fatal("no refresh token", tokens)
	}
	status, newTokens := f.exchange(t, url.Values{"client_id": {f.id}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {f.server.cfg.Resource}})
	if status != 200 {
		t.Fatal("rotation", status, newTokens)
	}
	status, _ = f.exchange(t, url.Values{"client_id": {f.id}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {f.server.cfg.Resource}})
	if status == 200 {
		t.Fatal("refresh reused")
	}
	newAccess, _ := newTokens["access_token"].(string)
	if _, e = f.server.TokenVerifier(context.Background(), newAccess, r); e == nil {
		t.Fatal("refresh reuse did not revoke grant")
	}
}
func TestOAuthRejectsWrongResourcePKCEAndNoConsent(t *testing.T) {
	f := setup(t)
	for _, mutate := range []func(url.Values){func(q url.Values) { q.Set("resource", "https://other.invalid/mcp") }, func(q url.Values) { q.Add("resource", f.server.cfg.Resource) }, func(q url.Values) { q.Set("code_challenge_method", "plain") }, func(q url.Values) { q.Set("scope", "issuer:sign") }} {
		q := f.query()
		mutate(q)
		r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+q.Encode(), nil)
		r.Header.Set("X-Synthetic-Test-Account", account)
		resp, e := f.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatal("unsafe authorization accepted", resp.StatusCode)
		}
	}
	f.authorize(t, "decline")
	code := f.authorize(t, "allow")
	form := f.codeForm(code)
	form.Set("resource", "https://other.invalid/mcp")
	status, _ := f.exchange(t, form)
	if status != 400 {
		t.Fatal("wrong token resource", status)
	}
	form = f.codeForm(code)
	form.Set("code_verifier", strings.Repeat("x", 43))
	status, _ = f.exchange(t, form)
	if status == 200 {
		t.Fatal("wrong PKCE accepted")
	}
}
func TestOAuthConcurrentAuthorizationCodeHasOneWinner(t *testing.T) {
	f := setup(t)
	code := f.authorize(t, "allow")
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := f.exchange(t, f.codeForm(code))
			if status == 200 {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("code consumers", winners.Load())
	}
}

func TestOAuthCSRFAccountBindingAndExplicitRevocation(t *testing.T) {
	f := setup(t)
	r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+f.query().Encode(), nil)
	r.Header.Set("X-Synthetic-Test-Account", account)
	resp, e := f.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("pending request", resp.StatusCode)
	}
	value := func(name string) string {
		v := regexp.MustCompile(`name="` + name + `" value="([A-Za-z0-9_-]+)"`).FindSubmatch(body)
		if len(v) != 2 {
			t.Fatal("consent field")
		}
		return string(v[1])
	}
	form := url.Values{"pending": {value("pending")}, "csrf": {value("csrf")}, "decision": {"allow"}}
	post := func(origin, identity string, v url.Values) int {
		r, _ := http.NewRequest("POST", f.tls.URL+prefix+"/authorize", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Synthetic-Test-Account", identity)
		resp, e := f.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, origin := range []string{"", "null", "https://evil.invalid"} {
		if status := post(origin, account, form); status != 403 {
			t.Fatal("missing, null or foreign origin accepted", origin, status)
		}
	}
	bad := url.Values{"pending": form["pending"], "csrf": {strings.Repeat("x", 43)}, "decision": {"allow"}}
	if status := post(f.tls.URL, account, bad); status != 403 {
		t.Fatal("CSRF accepted", status)
	}
	other := "ff000000-0000-4000-8000-000000000002"
	f.server.cfg.BrowserAccount = func(r *http.Request) (string, error) { return r.Header.Get("X-Synthetic-Test-Account"), nil }
	f.server.cfg.AccountActive = func(_ context.Context, a string) bool { return a == account || a == other }
	if status := post(f.tls.URL, other, form); status != 403 {
		t.Fatal("account changed after connection preview", status)
	}
	bad = url.Values{"pending": form["pending"], "csrf": form["csrf"], "decision": {"allow"}, "request_uri": {"https://evil.invalid/keys"}}
	if status := post(f.tls.URL, account, bad); status != 403 {
		t.Fatal("extra authorization parameters", status)
	}
	if status := post(f.tls.URL, account, form); status != 302 && status != 303 {
		t.Fatal("safe pending authorization lost", status)
	}
	if status := post(f.tls.URL, account, form); status != 403 {
		t.Fatal("connection consent replay", status)
	}
	code := f.authorize(t, "allow")
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != 200 {
		t.Fatal("exchange", status)
	}
	access := tokens["access_token"].(string)
	resp, e = f.client.PostForm(f.tls.URL+prefix+"/revoke", url.Values{"client_id": {f.id}, "token": {access}, "token_type_hint": {"access_token"}})
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("explicit revoke", resp.StatusCode)
	}
	resource, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	if _, e = f.server.TokenVerifier(context.Background(), access, resource); e == nil {
		t.Fatal("revoked access token accepted")
	}
}

func TestOAuthUnsupportedAssertionsCannotInstallKeysOrRemoteRequests(t *testing.T) {
	f := setup(t)
	for _, param := range []string{"request", "request_uri", "client_assertion", "jwks_uri"} {
		q := f.query()
		q.Set(param, "https://evil.invalid/keys")
		r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+q.Encode(), nil)
		r.Header.Set("X-Synthetic-Test-Account", account)
		resp, e := f.client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatal("unsupported authorization parameter", param, resp.StatusCode)
		}
	}
	code := f.authorize(t, "allow")
	form := f.codeForm(code)
	form.Set("client_assertion", "untrusted-jwt")
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	if status, _ := f.exchange(t, form); status != 400 {
		t.Fatal("assertion parameter accepted", status)
	}
	if status, _ := f.exchange(t, f.codeForm(code)); status != 200 {
		t.Fatal("unsupported parameter consumed legitimate code", status)
	}
}

func TestPublicClientStrategyExcludesJWTAuthenticationBehindHTTPGuards(t *testing.T) {
	f := setup(t)
	provider, ok := f.server.provider.(*fosite.Fosite)
	if !ok {
		t.Fatal("unexpected OAuth provider")
	}
	strategy := provider.Config.GetClientAuthenticationStrategy(context.Background())
	if strategy == nil {
		t.Fatal("default optional JWT strategy enabled")
	}
	r := httptest.NewRequest("POST", f.tls.URL+prefix+"/token", nil)
	if client, e := strategy(context.Background(), r, url.Values{"client_id": {f.id}}); e != nil || !client.IsPublic() {
		t.Fatal("public none strategy", e)
	}
	for _, key := range []string{"client_assertion", "client_assertion_type", "client_secret", "jwks", "jwks_uri", "request", "request_uri"} {
		if _, e := strategy(context.Background(), r, url.Values{"client_id": {f.id}, key: {"untrusted"}}); e == nil {
			t.Fatal("unsupported SDK client authentication", key)
		}
	}
	r.Header.Set("Authorization", "Basic forbidden")
	if _, e := strategy(context.Background(), r, url.Values{"client_id": {f.id}}); e == nil {
		t.Fatal("secret client authentication enabled")
	}
}

func TestDisconnectReconnectionNeverRearmsOldGrantsAndRechecksQueuedAccess(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	code := f.authorize(t, "allow")
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != 200 {
		t.Fatal("exchange", status)
	}
	resource, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	oldAccess := tokens["access_token"].(string)
	oldRefresh := tokens["refresh_token"].(string)
	info, e := f.server.TokenVerifier(ctx, oldAccess, resource)
	if e != nil {
		t.Fatal(e)
	}
	check, ok := info.Extra["revalidate"].(func(context.Context) bool)
	if !ok || !check(ctx) {
		t.Fatal("missing transaction-time access check")
	}
	connections, e := f.server.Connections(ctx, account)
	if e != nil || len(connections) != 1 || !connections[0].Active || connections[0].Callback != "verifier.invalid" {
		t.Fatal("own connection list", connections, e)
	}
	if e = f.server.Disconnect(ctx, "ff000000-0000-4000-8000-000000000002", info.UserID); e == nil {
		t.Fatal("foreign account disconnected")
	}
	if !check(ctx) {
		t.Fatal("foreign action altered grant")
	}
	if e = f.server.Disconnect(ctx, account, info.UserID); e != nil {
		t.Fatal(e)
	}
	if check(ctx) {
		t.Fatal("already-verified queued token survived disconnect")
	}
	connections, e = f.server.Connections(ctx, account)
	if e != nil || len(connections) != 1 || connections[0].Active {
		t.Fatal("disconnect not visible", e)
	}
	newCode := f.authorize(t, "allow")
	status, newTokens := f.exchange(t, f.codeForm(newCode))
	if status != 200 {
		t.Fatal("explicit reconnect", status, newTokens)
	}
	if _, e = f.server.TokenVerifier(ctx, newTokens["access_token"].(string), resource); e != nil {
		t.Fatal("new consented grant unavailable", e)
	}
	if _, e = f.server.TokenVerifier(ctx, oldAccess, resource); e == nil {
		t.Fatal("reconnect rearmed old access")
	}
	if status, _ = f.exchange(t, url.Values{"client_id": {f.id}, "grant_type": {"refresh_token"}, "refresh_token": {oldRefresh}, "resource": {f.server.cfg.Resource}}); status == 200 {
		t.Fatal("reconnect rearmed old refresh")
	}
}

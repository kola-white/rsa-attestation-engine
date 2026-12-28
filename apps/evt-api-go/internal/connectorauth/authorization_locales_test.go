package connectorauth

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Reproduce the observed OpenAI request shape with synthetic client/state/PKCE
// values only. A language preference must not prevent the normal login gate.
func TestOAuthOpenAILocaleHintReachesLogin(t *testing.T) {
	f := setup(t)
	q := f.query()
	q.Set("ui_locales", "en-US")
	q.Set("state", strings.Repeat("s", 781))
	resp, err := f.client.Get(f.tls.URL + prefix + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Sign in to connect Cvera") {
		t.Fatalf("locale hint blocked normal login: status=%d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 || strings.Contains(string(body), "name=\"pending\"") {
		t.Fatal("locale hint bypassed authentication or created consent before login")
	}
}

func TestOAuthLocaleHintStillRequiresExplicitConsentAndBoundToken(t *testing.T) {
	f := setup(t)
	q := f.query()
	q.Set("ui_locales", "fr-CA fr en") // Unsupported languages fall back to English.
	f.authorizeQuery(t, "decline", q)
	code := f.authorizeQuery(t, "allow", q)
	wrongEndpoint := f.codeForm(code)
	wrongEndpoint.Set("ui_locales", "en-US")
	if status, _ := f.exchange(t, wrongEndpoint); status != http.StatusBadRequest {
		t.Fatal("authorization UI hint was accepted at the token endpoint")
	}
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != http.StatusOK {
		t.Fatalf("locale-bearing consent could not exchange its bound code: %d", status)
	}
	r, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	info, err := f.server.TokenVerifier(context.Background(), tokens["access_token"].(string), r)
	if err != nil || info == nil || !slices.Equal(info.Scopes, []string{VerifyScope, TransactionScope, "offline_access"}) {
		t.Fatal("locale hint changed the resource-bound account/scopes")
	}
}

func TestOAuthLocaleHintCannotRelaxAuthorizationValidation(t *testing.T) {
	f := setup(t)
	cases := map[string]func(url.Values){
		"duplicate hint":     func(q url.Values) { q.Add("ui_locales", "fr") },
		"oversized hint":     func(q url.Values) { q.Set("ui_locales", strings.Repeat("x", 257)) },
		"control characters": func(q url.Values) { q.Set("ui_locales", "en\r\nX-Injected: value") },
		"foreign redirect":   func(q url.Values) { q.Set("redirect_uri", "https://other.invalid/callback") },
		"wrong resource":     func(q url.Values) { q.Set("resource", "https://other.invalid/mcp") },
		"scope escalation":   func(q url.Values) { q.Set("scope", "issuer:sign") },
		"plain PKCE":         func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"malformed PKCE":     func(q url.Values) { q.Set("code_challenge", "not-a-32-byte-challenge") },
		"request URI":        func(q url.Values) { q.Set("request_uri", "https://other.invalid/request") },
		"JWT assertion":      func(q url.Values) { q.Set("client_assertion", "synthetic-not-an-assertion") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			q := f.query()
			q.Set("ui_locales", "en-US")
			mutate(q)
			resp, err := f.client.Get(f.tls.URL + prefix + "/authorize?" + q.Encode())
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("unsafe locale-bearing request accepted: %d", resp.StatusCode)
			}
		})
	}
}

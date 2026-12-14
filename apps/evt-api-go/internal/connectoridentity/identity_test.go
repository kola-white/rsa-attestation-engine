package connectoridentity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
)

type factsFunc func(context.Context, string, func(ec.Facts) error) error

func (f factsFunc) WithFacts(c context.Context, d string, fn func(ec.Facts) error) error {
	return f(c, d, fn)
}

const account = "ff000000-0000-4000-8000-000000000001"
const identity = "ff000000-0000-4000-8000-000000000002"

func TestExistingIdentityAndRecordedFactsWithoutNewAuthority(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	if _, e := f.Admin.Exec(`CREATE TABLE public.domain_users(id uuid PRIMARY KEY,kratos_identity_id text UNIQUE,name text,status text);GRANT SELECT ON public.domain_users TO cvera_api_runtime`); e != nil {
		t.Fatal(e)
	}
	if _, e := f.Admin.Exec(`INSERT INTO public.domain_users VALUES($1,$2,'Existing synthetic user','active')`, account, identity); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	var mode atomic.Int32
	kratos := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/sessions/whoami" || r.Header.Get("Cookie") != "ory_kratos_session=synthetic-session" {
			t.Error("identity credential forwarding boundary")
		}
		if mode.Load() == 1 {
			w.Write([]byte(strings.Repeat("x", 65537)))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"active": mode.Load() != 2, "identity": map[string]any{"id": identity, "state": "active"}})
	}))
	defer kratos.Close()
	var facts ec.Facts
	facts.Claims.Subject = account
	facts.TokenDigest = strings.Repeat("a", 64)
	facts.BindingValid = true
	facts.KnownStatus = true
	facts.OriginalAdjudicatedAt = time.Now().Add(-time.Hour)
	authCfg := config.AuthConfig{JWTSecret: strings.Repeat("s", 32), Issuer: "synthetic-cvera-api", Audience: "synthetic-app"}
	b, e := New(Config{DB: f.Runtime, Auth: authCfg, KratosOrigin: kratos.URL, Client: kratos.Client(), Facts: factsFunc(func(_ context.Context, d string, fn func(ec.Facts) error) error { return fn(facts) })})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "https://cvera.invalid/mcp03/oauth/authorize", nil)
	r.Header.Set("Cookie", "other=not-forwarded; ory_kratos_session=synthetic-session")
	if id, e := b.Browser(r); e != nil || id != account {
		t.Fatal("browser account", id, e)
	}
	r.Header.Set("Authorization", "Bearer synthetic-oauth-token")
	before := calls.Load()
	if _, e = b.Browser(r); e == nil || calls.Load() != before {
		t.Fatal("bearer substituted for browser identity")
	}
	r.Header.Del("Authorization")
	for _, m := range []int32{1, 2} {
		mode.Store(m)
		if _, e = b.Browser(r); e == nil {
			t.Fatal("invalid provider session accepted", m)
		}
	}
	mode.Store(0)
	token, e := auth.MintAccessTokenHS256(authCfg.JWTSecret, authCfg.Issuer, authCfg.Audience, account, "", []auth.Role{auth.RoleRequestor}, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	api := httptest.NewRequest("POST", "https://cvera.invalid/mcp03/holder/select", nil)
	api.Header.Set("Authorization", "Bearer "+token)
	if got, e := b.Private(api); e != nil || got != account {
		t.Fatal("application identity", got, e)
	}
	api.Header.Set("Authorization", "Bearer synthetic-oauth-token")
	if _, e = b.Private(api); e == nil {
		t.Fatal("OAuth verifier got holder identity")
	}
	api.Header.Set("Authorization", "Bearer "+token)
	if s, e := b.Select(ctx, account, facts.TokenDigest); e != nil || s.Synthetic || s.Subject != account {
		t.Fatal("immutable selection", s, e)
	}
	original := facts
	for _, mutate := range []func(){func() { facts.BindingValid = false }, func() { facts.KnownStatus = false }, func() { facts.ClaimRevoked = true }, func() { facts.Claims.Subject = identity }, func() { facts.OriginalAdjudicatedAt = time.Time{} }, func() { facts.OriginalAdjudicatedAt = time.Now().Add(time.Hour) }} {
		facts = original
		mutate()
		if _, e = b.Select(ctx, account, original.TokenDigest); e == nil {
			t.Fatal("unaccepted facts selected")
		}
	}
	facts = original
	if _, e = f.Admin.Exec(`UPDATE public.domain_users SET status='disabled' WHERE id=$1`, account); e != nil {
		t.Fatal(e)
	}
	if _, e = b.Private(api); e == nil {
		t.Fatal("disabled account access")
	}
	if _, e = b.Browser(r); e == nil {
		t.Fatal("disabled browser account")
	}
	if _, e = b.Select(ctx, account, facts.TokenDigest); e == nil {
		t.Fatal("disabled holder selection")
	}
	var count int
	var marker string
	if f.Admin.QueryRow(`SELECT count(*) FROM public.domain_users`).Scan(&count) != nil || count != 1 {
		t.Fatal("connector created account")
	}
	if f.Admin.QueryRow(`SELECT value FROM public.protected_synthetic_marker`).Scan(&marker) != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("protected marker changed")
	}
}
func TestProviderRedirectNeverForwardsSession(t *testing.T) {
	f := connectortest.Postgres(t)
	var forwarded atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Add(1) }))
	defer target.Close()
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer provider.Close()
	b, e := New(Config{DB: f.Runtime, Auth: config.AuthConfig{JWTSecret: strings.Repeat("s", 32), Issuer: "test", Audience: "test"}, KratosOrigin: provider.URL, Client: provider.Client(), Facts: factsFunc(func(context.Context, string, func(ec.Facts) error) error { return nil })})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "https://cvera.invalid/", nil)
	r.AddCookie(&http.Cookie{Name: "ory_kratos_session", Value: "synthetic-session"})
	if _, e = b.Browser(r); e == nil || forwarded.Load() != 0 {
		t.Fatal("provider redirect followed")
	}
}

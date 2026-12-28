package connectorauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
)

func governedFixture(t *testing.T) (fixture, RegisteredClient) {
	t.Helper()
	c := RegisteredClient{ID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32)), RedirectURIs: []string{"https://verifier.invalid/callback"}, Enabled: true}
	f := setupConfigured(t, nil, []RegisteredClient{c})
	f.id = c.ID
	return f, c
}
func TestGovernedMetadataSurvivesPruningWithoutRevivingGrants(t *testing.T) {
	f, _ := governedFixture(t)
	ctx := context.Background()
	if _, e := f.server.cfg.State.Get(ctx, "client", f.id); e == nil {
		t.Fatal("registration alone created a SQL connection lease")
	}
	code := f.authorize(t, "allow")
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != 200 {
		t.Fatal("initial exchange", status)
	}
	access := tokens["access_token"].(string)
	refresh := tokens["refresh_token"].(string)
	resource, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	info, e := f.server.TokenVerifier(ctx, access, resource)
	if e != nil {
		t.Fatal("initial token")
	}
	r, e := f.server.cfg.State.Get(ctx, "client", f.id)
	if e != nil || time.Until(r.Expires) < 29*24*time.Hour {
		t.Fatal("finite connection lease")
	}
	r.Expires = time.Now().Add(200 * time.Millisecond)
	if e = f.server.cfg.State.Put(ctx, r); e != nil {
		t.Fatal(e)
	}
	time.Sleep(250 * time.Millisecond)
	if _, e = f.server.cfg.State.(*cs.SQLStore).Prune(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e = f.server.cfg.State.Get(ctx, "client", f.id); e == nil {
		t.Fatal("SQL lease did not expire")
	}
	if _, e = f.server.store.GetClient(ctx, f.id); e != nil {
		t.Fatal("owner registration disappeared with SQL lease")
	}
	// The separate native access/refresh grant still has its original bounds.
	if _, e = f.server.TokenVerifier(ctx, access, resource); e != nil {
		t.Fatal("valid bounded grant rejected because public metadata expired")
	}
	status, next := f.exchange(t, mapForm(f.id, refresh, f.server.cfg.Resource))
	if status != 200 {
		t.Fatal("validated refresh did not renew finite lease", status)
	}
	r, e = f.server.cfg.State.Get(ctx, "client", f.id)
	if e != nil || time.Until(r.Expires) < 29*24*time.Hour || time.Until(r.Expires) > 30*24*time.Hour {
		t.Fatal("renewal escaped native lease bounds")
	}
	if e = f.server.Disconnect(ctx, account, info.UserID); e != nil {
		t.Fatal(e)
	}
	if _, e = f.server.TokenVerifier(ctx, next["access_token"].(string), resource); e == nil {
		t.Fatal("registered metadata revived revoked access")
	}
	if status, _ = f.exchange(t, mapForm(f.id, next["refresh_token"].(string), f.server.cfg.Resource)); status == 200 {
		t.Fatal("registered metadata revived revoked refresh")
	}
	freshCode := f.authorize(t, "allow")
	if status, _ = f.exchange(t, f.codeForm(freshCode)); status != 200 {
		t.Fatal("fresh explicit consent unavailable")
	}
	if _, e = f.server.TokenVerifier(ctx, access, resource); e == nil {
		t.Fatal("new consent rearmed prior revoked access")
	}
}

func mapForm(id, refresh, resource string) url.Values {
	return url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {resource}}
}

func TestDisabledGovernedClientDeniesExistingTokenAndSQLFallback(t *testing.T) {
	f, c := governedFixture(t)
	ctx := context.Background()
	code := f.authorize(t, "allow")
	status, tokens := f.exchange(t, f.codeForm(code))
	if status != 200 {
		t.Fatal("initial exchange")
	}
	cfg := f.server.cfg
	c.Enabled = false
	cfg.RegisteredClients = []RegisteredClient{c}
	disabled, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = disabled.store.GetClient(ctx, c.ID); e == nil {
		t.Fatal("disabled registration fell through to active SQL metadata")
	}
	r, _ := http.NewRequest("POST", f.server.cfg.Resource, nil)
	if _, e = disabled.TokenVerifier(ctx, tokens["access_token"].(string), r); e == nil {
		t.Fatal("stored token bypassed current registration disable")
	}
}
func TestGovernedRegistrationValidation(t *testing.T) {
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	good := RegisteredClient{ID: id, Enabled: true, RedirectURIs: []string{"https://verifier.invalid/callback"}}
	if ValidateRegisteredClients([]RegisteredClient{good}) != nil {
		t.Fatal("valid metadata")
	}
	for _, bad := range []RegisteredClient{{ID: "bad", Enabled: true, RedirectURIs: good.RedirectURIs}, {ID: id, Enabled: true, RedirectURIs: []string{"https://*.invalid/callback"}}, {ID: id, Enabled: true, RedirectURIs: []string{"http://verifier.invalid/callback"}}, {ID: id, Enabled: true, RedirectURIs: []string{"https://user@verifier.invalid/callback"}}, {ID: id, Enabled: true, RedirectURIs: []string{"https://verifier.invalid/callback?state=x"}}, {ID: id, Enabled: true, RedirectURIs: []string{"https://verifier.invalid/callback#token"}}, {ID: id, Enabled: true, RedirectURIs: []string{"https://verifier.invalid/" + strings.Repeat("x", 2050)}}} {
		if ValidateRegisteredClients([]RegisteredClient{bad}) == nil {
			t.Fatal("unsafe registered metadata accepted")
		}
	}
	if ValidateRegisteredClients([]RegisteredClient{good, good}) == nil {
		t.Fatal("duplicate identifier")
	}
	many := make([]RegisteredClient, 5)
	if ValidateRegisteredClients(many) == nil {
		t.Fatal("unbounded managed registry")
	}
}

func TestGovernedMetadataDoesNotSupplyAuthenticationOrConsent(t *testing.T) {
	f, _ := governedFixture(t)
	r, _ := http.NewRequest("GET", f.tls.URL+prefix+"/authorize?"+f.query().Encode(), nil)
	response, e := f.client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !bytes.Contains(body, []byte("Sign in to connect Cvera")) {
		t.Fatal("managed metadata bypassed account sign-in")
	}
	f.authorize(t, "decline")
	if _, e = f.server.cfg.State.Get(context.Background(), "client", f.id); e == nil {
		t.Fatal("decline created an authenticated client lease")
	}
}

type unavailableRegistrationStore struct{ cs.Store }

func (unavailableRegistrationStore) Get(context.Context, string, string) (cs.Record, error) {
	return cs.Record{}, cs.ErrUnavailable
}
func TestGovernedMetadataCannotBypassUnavailableOrFencedState(t *testing.T) {
	f, _ := governedFixture(t)
	cfg := f.server.cfg
	cfg.State = unavailableRegistrationStore{cfg.State}
	s, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.store.GetClient(context.Background(), f.id); e == nil {
		t.Fatal("public metadata bypassed native state failure")
	}
}

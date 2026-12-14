package connectormaterial

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

func TestAuthenticatedRefreshRetainsRollbackStateAndNeverBootstraps(t *testing.T) {
	db := connectortest.Postgres(t)
	ctx := context.Background()
	state, e := cs.NewSQL(db.Runtime, bytes.Repeat([]byte{3}, 32), db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	k, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	sign := func(v any, typ string) string {
		b, _ := json.Marshal(v)
		var m jwt.MapClaims
		_ = json.Unmarshal(b, &m)
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, m)
		tok.Header["typ"] = typ
		tok.Header["kid"] = "synthetic-root"
		raw, e := tok.SignedString(k)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	var mu sync.Mutex
	var trustRaw, statusRaw string
	var calls, forbidden atomic.Int32
	var redirect atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/forbidden" {
			forbidden.Add(1)
			return
		}
		if redirect.Load() {
			http.Redirect(w, r, "/forbidden", 302)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/jwt")
		if r.URL.Path == "/trust" {
			ioWrite(w, trustRaw)
		} else {
			ioWrite(w, statusRaw)
		}
	}))
	defer server.Close()
	now := time.Now().Unix()
	key := pt.JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()), E: "AQAB", KID: "synthetic-root", Alg: "RS256", Use: "sig", Ops: []string{"verify"}}
	profile := pt.Input{Anchor: pt.Anchor{Issuer: "https://root.example.invalid", KID: key.KID, Key: key, Synthetic: true}, Policy: pt.Policy{Issuer: "https://cvera.app", TrustURI: server.URL + "/trust", AllowSynthetic: true, AuthorityMode: "CURRENT", MinTrustVersion: 1, MinStatusVersion: 1}}
	manifest := pt.Manifest{Issuer: profile.Anchor.Issuer, Subject: profile.Policy.TrustURI, Iat: now, Exp: now + 3600, Version: 1, Synthetic: true, Profile: pt.Profile, CredentialIssuer: profile.Policy.Issuer, VCT: pt.VCT, Keys: []pt.Key{{JWK: key, From: now - 1, Until: now + 7200}}, Authority: []pt.Grant{{Employer: "synthetic-employer", Claim: "employment.role", Policy: "synthetic-policy", From: now - 1, Until: now + 7200, Decision: "AUTHORIZED"}}, Status: pt.StatusKey{Issuer: server.URL, URI: server.URL + "/status", Purpose: "revocation", JWK: key}}
	var packed bytes.Buffer
	z := zlib.NewWriter(&packed)
	z.Write(make([]byte, 16384))
	z.Close()
	status := pt.StatusToken{Issuer: manifest.Status.Issuer, Subject: manifest.Status.URI, Iat: now, Exp: now + 3600, TTL: 900, Version: 1, Synthetic: true, VCT: pt.VCT, CredentialIssuer: profile.Policy.Issuer, List: pt.List{Bits: 1, Lst: base64.RawURLEncoding.EncodeToString(packed.Bytes())}}
	trustRaw, statusRaw = sign(manifest, "cvera-trust-material+jwt"), sign(status, "statuslist+jwt")
	initial, _ := pt.NewState().Snapshot()
	if e = state.Put(ctx, cs.Record{Kind: "trust", Key: pa.ProfileStateKey(profile), Expires: time.Now().Add(30 * 24 * time.Hour), Active: true, Value: initial}); e != nil {
		t.Fatal(e)
	}
	var allowed atomic.Bool
	c, e := New(Config{Trust: profile, StatusURL: manifest.Status.URI, State: state, Ready: func(ctx context.Context) bool { return allowed.Load() && state.Ready(ctx, "SYNTHETIC") }, Client: server.Client()})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Refresh(ctx); e == nil || calls.Load() != 0 {
		t.Fatal("held readiness fetched public data")
	}
	allowed.Store(true)
	if e = c.Refresh(ctx); e != nil || c.Health().State != "AUTHENTICATED_CURRENT" {
		t.Fatal("authenticated refresh", e, c.Health())
	}
	a, b := c.Material(ctx)
	if a.Availability != "AVAILABLE" || b.Availability != "AVAILABLE" {
		t.Fatal("material unavailable")
	}
	// Refresh can advance public state with no credential or holder data.
	status.Version = 2
	mu.Lock()
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	if e = c.Refresh(ctx); e != nil || c.Health().StatusVersion != 2 {
		t.Fatal("advance public status", e)
	}
	status.Version = 1
	mu.Lock()
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	if e = c.Refresh(ctx); e == nil || c.Health().State == "AUTHENTICATED_CURRENT" {
		t.Fatal("rolled-back status healthy")
	}
	// A new authenticated descriptor remains observed even with invalid status.
	manifest.Version = 2
	mu.Lock()
	trustRaw = sign(manifest, "cvera-trust-material+jwt")
	statusRaw = "invalid.status.token"
	mu.Unlock()
	if e = c.Refresh(ctx); e == nil {
		t.Fatal("bad status accepted")
	}
	manifest.Version = 1
	status.Version = 2
	mu.Lock()
	trustRaw = sign(manifest, "cvera-trust-material+jwt")
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	if e = c.Refresh(ctx); e == nil {
		t.Fatal("new trust observation rolled back")
	}
	manifest.Version = 2
	mu.Lock()
	trustRaw = sign(manifest, "cvera-trust-material+jwt")
	mu.Unlock()
	if e = c.Refresh(ctx); e != nil {
		t.Fatal("reconcile current pair", e)
	}
	redirect.Store(true)
	if e = c.Refresh(ctx); e == nil || forbidden.Load() != 0 {
		t.Fatal("public redirect followed")
	}
	redirect.Store(false)
	mu.Lock()
	statusRaw = strings.Repeat("x", pt.MaxBytes+1)
	mu.Unlock()
	if e = c.Refresh(ctx); e == nil {
		t.Fatal("unbounded public input")
	}
	status.Exp = time.Now().Unix() + 2
	mu.Lock()
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	// Change the version when changing exact bytes, as the existing engine
	// rejects same-version equivocation even when a timestamp remains fresh.
	status.Version = 3
	mu.Lock()
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	if e = c.Refresh(ctx); e != nil {
		t.Fatal("short-lived authenticated pair", e)
	}
	time.Sleep(2100 * time.Millisecond)
	if c.Health().State == "AUTHENTICATED_CURRENT" {
		t.Fatal("monitor ignored signed expiry")
	}
	status.Exp = time.Now().Unix() + 3600
	status.Version = 4
	mu.Lock()
	statusRaw = sign(status, "statuslist+jwt")
	mu.Unlock()
	if _, e = db.Admin.Exec(`DELETE FROM public.connector_records WHERE kind='trust'`); e != nil {
		t.Fatal(e)
	}
	if e = c.Refresh(ctx); e == nil {
		t.Fatal("missing state refreshed")
	}
	var n int
	if db.Admin.QueryRow(`SELECT count(*) FROM public.connector_records WHERE kind='trust'`).Scan(&n) != nil || n != 0 {
		t.Fatal("request initialized missing state")
	}
}
func ioWrite(w http.ResponseWriter, s string) { _, _ = w.Write([]byte(s)) }

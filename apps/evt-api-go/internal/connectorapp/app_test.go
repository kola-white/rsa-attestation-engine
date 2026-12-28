package connectorapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/config"
	ca "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorauth"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

type noFacts struct{}

func (noFacts) WithFacts(context.Context, string, func(ec.Facts) error) error {
	return ec.ErrUnavailable
}
func protectedFixture(t *testing.T) (string, FileConfig) {
	t.Helper()
	key := func() *rsa.PrivateKey {
		k, e := rsa.GenerateKey(rand.Reader, 3072)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	root, broker := key(), key()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	keyFile := filepath.Join(dir, "request-key.pem")
	der, e := x509.MarshalPKCS8PrivateKey(broker)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	from, until := time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix()
	f := FileConfig{Version: 1, Origin: "https://cvera.invalid", LoginURL: "https://cvera.invalid/login", Epoch: "synthetic-test-epoch", Generation: "synthetic-test-generation", StateKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), OAuthSecret: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), ReferenceKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)), RequestKeyFile: keyFile, RequestKID: "mcp03-request-test", RequestFrom: time.Now().Add(-time.Hour), RequestUntil: time.Now().Add(time.Hour), StatusURL: "https://public.cvera.invalid/status", Trust: pt.Input{Anchor: pt.Anchor{Issuer: ec.Issuer, KID: "test-root", Key: pt.JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(root.N.Bytes()), E: "AQAB", KID: "test-root", Alg: "RS256", Use: "sig", Ops: []string{"verify"}}, ValidFrom: &from, ValidUntil: &until}, Policy: pt.Policy{Issuer: ec.Issuer, TrustURI: "https://public.cvera.invalid/trust", AuthorityMode: "CURRENT", MinTrustVersion: 1, MinStatusVersion: 1}}}
	f.FenceFile = filepath.Join(dir, "epoch-fence")
	if e = os.WriteFile(f.FenceFile, []byte(f.Epoch+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "config.json")
	writeConfig(t, path, f)
	return path, f
}
func writeConfig(t *testing.T, path string, f FileConfig) {
	t.Helper()
	b, e := json.Marshal(f)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestProtectedConfigurationCannotInstallSyntheticTimeOrReuseSecrets(t *testing.T) {
	path, f := protectedFixture(t)
	if _, e := load(path); e != nil {
		t.Fatal("protected configuration", e)
	}
	for _, mutate := range []func(*FileConfig){func(c *FileConfig) { c.Trust.Anchor.Synthetic = true }, func(c *FileConfig) { c.Trust.Policy.AllowSynthetic = true }, func(c *FileConfig) { c.Trust.Policy.Now = 1 }, func(c *FileConfig) { c.Trust.Policy.ExpectedSubject = "incoming-subject" }, func(c *FileConfig) { c.OAuthSecret = c.StateKey }, func(c *FileConfig) { c.RequestKID = "issuer-key" }, func(c *FileConfig) { c.AllowedOrigins = []string{"*"} }, func(c *FileConfig) { n := int64(901); c.Trust.Policy.MaxStatusAge = &n }} {
		c := f
		mutate(&c)
		writeConfig(t, path, c)
		if _, e := load(path); e == nil {
			t.Fatal("unsafe configuration accepted")
		}
	}
	writeConfig(t, path, f)
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := load(path); e == nil {
		t.Fatal("readable private config accepted")
	}
	os.Chmod(path, 0600)
	link := filepath.Join(filepath.Dir(path), "config-link.json")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := load(link); e == nil {
		t.Fatal("symlink configuration accepted")
	}
}
func TestComposedApplicationMaintainsGenuineHoldAndExistingAccountBoundary(t *testing.T) {
	db := connectortest.Postgres(t)
	path, f := protectedFixture(t)
	f.Epoch = db.Epoch
	if e := os.WriteFile(f.FenceFile, []byte(f.Epoch+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	writeConfig(t, path, f)
	if _, e := db.Admin.Exec(`CREATE TABLE public.domain_users(id uuid PRIMARY KEY,kratos_identity_id text UNIQUE,name text,status text);GRANT SELECT ON public.domain_users TO cvera_api_runtime`); e != nil {
		t.Fatal(e)
	}
	account := "ff000000-0000-4000-8000-000000000001"
	if _, e := db.Admin.Exec(`INSERT INTO public.domain_users VALUES($1::uuid,$1::text,'Synthetic existing account','active')`, account); e != nil {
		t.Fatal(e)
	}
	authCfg := config.AuthConfig{JWTSecret: strings.Repeat("s", 32), Issuer: "test-app-issuer", Audience: "test-app"}
	a, e := New(path, Dependencies{DB: db.Runtime, Auth: authCfg, KratosOrigin: "https://auth.cvera.invalid", Facts: noFacts{}, Version: "synthetic-test-only"})
	if e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		method, path string
		code         int
	}{{"GET", "/.well-known/oauth-protected-resource/mcp", 200}, {"OPTIONS", "/.well-known/oauth-authorization-server", 204}, {"GET", "/mcp03/holder", 200}, {"GET", "/mcp03/health", 503}, {"POST", "/mcp", 401}} {
		r := httptest.NewRequest(test.method, f.Origin+test.path, nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != test.code {
			t.Fatal("composed route", test.path, w.Code)
		}
	}
	token, e := auth.MintAccessTokenHS256(authCfg.JWTSecret, authCfg.Issuer, authCfg.Audience, account, "", []auth.Role{auth.RoleRequestor}, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("POST", f.Origin+"/mcp03/holder/context", strings.NewReader(`{"transactionRef":"`+strings.Repeat("a", 43)+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "GENUINE_FOUNDATION_NOT_READY") {
		t.Fatal("genuine hold bypassed", w.Code, w.Body.String())
	}
	// Installation metadata is independent of issuance/adjudication readiness;
	// it contains public keys and the authenticated account's subject only.
	r = httptest.NewRequest("GET", f.Origin+"/mcp03/holder-profile", nil)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("public profile", w.Code)
	}
	for _, secret := range []string{f.StateKey, f.OAuthSecret, f.ReferenceKey, f.Epoch, f.FenceFile, f.Generation, f.RequestKeyFile, account} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("public profile exposed private configuration")
		}
	}
	var public map[string]any
	if json.Unmarshal(w.Body.Bytes(), &public) != nil || public["policy"].(map[string]any)["expectedSubject"] != "" {
		t.Fatal("public profile account scope")
	}
	r = httptest.NewRequest("POST", f.Origin+"/mcp03/holder/profile", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	var personal map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &personal) != nil || personal["policy"].(map[string]any)["expectedSubject"] != account {
		t.Fatal("private profile lost existing identity", w.Code)
	}
	var count int
	var marker string
	if db.Admin.QueryRow(`SELECT count(*) FROM public.connector_records`).Scan(&count) != nil || count != 0 {
		t.Fatal("startup initialized or provisioned state")
	}
	if db.Admin.QueryRow(`SELECT value FROM public.protected_synthetic_marker`).Scan(&marker) != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("protected record changed")
	}
	for _, path := range []string{"/v1/requests/example", "/healthz", "/.well-known/jwt-vc-issuer"} {
		if Owns(path) {
			t.Fatal("connector intercepts existing routes", path)
		}
	}
	if e = os.WriteFile(f.FenceFile, []byte("new-recovery-epoch-unchanged-database\n"), 0600); e != nil {
		t.Fatal(e)
	}
	r = httptest.NewRequest("GET", f.Origin+"/mcp03/holder", nil)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "RECOVERY_FENCED") {
		t.Fatal("old process ignored external recovery fence", w.Code)
	}
}

func TestProtectedOwnerConfigValidatesNonSecretRegisteredClients(t *testing.T) {
	path, f := protectedFixture(t)
	f.RegisteredClients = []ca.RegisteredClient{{ID: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32)), RedirectURIs: []string{"https://verifier.invalid/callback"}, Enabled: true}}
	writeConfig(t, path, f)
	validated, _, e := ControlConfig(path)
	if e != nil || len(validated.RegisteredClients) != 1 {
		t.Fatal("native owner consumer did not validate public registry")
	}
	original := f.RegisteredClients[0].ID
	for _, secret := range []string{f.StateKey, f.OAuthSecret, f.ReferenceKey} {
		f.RegisteredClients[0].ID = secret
		writeConfig(t, path, f)
		if _, e = load(path); e == nil {
			t.Fatal("private key material accepted as public identifier")
		}
	}
	f.RegisteredClients[0].ID = original
	raw, _ := json.Marshal(f)
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["registeredClients"].([]any)[0].(map[string]any)["clientSecret"] = "synthetic-forbidden-field"
	raw, _ = json.Marshal(doc)
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = load(path); e == nil {
		t.Fatal("private client secret field accepted")
	}
}

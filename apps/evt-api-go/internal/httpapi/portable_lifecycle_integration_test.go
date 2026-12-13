package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/auth"
	evtdb "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/db"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
)

func portableSetup(t *testing.T, x issuedFixture, uris ...string) {
	t.Helper()
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000022_requestor_review_outcomes.sql"))
	evidenceExec(t, x.f.pool, employerSQL(t, "../../migrations/000023_portable_holder_status.sql"))
	uri := "https://status.example.invalid/list"
	if len(uris) > 0 {
		uri = uris[0]
	}
	evidenceExec(t, x.f.pool, `INSERT INTO portable_status_cohort(list_uri,established_by,basis_ref) VALUES($1,'local-only-operator','synthetic-fixture')`, uri)
	x.engine.RequirePortable = true
}

func bindPortableHolder(t *testing.T, x issuedFixture) *rsa.PrivateKey {
	t.Helper()
	ctx := context.Background()
	c, err := x.engine.HolderChallenge(ctx, x.f.principal, x.request)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	// Use the issuer challenge's database time. A small host/Docker clock offset
	// must not turn a valid fixture into a future-dated proof at a second boundary.
	proof := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"aud": ec.Issuer, "nonce": c.Nonce, "iat": c.ExpiresAt.Add(-5 * time.Minute).Unix()})
	proof.Header["typ"] = "openid4vci-proof+jwt"
	proof.Header["jwk"] = hp.JWK(&key.PublicKey)
	raw, err := proof.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = x.engine.ConfirmHolder(ctx, x.f.principal, x.request, c.ID, hp.JWK(&key.PublicKey), raw); err != nil {
		t.Fatal(err)
	}
	if err = x.engine.ConfirmHolder(ctx, x.f.principal, x.request, c.ID, hp.JWK(&key.PublicKey), raw); err == nil {
		t.Fatal("holder proof replay accepted")
	}
	return key
}

func bindPortableHolderHTTP(t *testing.T, x issuedFixture, engine *gin.Engine) {
	t.Helper()
	token := employerToken(t, x.f.s, x.f.principal, auth.RoleRequestor)
	path := "/v1/requests/" + x.request
	response := employerCall(engine, token, "POST", path+"/holder-challenge", "{}")
	evidenceStatus(t, response, 200)
	var challenge evtdb.HolderChallenge
	if json.Unmarshal(response.Body.Bytes(), &challenge) != nil {
		t.Fatal("challenge contract")
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	proof := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"aud": ec.Issuer, "nonce": challenge.Nonce, "iat": challenge.ExpiresAt.Add(-5 * time.Minute).Unix()})
	proof.Header["typ"] = "openid4vci-proof+jwt"
	proof.Header["jwk"] = hp.JWK(&key.PublicKey)
	raw, err := proof.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"challengeId": challenge.ID, "publicJwk": hp.JWK(&key.PublicKey), "proof": raw})
	if err != nil {
		t.Fatal(err)
	}
	response = employerCall(engine, token, "POST", path+"/holder-binding", string(body))
	evidenceStatus(t, response, 200)
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("holder binding response cached")
	}
	evidenceStatus(t, employerCall(engine, token, "POST", path+"/holder-binding", string(body)), 409)
}

func TestPortableIssuanceState(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	ctx := context.Background()
	if _, err := x.engine.HolderChallenge(ctx, uuid.NewString(), x.request); err == nil {
		t.Fatal("cross-holder challenge accepted")
	}
	if _, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer"); err == nil {
		t.Fatal("issued without holder binding")
	}
	key := bindPortableHolder(t, x)
	issued, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer")
	if err != nil {
		t.Fatal(err)
	}
	var claims ec.Claims
	parser := jwt.NewParser()
	if _, _, err = parser.ParseUnverified(issued.Credential[:len(issued.Credential)-1], &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Confirmation == nil || claims.Confirmation.JWK["n"] != hp.JWK(&key.PublicKey)["n"] || claims.Status == nil {
		t.Fatal("issuer-protected binding missing")
	}
	var good bool
	if err = x.f.pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(state=0 AND credential_id=$1) FROM portable_status_allocations`, issued.CredentialID).Scan(&good); err != nil || !good {
		t.Fatal("atomic allocation", err)
	}
	evidenceExec(t, x.f.pool, `SELECT revoke_bound_credential($1,'local-owner','dedicated synthetic lifecycle test')`, issued.CredentialID)
	if err = x.f.pool.QueryRow(ctx, `SELECT state=1 FROM portable_status_allocations WHERE credential_id=$1`, issued.CredentialID).Scan(&good); err != nil || !good {
		t.Fatal("revocation not projected", err)
	}
	for _, sql := range []string{`DELETE FROM portable_status_allocations`, `UPDATE portable_status_allocations SET state=0,revoked_at=NULL,revoked_by=NULL,reason=NULL`, `UPDATE portable_holder_bindings SET public_jwk='{}'::jsonb`, `UPDATE portable_status_cohort SET list_uri='https://substituted.invalid/list'`} {
		if _, err = x.f.pool.Exec(ctx, sql); err == nil {
			t.Fatal("immutable lifecycle state changed")
		}
	}
	// Runtime may use only reviewed functions, not forge bindings, allocate
	// indices directly or call the renamed unguarded commit implementation.
	for _, sql := range []string{`SELECT nextval('portable_status_index')`, `SELECT * FROM portable_holder_bindings`, `SELECT commit_bound_issuance_before_portable(NULL,NULL,NULL,NULL,NULL,NULL)`} {
		if _, err = x.engine.DB.Pool.Exec(ctx, sql); err == nil {
			t.Fatal("runtime privilege boundary failed")
		}
	}
}

func TestConcurrentPortableIssuance(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	bindPortableHolder(t, x)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := x.engine.Issue(context.Background(), x.f.other, x.request, "binding-employer")
			if err == nil && result.Credential != "" {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d duplicate operations", accepted.Load())
	}
	var raw []byte
	if err := x.f.pool.QueryRow(context.Background(), `SELECT jsonb_build_object('issued',(SELECT count(*) FROM evidence_issued_credentials),'assigned',(SELECT count(*) FROM portable_status_allocations WHERE credential_id IS NOT NULL))`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var counts struct{ Issued, Assigned int }
	if json.Unmarshal(raw, &counts) != nil || counts.Issued != 1 || counts.Assigned != 1 {
		t.Fatal("duplicate issuance/allocation committed")
	}
}

func TestHolderProofBoundaries(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	ctx := context.Background()
	c, err := x.engine.HolderChallenge(ctx, x.f.principal, x.request)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	makeProof := func(claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["typ"] = "openid4vci-proof+jwt"
		token.Header["jwk"] = hp.JWK(&key.PublicKey)
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, name := range []string{"wrong-audience", "wrong-nonce", "future-proof", "old-proof", "expired-proof", "malformed-proof", "private-jwk"} {
		t.Run(name, func(t *testing.T) {
			claims := jwt.MapClaims{"aud": ec.Issuer, "nonce": c.Nonce, "iat": time.Now().Unix()}
			jwk := hp.JWK(&key.PublicKey)
			switch name {
			case "wrong-audience":
				claims["aud"] = "https://substituted.invalid"
			case "wrong-nonce":
				claims["nonce"] = "unregistered-proof-nonce-000000000000000000"
			case "future-proof":
				claims["iat"] = time.Now().Unix() + 60
			case "old-proof":
				claims["iat"] = time.Now().Unix() - 360
			case "expired-proof":
				claims["exp"] = time.Now().Unix() - 1
			case "private-jwk":
				jwk["d"] = "not-a-real-private-key"
			}
			proof := makeProof(claims)
			if name == "malformed-proof" {
				proof = "malformed"
			}
			if err := x.engine.ConfirmHolder(ctx, x.f.principal, x.request, c.ID, jwk, proof); err == nil {
				t.Fatal("invalid holder proof accepted")
			}
		})
	}
	proof := makeProof(jwt.MapClaims{"aud": ec.Issuer, "nonce": c.Nonce, "iat": c.ExpiresAt.Add(-5 * time.Minute).Unix()})
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if x.engine.ConfirmHolder(ctx, x.f.principal, x.request, c.ID, hp.JWK(&key.PublicKey), proof) == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d copies of holder proof", accepted.Load())
	}
	if _, err = x.engine.HolderChallenge(ctx, x.f.principal, x.request); err == nil {
		t.Fatal("confirmed key could be replaced")
	}
}

func TestPortableReservationRollbackDoesNotReuseIndex(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	bindPortableHolder(t, x)
	ctx := context.Background()
	tx, err := x.engine.DB.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = tx.QueryRow(ctx, `SELECT prepare_portable_issuance($1,$2,$3,$4)`, x.f.other, x.request, "binding-employer", x.engine.Signer.KeyID()).Scan(&raw); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	var prepared struct{ Status ec.CredentialStatus }
	if json.Unmarshal(raw, &prepared) != nil {
		t.Fatal("reservation decode")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	issued, err := x.engine.Issue(ctx, x.f.other, x.request, "binding-employer")
	if err != nil {
		t.Fatal(err)
	}
	var actual int64
	if err = x.f.pool.QueryRow(ctx, `SELECT status_index FROM portable_status_allocations WHERE credential_id=$1`, issued.CredentialID).Scan(&actual); err != nil || actual <= prepared.Status.List.Index {
		t.Fatal("aborted status index reused", err)
	}
}

func TestHolderHTTPAccessAndPolicyInputs(t *testing.T) {
	x := issuanceSetup(t)
	portableSetup(t, x)
	m := &evt.Module{Candidate: &evt.CandidateHandlers{DB: x.engine.DB, Repo: &evt.Repo{DB: x.engine.DB}}}
	engine := gin.New()
	engine.Use(auth.GinRequireAuth(x.f.s.cfg.Auth.JWTSecret, x.f.s.cfg.Auth.Issuer, x.f.s.cfg.Auth.Audience))
	m.Register(engine.Group("/v1"))
	path := "/v1/requests/" + x.request + "/holder-challenge"
	owner := employerToken(t, x.f.s, x.f.principal, auth.RoleRequestor)
	for _, tc := range []struct {
		token, body string
		status      int
	}{
		{"", "{}", 401}, {employerToken(t, x.f.s, x.f.other, auth.RoleRequestor), "{}", 404},
		{owner, `{"now":1}`, 400}, {owner, `{"trustAnchor":{}}`, 400}, {owner, `null`, 400}, {owner, `{} {}`, 400}, {owner, "{}", 200},
	} {
		r := httptest.NewRequest("POST", path, strings.NewReader(tc.body))
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		evidenceStatus(t, w, tc.status)
		if tc.status == 200 && w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("holder challenge cached")
		}
	}
}

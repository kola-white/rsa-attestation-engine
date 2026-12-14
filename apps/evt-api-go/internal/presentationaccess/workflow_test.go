package presentationaccess

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	cp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorprincipal"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ct "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	cu "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorusage"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pv "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

type fixture struct {
	c                                        Config
	s                                        *Service
	store                                    *cs.SQLStore
	runtime                                  *sql.DB
	admin                                    *sql.DB
	epoch                                    string
	holder                                   *rsa.PrivateKey
	credential, subject, tenant, otherTenant string
	status                                   func(int64, bool) *pt.Artifact
	setStatus                                func(*pt.Artifact)
	mu                                       sync.Mutex
	now                                      time.Time
}

func sign(t *testing.T, v any, k *rsa.PrivateKey, typ, kid string) string {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	var claims jwt.MapClaims
	if json.Unmarshal(b, &claims) != nil {
		t.Fatal("claims")
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = typ
	if kid != "" {
		token.Header["kid"] = kid
	}
	s, e := token.SignedString(k)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func setup(t *testing.T) *fixture {
	t.Helper()
	db := ct.Postgres(t)
	ctx := context.Background()
	key := func() *rsa.PrivateKey {
		k, e := rsa.GenerateKey(rand.Reader, 3072)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	issuer, holder, broker := key(), key(), key()
	store, e := cs.NewSQL(db.Runtime, bytes.Repeat([]byte{42}, 32), db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile("../../../../interoperability/stage4b/fixtures/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var vectors []struct {
		Name  string   `json:"name"`
		Input pv.Input `json:"input"`
	}
	if json.Unmarshal(data, &vectors) != nil {
		t.Fatal("vectors")
	}
	var base pv.Input
	for _, v := range vectors {
		if v.Name == "fresh" {
			base = v.Input
		}
	}
	raw, e := claimsFrom(base.Credential)
	if e != nil {
		t.Fatal(e)
	}
	var claims jwt.MapClaims
	_ = json.Unmarshal(raw, &claims)
	f := &fixture{store: store, runtime: db.Runtime, admin: db.Admin, epoch: db.Epoch, holder: holder, subject: base.Policy.ExpectedSubject, tenant: hp.Hash("test-tenant"), otherTenant: hp.Hash("other-tenant"), now: time.Now().UTC().Truncate(time.Second)}
	now := f.now.Unix()
	claims["iat"] = now
	claims["nbf"] = now
	claims["exp"] = now + 3600
	claims["credential_spki_sha256"] = ec.Fingerprint(&issuer.PublicKey)
	claims["cnf"] = map[string]any{"jwk": hp.JWK(&holder.PublicKey)}
	claims["status"] = map[string]any{"status_list": map[string]any{"idx": 37, "uri": "https://status.example.invalid/list"}}
	f.credential = sign(t, claims, issuer, "dc+sd-jwt", "test") + "~"
	jwk := pt.JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(issuer.N.Bytes()), E: "AQAB", KID: "test", Alg: "RS256", Use: "sig", Ops: []string{"verify"}}
	trust := pt.Input{Anchor: pt.Anchor{Issuer: "https://root.example.invalid", KID: "test", Key: jwk, Synthetic: true}, Policy: pt.Policy{Now: now, Issuer: ec.Issuer, TrustURI: "https://trust.example.invalid/bundle", AllowSynthetic: true, AuthorityMode: "CURRENT", MinTrustVersion: 1, MinStatusVersion: 1}}
	manifest := pt.Manifest{Issuer: trust.Anchor.Issuer, Subject: trust.Policy.TrustURI, Iat: now, Exp: now + 3600, Version: 1, Synthetic: true, Profile: pt.Profile, CredentialIssuer: ec.Issuer, VCT: pt.VCT, Keys: []pt.Key{{JWK: jwk, From: now - 1, Until: now + 7200}}, Authority: []pt.Grant{{Employer: "employer", Claim: "employment.role", Policy: ec.Policy, From: now - 1, Until: now + 7200, Decision: "AUTHORIZED"}}, Status: pt.StatusKey{Issuer: "https://status.example.invalid", URI: "https://status.example.invalid/list", Purpose: "revocation", JWK: jwk}}
	material := &pt.Artifact{Availability: "AVAILABLE", JWS: sign(t, manifest, issuer, "cvera-trust-material+jwt", "test")}
	f.status = func(version int64, revoked bool) *pt.Artifact {
		b := make([]byte, 16384)
		if revoked {
			b[4] |= 1 << 5
		}
		var compressed bytes.Buffer
		z := zlib.NewWriter(&compressed)
		_, _ = z.Write(b)
		_ = z.Close()
		return &pt.Artifact{Availability: "AVAILABLE", JWS: sign(t, pt.StatusToken{Issuer: manifest.Status.Issuer, Subject: manifest.Status.URI, Iat: now, Exp: now + 3600, TTL: 900, Version: version, Synthetic: true, VCT: pt.VCT, CredentialIssuer: ec.Issuer, List: pt.List{Bits: 1, Lst: base64.RawURLEncoding.EncodeToString(compressed.Bytes())}}, issuer, "statuslist+jwt", "test")}
	}
	var materialMu sync.Mutex
	current := f.status(1, false)
	f.setStatus = func(a *pt.Artifact) { materialMu.Lock(); current = a; materialMu.Unlock() }
	f.c = Config{Origin: "https://cvera.example.invalid", Portal: "https://cvera.example.invalid", Mode: Synthetic, Generation: "synthetic-test-generation", KID: "request-test", ReferenceKey: bytes.Repeat([]byte{43}, 32), Signer: broker, SignerFrom: f.now.Add(-time.Hour), SignerUntil: f.now.Add(time.Hour), State: store, Trust: trust,
		Now: func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now },
		Material: func(context.Context) (*pt.Artifact, *pt.Artifact) {
			materialMu.Lock()
			defer materialMu.Unlock()
			return material, current
		},
		Recipient: func(_ context.Context, tenant string) (Recipient, error) {
			if tenant != f.tenant && tenant != f.otherTenant {
				return Recipient{}, ErrUnavailable
			}
			return Recipient{"recipient-account", "Synthetic recipient", "Synthetic AI client"}, nil
		},
		Credential: func(_ context.Context, holder, d string) (Selection, error) {
			if holder != f.subject || d != digest(f.credential) {
				return Selection{}, ErrConsent
			}
			return Selection{f.subject, d, true}, nil
		},
	}
	f.s, e = New(f.c)
	if e != nil {
		t.Fatal(e)
	}
	// Explicit test-only bootstrap. Production requests never perform this.
	snapshot, e := pt.NewState().Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	if e = store.Put(ctx, cs.Record{Kind: "trust", Key: ProfileStateKey(trust), Active: true, Expires: f.now.Add(30 * 24 * time.Hour), Value: snapshot}); e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *fixture) upload(t *testing.T, h Handoff) Upload {
	t.Helper()
	c := h.Context
	var request jwt.MapClaims
	b, _ := base64.RawURLEncoding.DecodeString(strings.Split(c.SignedRequest, ".")[1])
	_ = json.Unmarshal(b, &request)
	kb := sign(t, jwt.MapClaims{"aud": c.Verifier.ID, "nonce": request["nonce"], "iat": f.c.Now().Unix(), "sd_hash": hp.Hash(f.credential)}, f.holder, "kb+jwt", "")
	claims, e := claimsFrom(f.credential)
	if e != nil {
		t.Fatal(e)
	}
	ticket, _ := json.Marshal([]any{hp.Hash(c.SignedRequest), hp.Hash(f.credential), c.Verifier.ID, query(), c.Expires})
	p := preview{ID: digest(string(ticket)), Verifier: c.Verifier.ID, Expires: c.Expires, CredentialFingerprint: digest(f.credential), Claims: claims, Scope: fullDisclosureScope, RequestHash: digest(c.SignedRequest), Context: c}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	return Upload{f.credential + kb, string(raw), NativeReceipt{1, "AUTHORIZED", p.ID, digest(string(raw)), f.c.Now().Unix()}}
}
func (f *fixture) create(t *testing.T, id string) (Created, Handoff, Upload) {
	t.Helper()
	ctx := context.Background()
	c, e := f.s.Create(ctx, f.tenant, id, Purpose)
	if e != nil {
		t.Fatal(e)
	}
	h, e := f.s.Select(ctx, f.subject, c.TransactionRef, digest(f.credential))
	if e != nil {
		t.Fatal(e)
	}
	return c, h, f.upload(t, h)
}

func TestPrivateWorkflowAndDurableReconciliation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, h, u := f.create(t, "idempotency_00001")
	if _, e := f.s.Status(ctx, f.otherTenant, c.TransactionRef); e == nil {
		t.Fatal("cross-tenant status")
	}
	if _, e := f.s.Select(ctx, "other-holder", c.TransactionRef, digest(f.credential)); e == nil {
		t.Fatal("foreign holder selected")
	}
	c2, e := f.s.Create(ctx, f.tenant, "idempotency_00001", Purpose)
	if e != nil || c.TransactionRef != c2.TransactionRef {
		t.Fatal("request not reconciled", e)
	}
	changed := u
	changed.Preview = strings.Replace(u.Preview, "Synthetic recipient", "Other recipient", 1)
	changed.Receipt.PreviewSHA256 = digest(changed.Preview)
	if _, e = f.s.Submit(ctx, h.TransferToken, changed); e == nil {
		t.Fatal("context substituted")
	}
	wrong := u
	wrong.Presentation = f.credential + "invalid-proof"
	if _, e = f.s.Submit(ctx, h.TransferToken, wrong); e == nil {
		t.Fatal("no key possession")
	}
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	if retry, e := f.s.Submit(ctx, h.TransferToken, u); e != nil || retry != sub {
		t.Fatal("upload retry", e)
	}
	if _, e = f.s.Verify(ctx, f.otherTenant, c.TransactionRef, sub.PresentationRef); e == nil {
		t.Fatal("cross-tenant verification")
	}
	var performed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, e := New(f.c)
			if e != nil {
				t.Error(e)
				return
			}
			out, e := s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
			if e != nil {
				t.Error(e)
				return
			}
			if out.Execution == "PERFORMED" {
				performed.Add(1)
			}
			if out.Verification.Overall != "ACCEPTED_SYNTHETIC_PRESENTATION" || out.Verification.Consent != "NOT_OBSERVABLE" || !out.PointInTime || !out.Synthetic {
				t.Errorf("result: %+v", out)
			}
		}()
	}
	wg.Wait()
	if performed.Load() != 1 {
		t.Fatalf("performed %d times", performed.Load())
	}
	out, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil || out.Execution != "RECONCILED" {
		t.Fatal("restart reconciliation", e)
	}
	encoded, _ := json.Marshal(out)
	if bytes.Contains(encoded, []byte(f.subject)) || bytes.Contains(encoded, []byte("Engineer")) || bytes.Contains(encoded, []byte(f.credential)) {
		t.Fatal("AI outcome contains claims")
	}
	if _, e = f.s.PrivateReceipt(ctx, "foreign-account", out.ReceiptRef); e == nil {
		t.Fatal("foreign receipt")
	}
	receipt, e := f.s.PrivateReceipt(ctx, "recipient-account", out.ReceiptRef)
	if e != nil || !bytes.Contains(receipt.Claims, []byte("Engineer")) {
		t.Fatal("authorized private context unavailable", e)
	}
	if _, e = f.store.Get(ctx, "presentation", sub.PresentationRef); !errors.Is(e, cs.ErrNotFound) {
		t.Fatal("raw proof retained", e)
	}
	f.mu.Lock()
	f.now = f.now.Add(5 * time.Minute)
	f.mu.Unlock()
	old, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil || old.EvaluatedAt != out.EvaluatedAt {
		t.Fatal("replay became fresh", e)
	}
	if _, e = f.s.Create(ctx, f.tenant, "idempotency_00001", Purpose); !errors.Is(e, ErrExpired) {
		t.Fatal("expired idempotency recreated", e)
	}
}

func TestCurrentStatusAndRollbackProtection(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, h, u := f.create(t, "idempotency_00002")
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	f.setStatus(f.status(2, true))
	out, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil {
		t.Fatal(e)
	}
	if accepted(out.Verification) {
		t.Fatal("revocation between upload and verification ignored")
	}
	r, e := f.s.PrivateReceipt(ctx, "recipient-account", out.ReceiptRef)
	if e != nil || len(r.Claims) > 0 {
		t.Fatal("unverified claims disclosed", e)
	}
	f.setStatus(f.status(1, false))
	_, h2, u2 := f.create(t, "idempotency_00003")
	if _, e = f.s.Submit(ctx, h2.TransferToken, u2); e == nil {
		t.Fatal("status rollback accepted after restart")
	}
	// Missing state fails closed; it is not initialized by a verification call.
	if _, e = f.store.Get(ctx, "trust", ProfileStateKey(f.c.Trust)); e != nil {
		t.Fatal(e)
	}
	// A different operator trust identity has no initialized state.
	other := f.c
	other.Trust.Policy.TrustURI = "https://trust.example.invalid/other"
	s, e := New(other)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Submit(ctx, h2.TransferToken, u2); !errors.Is(e, ErrState) {
		t.Fatal("missing trust state did not fail closed", e)
	}
}

type ambiguousCommit struct {
	cs.Store
	fail atomic.Bool
}

func (s *ambiguousCommit) Commit(ctx context.Context) error {
	if e := s.Store.Commit(ctx); e != nil {
		return e
	}
	if s.fail.Swap(false) {
		return cs.ErrUnavailable
	}
	return nil
}
func TestAmbiguousCommitReconcilesWithoutSecondAcceptance(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, h, u := f.create(t, "idempotency_00004")
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	wrapped := &ambiguousCommit{Store: f.store}
	cfg := f.c
	cfg.State = wrapped
	s, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	wrapped.fail.Store(true)
	if out, e := s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); !errors.Is(e, ErrState) || out.Contract != "" {
		t.Fatal("uncertain commit returned positive", out, e)
	}
	restarted, e := New(f.c)
	if e != nil {
		t.Fatal(e)
	}
	out, e := restarted.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil || out.Execution != "RECONCILED" || !accepted(out.Verification) {
		t.Fatal("uncertain commit not reconciled", out, e)
	}
}

func TestGenuineGuardCannotBeEnabledBySyntheticInputs(t *testing.T) {
	f := setup(t)
	cfg := f.c
	cfg.Mode = Genuine
	if _, e := New(cfg); !errors.Is(e, ErrFoundation) {
		t.Fatal("synthetic mode accepted as genuine", e)
	}
	cfg.Trust.Anchor.Synthetic = false
	cfg.Trust.Policy.AllowSynthetic = false
	from, until := f.now.Add(-time.Hour).Unix(), f.now.Add(time.Hour).Unix()
	cfg.Trust.Anchor.ValidFrom = &from
	cfg.Trust.Anchor.ValidUntil = &until
	cfg.GenuineReady = func(context.Context) bool { return false }
	if _, e := New(cfg); !errors.Is(e, ErrFoundation) {
		t.Fatal("genuine clock injection", e)
	}
	cfg.Now = nil
	s, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Create(context.Background(), f.tenant, "idempotency_00005", Purpose); !errors.Is(e, ErrFoundation) {
		t.Fatal("hold bypassed", e)
	}
}

func TestExistingJavaScriptHolderPreviewInteroperatesWithGoWorkflow(t *testing.T) {
	if _, e := exec.LookPath("node"); e != nil {
		t.Skip("Node required for holder interoperability")
	}
	f := setup(t)
	ctx := context.Background()
	f.s.cfg.Recipient = func(context.Context, string) (Recipient, error) {
		return Recipient{"recipient-account", "Synthetic <&> Å 😀 recipient", "Synthetic client"}, nil
	}
	_, h, u := f.create(t, "idempotency_00006")
	packet := f.c.Trust
	packet.Credential = f.credential
	packet.Policy.ExpectedSubject = f.subject
	packet.Policy.Now = f.c.Now().Unix()
	packet.Trust, packet.Status = f.c.Material(ctx)
	input, e := json.Marshal(map[string]any{"handoff": h, "packet": packet})
	if e != nil {
		t.Fatal(e)
	}
	// Runs the existing JS holder authentication/credential engine. Only
	// synthetic public material is passed; no production key or human action.
	cmd := exec.Command("node", "--input-type=module", "-e", `
import fs from 'node:fs';
import { context,preview } from '../../../../interoperability/stage4e/client.mjs';
import { State,bindEvaluator } from '../../../../interoperability/stage4d/verify.mjs';
import { enrichPreview } from '../../../../interoperability/mcp03/handoff.mjs';
const x=JSON.parse(fs.readFileSync(0,'utf8'));
const c=context(x.packet,x.handoff.context.signedRequest,[x.handoff.context.verifier],x.packet.policy.now);
const state=new State();const ticket=await preview(c,state,bindEvaluator(c.packet,state));
process.stdout.write(JSON.stringify(enrichPreview(x.handoff,c,ticket)));
`)
	cmd.Stdin = bytes.NewReader(input)
	output, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("JS holder preview failed: %s", output)
	}
	u.Preview = string(output)
	var p preview
	if json.Unmarshal(output, &p) != nil {
		t.Fatal("preview")
	}
	u.Receipt.TicketID = p.ID
	u.Receipt.PreviewSHA256 = digest(u.Preview)
	if _, e = f.s.Submit(ctx, h.TransferToken, u); e != nil {
		t.Fatal("authenticated JS preview rejected by Go", e)
	}
}

func TestHolderDeclineAndPrivateReceiptDeletionPreserveReplayLedger(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, h, u := f.create(t, "idempotency_00007")
	if _, e := f.s.HolderContext(ctx, "other-holder", c.TransactionRef); e == nil {
		t.Fatal("foreign selected holder context")
	}
	if _, e := f.s.Decline(ctx, "other-holder", c.TransactionRef); e == nil {
		t.Fatal("foreign holder declined")
	}
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	if declined, e := f.s.Decline(ctx, f.subject, c.TransactionRef); e != nil || declined.Status != "DECLINED" {
		t.Fatal("decline", declined, e)
	}
	if _, e = f.store.Get(ctx, "presentation", sub.PresentationRef); !errors.Is(e, cs.ErrNotFound) {
		t.Fatal("declined proof retained")
	}
	if _, e = f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); e == nil {
		t.Fatal("declined proof accepted")
	}
	if _, e = f.s.Submit(ctx, h.TransferToken, u); e == nil {
		t.Fatal("declined transfer rearmed")
	}
	c, h, u = f.create(t, "idempotency_00008")
	sub, e = f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	out, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.s.DeletePrivateReceipt(ctx, "other-account", out.ReceiptRef); e == nil {
		t.Fatal("foreign receipt deleted")
	}
	if e = f.s.DeletePrivateReceipt(ctx, "recipient-account", out.ReceiptRef); e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.PrivateReceipt(ctx, "recipient-account", out.ReceiptRef); e == nil {
		t.Fatal("private receipt not deleted")
	}
	reconciled, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil || reconciled.Execution != "RECONCILED" || reconciled.EvaluatedAt != out.EvaluatedAt {
		t.Fatal("receipt deletion reset acceptance", reconciled, e)
	}
}

func TestRecipientIdentityLookupUsesTheReservedTransaction(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// A single connection makes accidental additional connection acquisition
	// deterministic; production retains its accepted four-connection limit.
	f.runtime.SetMaxOpenConns(1)
	previous := f.s.cfg.Recipient
	f.s.cfg.Recipient = func(ctx context.Context, tenant string) (Recipient, error) {
		var one int
		if e := f.store.QueryRowContext(ctx, `SELECT 1`).Scan(&one); e != nil || one != 1 {
			return Recipient{}, ErrState
		}
		return previous(ctx, tenant)
	}
	if _, e := f.s.Create(ctx, f.tenant, "idempotency_00009", Purpose); e != nil {
		t.Fatal("transaction-aware identity lookup", e)
	}
}

func TestFinalVerificationRechecksRequestLocalClientAuthority(t *testing.T) {
	f := setup(t)
	var allowed atomic.Bool
	allowed.Store(true)
	f.s.cfg.Authorize = cp.Check
	ctx := cp.WithCheck(context.Background(), f.tenant, func(context.Context) bool { return allowed.Load() })
	c, e := f.s.Create(ctx, f.tenant, "idempotency_00010", Purpose)
	if e != nil {
		t.Fatal(e)
	}
	h, e := f.s.Select(context.Background(), f.subject, c.TransactionRef, digest(f.credential))
	if e != nil {
		t.Fatal(e)
	}
	sub, e := f.s.Submit(context.Background(), h.TransferToken, f.upload(t, h))
	if e != nil {
		t.Fatal(e)
	}
	allowed.Store(false)
	if _, e = f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); !errors.Is(e, ErrAccess) {
		t.Fatal("queued authority not rechecked", e)
	}
	allowed.Store(true)
	out, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil || !accepted(out.Verification) {
		t.Fatal("authorized final result", out, e)
	}
	allowed.Store(false)
	if _, e = f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); !errors.Is(e, ErrAccess) {
		t.Fatal("revoked client reconciled private result", e)
	}
	if _, e = f.s.PrivateReceipt(context.Background(), "recipient-account", out.ReceiptRef); e != nil {
		t.Fatal("revocation removed recipient's authorized history", e)
	}
}

func TestExpiredRequestSignerCannotPreventHolderWithdrawal(t *testing.T) {
	f := setup(t)
	c, _, _ := f.create(t, "idempotency_00011")
	f.s.cfg.SignerUntil = f.c.Now().Add(-time.Second)
	if out, e := f.s.Decline(context.Background(), f.subject, c.TransactionRef); e != nil || out.Status != "DECLINED" {
		t.Fatal("signer expiry blocked withdrawal", out, e)
	}
}

func TestUsageCountsCommittedTransactionsOnceAcrossIdempotentRepeats(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	r, e := cu.New(f.store, bytes.Repeat([]byte{6}, 32), f.c.Generation, Synthetic, nil)
	if e != nil {
		t.Fatal(e)
	}
	f.s.cfg.Observe = r.Record
	c, h, u := f.create(t, "usage_idempotency_0001")
	if _, e = f.s.Create(ctx, f.tenant, "usage_idempotency_0001", Purpose); e != nil {
		t.Fatal(e)
	}
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.Submit(ctx, h.TransferToken, u); e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef); e != nil {
		t.Fatal(e)
	}
	owner, _ := cs.NewSQL(f.admin, bytes.Repeat([]byte{42}, 32), f.epoch)
	rows, e := owner.OwnerUsage(ctx)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := cu.Summarize(rows)
	if e != nil || len(summary.Days) != 1 {
		t.Fatal("usage summary", e)
	}
	events := summary.Days[0].Events
	if events["REQUEST_CREATED"] != 1 || events["PRESENTATION_SUBMITTED"] != 1 || events["VERIFICATION_ACCEPTED"] != 1 || summary.Days[0].Class != "SYNTHETIC" {
		t.Fatal("replays inflated usage", summary)
	}
}

func TestAccountingFailureCannotLeaveAProvisionedTransaction(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.s.cfg.Observe = func(context.Context, string, string, time.Time) error { return cu.ErrUsage }
	id := "usage_idempotency_failure"
	if _, e := f.s.Create(ctx, f.tenant, id, Purpose); !errors.Is(e, ErrState) {
		t.Fatal("uncommitted creation reported success", e)
	}
	if _, e := f.store.Get(ctx, "transaction", f.s.transactionRef(f.tenant, id)); !errors.Is(e, cs.ErrNotFound) {
		t.Fatal("failed accounting left transaction", e)
	}
}

func TestBoundedSyntheticWorkflowSoakAcrossTwoTenants(t *testing.T) {
	f := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	usage, e := cu.New(f.store, bytes.Repeat([]byte{6}, 32), f.c.Generation, Synthetic, nil)
	if e != nil {
		t.Fatal(e)
	}
	f.s.cfg.Observe = usage.Record
	const perTenant = 16
	var wg sync.WaitGroup
	var completed atomic.Int32
	var busy atomic.Int32
	retry := func(op func() error) error {
		for {
			e := op()
			if !errors.Is(e, ErrBusy) {
				return e
			}
			busy.Add(1)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	var mu sync.Mutex
	receipts := map[string]bool{}
	start := time.Now()
	for n, tenant := range []string{f.tenant, f.otherTenant} {
		wg.Add(1)
		go func(n int, tenant string) {
			defer wg.Done()
			for i := 0; i < perTenant; i++ {
				c, e := f.s.Create(ctx, tenant, fmt.Sprintf("soak_request_%02d_%04d", n, i), Purpose)
				if e != nil {
					t.Error(e)
					return
				}
				var h Handoff
				e = retry(func() error {
					var err error
					h, err = f.s.Select(ctx, f.subject, c.TransactionRef, digest(f.credential))
					return err
				})
				if e != nil {
					t.Error(e)
					return
				}
				u := f.upload(t, h)
				var sub Submitted
				e = retry(func() error { var err error; sub, err = f.s.Submit(ctx, h.TransferToken, u); return err })
				if e != nil {
					t.Error(e)
					return
				}
				var out Outcome
				e = retry(func() error {
					var err error
					out, err = f.s.Verify(ctx, tenant, c.TransactionRef, sub.PresentationRef)
					return err
				})
				if e != nil || !accepted(out.Verification) || out.Execution != "PERFORMED" {
					t.Error("synthetic soak failed", e)
					return
				}
				var repeat Outcome
				e = retry(func() error {
					var err error
					repeat, err = f.s.Verify(ctx, tenant, c.TransactionRef, sub.PresentationRef)
					return err
				})
				if e != nil || repeat.Execution != "RECONCILED" || repeat.EvaluatedAt != out.EvaluatedAt {
					t.Error("soak replay not reconciled", e)
					return
				}
				other := f.tenant
				if tenant == other {
					other = f.otherTenant
				}
				if _, e = f.s.Status(ctx, other, c.TransactionRef); e == nil {
					t.Error("cross-tenant soak disclosure")
					return
				}
				mu.Lock()
				if receipts[out.ReceiptRef] {
					t.Error("duplicate receipt allocation")
				}
				receipts[out.ReceiptRef] = true
				mu.Unlock()
				completed.Add(1)
			}
		}(n, tenant)
	}
	wg.Wait()
	if completed.Load() != 2*perTenant || len(receipts) != 2*perTenant {
		t.Fatal("incomplete synthetic component soak", completed.Load())
	}
	owner, _ := cs.NewSQL(f.admin, bytes.Repeat([]byte{42}, 32), f.epoch)
	rows, e := owner.OwnerUsage(ctx)
	if e != nil {
		t.Fatal(e)
	}
	summary, e := cu.Summarize(rows)
	if e != nil || len(summary.Days) != 1 || summary.Days[0].Integrations != 2 || summary.Days[0].Events["VERIFICATION_ACCEPTED"] != 2*perTenant {
		t.Fatal("soak counter integrity", e)
	}
	t.Logf("synthetic component soak: %d workflows, two tenants, two workers, %d bounded busy responses reconciled with identical operations, %s; no genuine authority, human consent or production throughput demonstrated", completed.Load(), busy.Load(), time.Since(start).Round(time.Millisecond))
}

func TestRestartAfterRequestKeyExpiryPreservesPrivateHistoryAndDeletion(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	c, h, u := f.create(t, "idempotency_00012")
	sub, e := f.s.Submit(ctx, h.TransferToken, u)
	if e != nil {
		t.Fatal(e)
	}
	out, e := f.s.Verify(ctx, f.tenant, c.TransactionRef, sub.PresentationRef)
	if e != nil {
		t.Fatal(e)
	}
	f.c.SignerFrom = f.c.Now().Add(-2 * time.Hour)
	f.c.SignerUntil = f.c.Now().Add(-time.Second)
	restarted, e := New(f.c)
	if e != nil {
		t.Fatal("expired signer disabled private history", e)
	}
	if _, e = restarted.PrivateReceipt(ctx, "recipient-account", out.ReceiptRef); e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Create(ctx, f.tenant, "idempotency_00013", Purpose); !errors.Is(e, ErrFoundation) {
		t.Fatal("expired signer created request", e)
	}
	if e = restarted.DeletePrivateReceipt(ctx, "recipient-account", out.ReceiptRef); e != nil {
		t.Fatal("expired signer blocked deletion", e)
	}
}

package portablepublication_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	ec "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evidencecredential"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/evt"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Synthetic keys/authority only; no production trust or credential is used.
func TestExplicitRootTransitionReconcilesMixedAliases(t *testing.T) {
	cfg, s, signer, credential, original := publicationFixture(t)
	ctx := context.Background()
	s.Slots[0].Revoked = true
	old, e := pub.Sign(ctx, cfg, s, signer)
	if e != nil {
		t.Fatal(e)
	}
	oldAnchor, e := pub.Anchor(s.Root)
	if e != nil {
		t.Fatal(e)
	}
	policy := pt.Policy{Now: s.ObservedAt.Unix(), Issuer: s.Root.Issuer, TrustURI: cfg.TrustURI, AuthorityMode: "CURRENT"}
	store := &memoryObjects{objects: map[string]pub.Object{}}
	if e = pub.Distribute(ctx, store, "transition", old, oldAnchor, policy, false); e != nil {
		t.Fatal(e)
	}
	key, e := rsa.GenerateKey(rand.Reader, 3072)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(t.TempDir(), "synthetic-successor.pem")
	if e = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); e != nil {
		t.Fatal(e)
	}
	successor, e := evt.NewAttestationSignerFromPEMPath(file)
	if e != nil {
		t.Fatal(e)
	}
	nextRoot := s.Root
	nextRoot.KID = successor.KeyID()
	nextRoot.PublicKey = successor.PublicKey()
	// The production fingerprint function is used rather than a claimed key ID.
	nextRoot.Fingerprint = ec.Fingerprint(successor.PublicKey())
	s.Root = nextRoot
	s.Keys = append(s.Keys, nextRoot)
	s.Version = 2
	next, e := pub.Sign(ctx, cfg, s, successor)
	if e != nil {
		t.Fatal(e)
	}
	anchor, e := pub.Anchor(nextRoot)
	if e != nil {
		t.Fatal(e)
	}
	// Old credential signatures and their original revocation meaning survive
	// the new root; no reissuance, holder rebinding or validity extension occurs.
	verifyPolicy := policy
	verifyPolicy.ExpectedSubject = original.Policy.ExpectedSubject
	verified, e := pt.Verify(pt.Input{Credential: credential, Anchor: anchor, Policy: verifyPolicy, Trust: &next.Trust, Status: &next.Status}, pt.NewState())
	if e != nil || verified.Credential.Crypto != "VALID" || verified.Credential.Status != "REVOKED" {
		t.Fatal("predecessor credential semantics changed", verified, e)
	}
	prior := pub.Predecessor{Contract: "cvera.publication-predecessor.v1", Successor: anchor, Anchor: oldAnchor, Trust: old.Trust.JWS, Status: old.Status.JWS}
	otherScope := cfg
	otherScope.StatusURI = "https://synthetic.example.invalid/other-status"
	foreign, e := pub.Sign(ctx, otherScope, s, successor)
	if e != nil {
		t.Fatal(e)
	}
	if pub.DistributeTransition(ctx, store, "transition", foreign, anchor, policy, false, prior) == nil {
		t.Fatal("transition changed status cohort")
	}
	before := pt.Input{Anchor: oldAnchor, Policy: policy}
	after := pt.Input{Anchor: anchor, Policy: policy}
	after.Policy.MinTrustVersion = 2
	after.Policy.MinStatusVersion = 2
	weak := after
	weak.Policy.MinTrustVersion = 0
	weak.Policy.MinStatusVersion = 0
	retained := pt.NewState()
	if _, e = pt.ObservePublication(old.Trust.JWS, old.Status.JWS, oldAnchor, policy, retained); e != nil {
		t.Fatal(e)
	}
	checkpoint, _ := retained.Snapshot()
	if _, e = pt.TransitionAnchor(checkpoint, before, weak, old.Trust.JWS, old.Status.JWS, next.Trust.JWS, next.Status.JWS); e == nil {
		t.Fatal("successor profile lost cross-root floors")
	}
	transition, e := pt.TransitionAnchor(checkpoint, before, after, old.Trust.JWS, old.Status.JWS, next.Trust.JWS, next.Status.JWS)
	if e != nil {
		t.Fatal("governed retained checkpoint transition", e)
	}
	if _, e = pt.RestoreProfileCheckpoint(transition.Next, after); e != nil {
		t.Fatal("successor checkpoint not recoverable", e)
	}
	if _, e = pt.RestoreProfileCheckpoint(checkpoint, before); e != nil {
		t.Fatal("predecessor checkpoint lost", e)
	}
	// The retired root's final pair is historical continuity evidence. Only
	// the independently installed successor may establish current reliance.
	lateBefore, lateAfter := before, after
	lateBefore.Policy.Now += int64((2 * time.Hour).Seconds())
	lateAfter.Policy.Now = lateBefore.Policy.Now
	if _, e = pt.TransitionAnchor(checkpoint, lateBefore, lateAfter, old.Trust.JWS, old.Status.JWS, next.Trust.JWS, next.Status.JWS); e == nil {
		t.Fatal("stale successor established current trust")
	}
	lateSnapshot := s
	lateSnapshot.Version = 3
	lateSnapshot.ObservedAt = s.ObservedAt.Add(2 * time.Hour)
	lateSnapshot.Authority.RecordedThrough = lateSnapshot.ObservedAt
	freshAfterDelay, e := pub.Sign(ctx, cfg, lateSnapshot, successor)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = pt.TransitionAnchor(checkpoint, lateBefore, lateAfter, old.Trust.JWS, old.Status.JWS, freshAfterDelay.Trust.JWS, freshAfterDelay.Status.JWS); e != nil {
		t.Fatal("interrupted historical predecessor handoff failed", e)
	}
	if _, e = pt.TransitionAnchor(checkpoint, lateBefore, lateAfter, old.Trust.JWS+"x", old.Status.JWS, freshAfterDelay.Trust.JWS, freshAfterDelay.Status.JWS); e == nil {
		t.Fatal("tampered historical predecessor accepted")
	}
	if _, e = pt.TransitionAnchor([]byte(`{}`), before, after, old.Trust.JWS, old.Status.JWS, next.Trust.JWS, next.Status.JWS); e == nil {
		t.Fatal("missing installed history was initialized")
	}
	changed := after
	changed.Policy.AuthorityMode = "ISSUANCE_TIME"
	if _, e = pt.TransitionAnchor(checkpoint, before, changed, old.Trust.JWS, old.Status.JWS, next.Trust.JWS, next.Status.JWS); e == nil {
		t.Fatal("unrelated policy change accepted")
	}
	if pub.Distribute(ctx, store, "transition", next, anchor, policy, false) == nil {
		t.Fatal("ordinary path accepted a different root")
	}
	wrong := prior
	wrong.Successor = oldAnchor
	if pub.DistributeTransition(ctx, store, "transition", next, anchor, policy, false, wrong) == nil {
		t.Fatal("bridge for another successor accepted")
	}
	wrong = prior
	wrong.Status += "x"
	if pub.DistributeTransition(ctx, store, "transition", next, anchor, policy, false, wrong) == nil {
		t.Fatal("tampered predecessor accepted")
	}
	store.failKey = "transition/status.jwt"
	if pub.DistributeTransition(ctx, store, "transition", next, anchor, policy, false, prior) == nil {
		t.Fatal("incomplete transition claimed success")
	}
	trust, _ := store.Get(ctx, "transition/trust.jwt")
	status, _ := store.Get(ctx, "transition/status.jwt")
	if string(trust.Body) != next.Trust.JWS || string(status.Body) != old.Status.JWS {
		t.Fatal("mixed-alias fixture did not reach intended interruption")
	}
	store.failKey = ""
	store.loseResponse = true
	if e = pub.DistributeTransition(ctx, store, "transition", next, anchor, policy, false, prior); e != nil {
		t.Fatal("exact interrupted transition failed reconciliation", e)
	}
	if e = pub.DistributeTransition(ctx, store, "transition", next, anchor, policy, false, prior); e != nil {
		t.Fatal("exact repeat not reconciled", e)
	}
	s.Version = 3
	fresh, e := pub.Sign(ctx, cfg, s, successor)
	if e != nil {
		t.Fatal(e)
	}
	if e = pub.DistributeTransition(ctx, store, "transition", fresh, anchor, policy, false, prior); e != nil {
		t.Fatal("ordinary subsequent successor publication failed", e)
	}
	s.Version = 4
	s.Slots[0].Revoked = false
	cleared, e := pub.Sign(ctx, cfg, s, successor)
	if e != nil {
		t.Fatal(e)
	}
	if pub.DistributeTransition(ctx, store, "transition", cleared, anchor, policy, false, prior) == nil {
		t.Fatal("transition cleared irreversible status")
	}
	if _, e = pt.TransitionAnchor(checkpoint, before, after, old.Trust.JWS, old.Status.JWS, cleared.Trust.JWS, cleared.Status.JWS); e == nil {
		t.Fatal("checkpoint transition cleared irreversible status")
	}
}

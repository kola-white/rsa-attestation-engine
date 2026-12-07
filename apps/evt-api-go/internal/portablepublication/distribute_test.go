package portablepublication_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

type memoryObjects struct {
	mu           sync.Mutex
	objects      map[string]pub.Object
	sequence     int
	loseResponse bool
	failKey      string
}

func (m *memoryObjects) Get(_ context.Context, key string) (pub.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[key]
	if !ok {
		return o, pub.ErrAbsent
	}
	o.Body = append([]byte(nil), o.Body...)
	return o, nil
}
func (m *memoryObjects) Put(_ context.Context, key string, body []byte, _ string, revision string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key == m.failKey {
		return pub.ErrDistribution
	}
	old, exists := m.objects[key]
	if (revision == "" && exists) || (revision != "" && (!exists || old.Revision != revision)) {
		return pub.ErrDistribution
	}
	m.sequence++
	m.objects[key] = pub.Object{Body: append([]byte(nil), body...), Revision: fmt.Sprint(m.sequence)}
	if m.loseResponse {
		return pub.ErrDistribution
	}
	return nil
}
func TestDistributionReconciliation(t *testing.T) {
	cfg, s, signer, _, _ := publicationFixture(t)
	ctx := context.Background()
	packet, err := pub.Sign(ctx, cfg, s, signer)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := pub.Build(ctx, cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	from, until := s.Root.ValidFrom.Unix(), s.Root.ValidUntil.Unix()
	anchor := pt.Anchor{Issuer: s.Root.Issuer, KID: s.Root.KID, Key: claims.Trust.Status.JWK, ValidFrom: &from, ValidUntil: &until}
	policy := pt.Policy{Now: s.ObservedAt.Unix(), Issuer: s.Root.Issuer, TrustURI: cfg.TrustURI, AuthorityMode: "CURRENT"}
	store := &memoryObjects{objects: map[string]pub.Object{}, loseResponse: true}
	if err = pub.Distribute(ctx, store, "synthetic-only", packet, anchor, policy, false); err != nil {
		t.Fatal("lost successful response not reconciled", err)
	}
	if len(store.objects) != 5 {
		t.Fatal("expected two immutable artifacts, two raw aliases and atomic pointer")
	}
	if err = pub.Distribute(ctx, store, "synthetic-only", packet, anchor, policy, false); err != nil {
		t.Fatal("exact replay not reconciled", err)
	}
	s.Version = 2
	s.Slots[0].Revoked = true
	next, err := pub.Sign(ctx, cfg, s, signer)
	if err != nil {
		t.Fatal(err)
	}
	store.failKey = "synthetic-only/versions/status-2.jwt"
	if err = pub.Distribute(ctx, store, "synthetic-only", next, anchor, policy, false); err == nil {
		t.Fatal("incomplete artifacts accepted")
	}
	p, _ := store.Get(ctx, "synthetic-only/latest.json")
	if !strings.Contains(string(p.Body), "trust-1.jwt") {
		t.Fatal("pointer advanced over incomplete write")
	}
	store.failKey = ""
	if err = pub.Distribute(ctx, store, "synthetic-only", next, anchor, policy, false); err != nil {
		t.Fatal("pending intent could not resume", err)
	}
	if err = pub.Distribute(ctx, store, "synthetic-only", packet, anchor, policy, false); err == nil {
		t.Fatal("public origin rollback accepted")
	}
	s.Version = 3
	s.Slots[0].Revoked = false
	cleared, e := pub.Sign(ctx, cfg, s, signer)
	if e != nil {
		t.Fatal(e)
	}
	if e = pub.Distribute(ctx, store, "synthetic-only", cleared, anchor, policy, false); e == nil {
		t.Fatal("higher version cleared irreversible revocation")
	}
	// A credential identifier/index is never included in distribution requests.
	if len(store.objects) != 7 {
		t.Fatal("unexpected public request surface")
	}
	policy.Now += 901
	if err = pub.Distribute(ctx, store, "synthetic-only", next, anchor, policy, false); err == nil {
		t.Fatal("stale packet treated as current")
	}
	if err = pub.Distribute(ctx, store, "synthetic-only", next, anchor, policy, true); err != nil {
		t.Fatal("stale ambiguous intent cannot reconcile", err)
	}
}

func TestDistributionConflictsAndMalformedPointers(t *testing.T) {
	cfg, s, signer, _, _ := publicationFixture(t)
	ctx := context.Background()
	packet, err := pub.Sign(ctx, cfg, s, signer)
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := pub.Build(ctx, cfg, s)
	from, until := s.Root.ValidFrom.Unix(), s.Root.ValidUntil.Unix()
	anchor := pt.Anchor{Issuer: s.Root.Issuer, KID: s.Root.KID, Key: claims.Trust.Status.JWK, ValidFrom: &from, ValidUntil: &until}
	policy := pt.Policy{Now: s.ObservedAt.Unix(), Issuer: s.Root.Issuer, TrustURI: cfg.TrustURI, AuthorityMode: "CURRENT"}
	for _, body := range []string{`{}`, `{"trustFile":"../private","statusFile":"versions/status-1.jwt"}`, `{"trustFile":"versions/trust-1.jwt","statusFile":"versions/status-2.jwt"}`, `{"trustFile":"versions/trust-1.jwt","statusFile":"versions/status-1.jwt","extra":1}`} {
		store := &memoryObjects{objects: map[string]pub.Object{"test/latest.json": {Body: []byte(body), Revision: "1"}}}
		if err = pub.Distribute(ctx, store, "test", packet, anchor, policy, false); err == nil {
			t.Fatal("malformed pointer accepted")
		}
	}
	store := &memoryObjects{objects: map[string]pub.Object{"test/versions/trust-1.jwt": {Body: []byte("different existing bytes"), Revision: "1"}}}
	if err = pub.Distribute(ctx, store, "test", packet, anchor, policy, false); err == nil {
		t.Fatal("immutable conflict overwritten")
	}
	if _, err = store.Get(ctx, "test/latest.json"); err != pub.ErrAbsent {
		t.Fatal("conflict published")
	}
}

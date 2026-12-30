package reviewersample

import (
	"bytes"
	"context"
	"errors"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ct "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	"testing"
	"time"
)

func TestSampleStateCannotCrossGenuineOrOtherSampleRealm(t *testing.T) {
	f := ct.Postgres(t)
	ctx := context.Background()
	base, err := cs.NewSQL(f.Runtime, bytes.Repeat([]byte{1}, 32), f.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewScopedStore(base, "synthetic-realm-a", bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewScopedStore(base, "synthetic-realm-b", bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	r := cs.Record{Kind: "transaction", Key: "same-reference", Subject: "same-tenant", RequestID: "same-request", Active: true, Expires: time.Now().Add(time.Hour), Value: []byte(`{"genuine":"untouched"}`)}
	if err = base.Put(ctx, r); err != nil {
		t.Fatal(err)
	}
	fake := r
	fake.Value = []byte(`{"synthetic":true}`)
	tx, err := a.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Put(tx, fake); err != nil {
		t.Fatal(err)
	}
	// Shared base transaction remains usable by identity/authority reads: no
	// second connection/pool or loss of the original transaction context.
	if got, err := base.Get(tx, r.Kind, r.Key); err != nil || !bytes.Equal(got.Value, r.Value) {
		t.Fatal("genuine state changed inside sample transaction", err)
	}
	if err = a.Commit(tx); err != nil {
		t.Fatal(err)
	}
	got, err := a.Get(ctx, r.Kind, r.Key)
	if err != nil || !bytes.Equal(got.Value, fake.Value) || got.Subject != r.Subject || got.RequestID != r.RequestID {
		t.Fatal("sample round trip", err)
	}
	original, err := base.Get(ctx, r.Kind, r.Key)
	if err != nil || !bytes.Equal(original.Value, r.Value) {
		t.Fatal("genuine state altered")
	}
	if _, err = b.Get(ctx, r.Kind, r.Key); !errors.Is(err, cs.ErrNotFound) {
		t.Fatal("sample crossed another realm", err)
	}
	// Even the outer-storage cipher alone does not yield sample plaintext.
	sealed, err := base.Get(ctx, r.Kind, a.prefix+r.Key)
	if err != nil || bytes.Contains(sealed.Value, []byte("synthetic")) {
		t.Fatal("sample inner cipher missing", err)
	}
	wrong, err := NewScopedStore(base, "synthetic-realm-a", bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = wrong.Get(ctx, r.Kind, r.Key); !errors.Is(err, cs.ErrUnavailable) {
		t.Fatal("wrong sample key accepted", err)
	}
	for _, kind := range []string{"client", "integration", "oauth_access", "oauth_refresh", "usage"} {
		bad := fake
		bad.Kind = kind
		if err = a.Put(ctx, bad); err == nil {
			t.Fatal("sample gained protected kind", kind)
		}
		if _, err = a.Get(ctx, kind, r.Key); err == nil {
			t.Fatal("sample read protected kind", kind)
		}
		if err = a.Invalidate(ctx, kind, r.Key); err == nil {
			t.Fatal("sample invalidated protected kind", kind)
		}
	}
	if err = a.RevokeRequest(ctx, r.RequestID); err == nil {
		t.Fatal("sample gained grant revocation")
	}
	if err = a.Disconnect(ctx, r.Subject, r.Subject); err == nil {
		t.Fatal("sample gained OAuth disconnect")
	}
	if _, err = a.Connections(ctx, r.Subject); err == nil {
		t.Fatal("sample read OAuth connections")
	}
	if err = a.Delete(ctx, "transaction", r.Key); err == nil {
		t.Fatal("sample erased replay tombstone")
	}
	if _, err = f.Admin.Exec(`UPDATE connector_control SET enabled=false`); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Get(ctx, r.Kind, r.Key); !errors.Is(err, cs.ErrUnavailable) {
		t.Fatal("sample bypassed production epoch/fence", err)
	}
}

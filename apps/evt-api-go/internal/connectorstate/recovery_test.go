package connectorstate

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

func TestHeldNamespaceRecoveryRevokesOldGrantsAndPreservesHistory(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{9}, 32)
	runtime, _ := NewSQL(f.Runtime, key, f.Epoch)
	owner, _ := NewSQL(f.Admin, key, f.Epoch)
	profile := "abcdefghijklmnopqrstuvwxyz_1234567890123456"
	oldTrust, _ := pt.NewState().Snapshot()
	trustLease := time.Now().Add(time.Second)
	for _, r := range []Record{
		{Kind: "trust", Key: profile, Value: oldTrust},
		{Kind: "integration", Key: "old-integration", Subject: "old-account", Value: []byte(`{"client":"old"}`)},
		{Kind: "oauth_access", Key: "old-access", Subject: "old-integration", Value: []byte(`{"opaque":"synthetic"}`)},
		{Kind: "transaction", Key: "old-request", Subject: "old-integration", Value: []byte(`{"stage":"VERIFIED"}`)},
		{Kind: "holder_transfer", Key: "old-transfer", Value: []byte(`{"oneUse":true}`)},
		{Kind: "receipt", Key: "private-history", Value: []byte(`{"pointInTime":true,"synthetic":true}`)},
	} {
		r.Active = true
		r.Expires = time.Now().Add(time.Hour)
		if r.Kind == "trust" {
			r.Expires = trustLease
		}
		if e := runtime.Put(ctx, r); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := owner.CaptureHeld(ctx); e == nil {
		t.Fatal("captured unfenced enabled namespace")
	}
	if e := owner.HoldOwner(ctx); e != nil {
		t.Fatal(e)
	}
	if delay := time.Until(trustLease) + 20*time.Millisecond; delay > 0 {
		time.Sleep(delay)
	}
	if _, e := runtime.CaptureHeld(ctx); e == nil {
		t.Fatal("runtime acquired recovery authority")
	}
	archive, e := owner.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range archive.Records {
		if len(v.Record.Value) != 0 || bytes.Contains(v.Ciphertext, []byte("pointInTime")) {
			t.Fatal("plaintext in archive")
		}
	}
	newEpoch := "recovery_new_epoch_0123456789"
	target, _ := NewSQL(f.Admin, key, newEpoch)
	newTrust := []byte(`{}`)
	if _, e = owner.RecoverHeld(ctx, target, archive, profile, newTrust, true); e == nil {
		t.Fatal("reconciliation initialized recovery")
	}
	if result, e := owner.RecoverHeld(ctx, target, archive, profile, newTrust, false); e != nil || result != "RECOVERED_HELD" {
		t.Fatal(result, e)
	}
	if owner.Ready(ctx, "SYNTHETIC") || target.Ready(ctx, "SYNTHETIC") {
		t.Fatal("recovery activated connector")
	}
	if result, e := owner.RecoverHeld(ctx, target, archive, profile, newTrust, true); e != nil || result != "RECONCILED_HELD" {
		t.Fatal("exact uncertain commit reconciliation", result, e)
	}
	if _, e = owner.RecoverHeld(ctx, target, archive, profile, []byte(`{"changed":true}`), true); e == nil {
		t.Fatal("different recovery intent reconciled")
	}
	// Test-only runtime activation to inspect recovered ciphertext; this owner
	// fixture does not represent genuine service activation or a DB restore.
	if _, e = f.Admin.Exec(`UPDATE public.connector_control SET enabled=true`); e != nil {
		t.Fatal(e)
	}
	newRuntime, _ := NewSQL(f.Runtime, key, newEpoch)
	for _, v := range archive.Records {
		r, e := newRuntime.Get(ctx, v.Record.Kind, v.Record.Key)
		if e != nil {
			t.Fatal("new epoch cannot decrypt", e)
		}
		if r.Kind != "trust" && r.Kind != "receipt" && r.Active {
			t.Fatal("rearmed old grant", r.Kind)
		}
		if r.Kind == "receipt" && (!r.Active || !bytes.Equal(r.Value, []byte(`{"pointInTime":true,"synthetic":true}`))) {
			t.Fatal("history altered")
		}
		if !r.Expires.Equal(v.Record.Expires) || r.Revision != v.Record.Revision+1 {
			t.Fatal("expiry/revision changed incorrectly")
		}
	}
	if _, e = runtime.Get(ctx, "receipt", "private-history"); e == nil {
		t.Fatal("old epoch resumed")
	}
	var marker string
	if f.Admin.QueryRow(`SELECT value FROM public.protected_synthetic_marker`).Scan(&marker) != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("protected data changed")
	}
}

func TestHeldRecoveryRejectsChangedOrUnauthenticatedSource(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{8}, 32)
	runtime, _ := NewSQL(f.Runtime, key, f.Epoch)
	owner, _ := NewSQL(f.Admin, key, f.Epoch)
	profile := "abcdefghijklmnopqrstuvwxyz_1234567890123456"
	if e := runtime.Put(ctx, Record{Kind: "trust", Key: profile, Value: []byte(`{}`), Active: true, Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	if e := owner.HoldOwner(ctx); e != nil {
		t.Fatal(e)
	}
	archive, e := owner.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	target, _ := NewSQL(f.Admin, key, "recovery_new_epoch_0123456789")
	archive.Records[0].Ciphertext[12] ^= 1
	if _, e = owner.RecoverHeld(ctx, target, archive, profile, []byte(`{}`), false); e == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, e = f.Admin.Exec(`DELETE FROM public.connector_records`); e != nil {
		t.Fatal(e)
	}
	if _, e = owner.RecoverHeld(ctx, target, archive, profile, []byte(`{}`), false); e == nil {
		t.Fatal("missing history recreated")
	}
}

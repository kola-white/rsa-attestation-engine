package connectorstate

import (
	"bytes"
	"context"
	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	"testing"
	"time"
)

func TestHeldAnchorTransitionPreservesNamespaceAndReconciles(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	runtime, _ := NewSQL(f.Runtime, key, f.Epoch)
	owner, _ := NewSQL(f.Admin, key, f.Epoch)
	oldKey := "abcdefghijklmnopqrstuvwxyz_1234567890123456"
	newKey := "ABCDEFGHIJKLMNOPQRSTUVWXYZ_1234567890123456"
	for _, r := range []Record{{Kind: "trust", Key: oldKey, Value: []byte(`{"synthetic":"old"}`)}, {Kind: "receipt", Key: "retained-history", Value: []byte(`{"originalPointInTime":true}`)}} {
		r.Active = true
		r.Expires = time.Now().Add(time.Hour)
		if e := runtime.Put(ctx, r); e != nil {
			t.Fatal(e)
		}
	}
	if e := owner.HoldOwner(ctx); e != nil {
		t.Fatal(e)
	}
	archive, e := owner.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Microsecond)
	snapshot := []byte(`{"synthetic":"next"}`)
	if _, e = runtime.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "synthetic-operation", snapshot, expires, false); e == nil {
		t.Fatal("runtime acquired owner authority")
	}
	if _, e = owner.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "synthetic-operation", snapshot, expires, true); e == nil {
		t.Fatal("reconciliation created missing state")
	}
	result, e := owner.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "synthetic-operation", snapshot, expires, false)
	if e != nil || result != "ANCHOR_TRANSITION_APPLIED_DISABLED" {
		t.Fatal(result, e)
	}
	current, e := owner.CaptureHeld(ctx)
	if e != nil || len(current.Records) != len(archive.Records)+1 {
		t.Fatal("history removed", e)
	}
	for _, old := range archive.Records {
		found := false
		for _, got := range current.Records {
			if got.Record.Kind == old.Record.Kind && got.Record.Key == old.Record.Key {
				found = true
				if !bytes.Equal(got.Ciphertext, old.Ciphertext) || got.Record.Revision != old.Record.Revision || !got.Record.Expires.Equal(old.Record.Expires) {
					t.Fatal("original ciphertext or metadata replaced")
				}
				if old.Record.Kind == "trust" && got.Record.Active {
					t.Fatal("old pin remained active")
				}
				if old.Record.Kind == "receipt" && got.Record.Active != old.Record.Active {
					t.Fatal("historical receipt changed")
				}
			}
		}
		if !found {
			t.Fatal("original record absent")
		}
	}
	if result, e = owner.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "synthetic-operation", snapshot, expires, true); e != nil || result != "ANCHOR_TRANSITION_RECONCILED_DISABLED" {
		t.Fatal("uncertain result not reconciled", result, e)
	}
	if _, e = owner.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "different-operation", snapshot, expires, true); e == nil {
		t.Fatal("another operation claimed result")
	}
	if _, e = owner.TransitionHeldAnchor(ctx, archive, oldKey, newKey, "synthetic-operation", []byte(`{"changed":true}`), expires, true); e == nil {
		t.Fatal("different intent claimed result")
	}
	if _, e = owner.RecoveryTrust(current, newKey); e != nil {
		t.Fatal("retained predecessor broke current recovery", e)
	}
	if _, e = owner.RecoveryTrust(current, oldKey); e == nil {
		t.Fatal("retired pin became current recovery")
	}
	var disabled bool
	var epoch string
	if f.Admin.QueryRow(`SELECT NOT enabled AND installed AND NOT genuine_ready,recovery_epoch FROM public.connector_control WHERE singleton`).Scan(&disabled, &epoch) != nil || !disabled || epoch != f.Epoch {
		t.Fatal("transition reset epoch or activated service")
	}
	// Existing recovery must retain the inactive predecessor and active successor.
	target, _ := NewSQL(f.Admin, key, "recovery_after_transition_0123456789")
	if _, e = owner.RecoverHeld(ctx, target, current, newKey, snapshot, false); e != nil {
		t.Fatal("recovery after pin transition failed", e)
	}
	recovered, e := target.CaptureHeld(ctx)
	if e != nil || len(recovered.Records) != len(current.Records) {
		t.Fatal("post-transition recovery lost history", e)
	}
	if _, e = target.RecoveryTrust(recovered, newKey); e != nil {
		t.Fatal(e)
	}
}

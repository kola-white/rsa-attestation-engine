package reviewersample

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	ct "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

// The generic owner archive shares the actual SQL namespace. Sample retained
// state must never be selected as a genuine public pin or prevent its governed
// transition/recovery. Nothing in this fixture grants real issuer authority.
func TestSampleTrustDoesNotContaminateGenuineRecoveryOrPinSelection(t *testing.T) {
	db := ct.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{81}, 32)
	runtime, e := cs.NewSQL(db.Runtime, key, db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	owner, e := cs.NewSQL(db.Admin, key, db.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	profile, nextProfile := hp.Hash("genuine-original-test-profile"), hp.Hash("genuine-successor-test-profile")
	original, e := pt.NewState().Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	if e = runtime.Put(ctx, cs.Record{Kind: "trust", Key: profile, Active: true, Expires: time.Now().Add(time.Hour), Value: original}); e != nil {
		t.Fatal(e)
	}
	sample, e := NewScopedStore(runtime, "synthetic-owner-isolation", bytes.Repeat([]byte{82}, 32))
	if e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"runtime-installation", "sample-creation-budget", "sample-holder/retained", "verifier-checkpoint"} {
		if e = sample.Put(ctx, cs.Record{Kind: "trust", Key: k, Subject: "sample-subject", Active: true, Expires: time.Now().Add(time.Hour), Value: []byte(`{"sample":"opaque-private-state"}`)}); e != nil {
			t.Fatal(e)
		}
	}
	if e = runtime.Put(ctx, cs.Record{Kind: "receipt", Key: "genuine-private-history", Active: true, Expires: time.Now().Add(time.Hour), Value: []byte(`{"original":"unchanged"}`)}); e != nil {
		t.Fatal(e)
	}
	if e = owner.HoldOwner(ctx); e != nil {
		t.Fatal(e)
	}
	archive, e := owner.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	got, e := owner.RecoveryTrust(archive, profile)
	if e != nil || !bytes.Equal(got, original) {
		t.Fatal("sample records block or replace the genuine recovery checkpoint", e)
	}
	// Authenticated sample records are not an extra genuine authority profile.
	// An unexpected genuine or malformed lookalike still fails closed.
	for _, unknown := range []cs.Record{
		{Kind: "trust", Key: hp.Hash("unknown-extra-genuine-pin"), Active: true, Expires: time.Now().Add(time.Hour), Value: original},
		{Kind: "trust", Key: cs.ReviewerSamplePrefix + "short/snapshot", Active: true, Expires: time.Now().Add(time.Hour), Value: original},
		{Kind: "trust", Key: sample.prefix + "inconsistent-subject", Subject: "unscoped-subject", Active: true, Expires: time.Now().Add(time.Hour), Value: original},
	} {
		if _, e = db.Admin.Exec(`UPDATE connector_control SET enabled=true`); e != nil {
			t.Fatal(e)
		}
		if e = runtime.Put(ctx, unknown); e != nil {
			t.Fatal(e)
		}
		if e = owner.HoldOwner(ctx); e != nil {
			t.Fatal(e)
		}
		invalid, e := owner.CaptureHeld(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = owner.RecoveryTrust(invalid, profile); e == nil {
			t.Fatal("extra genuine trust profile or malformed lookalike was silently ignored")
		}
		if _, e = db.Admin.Exec(`DELETE FROM connector_records WHERE kind='trust' AND record_key=$1`, unknown.Key); e != nil {
			t.Fatal(e)
		}
	}
	tampered := archive
	tampered.Records = append([]cs.SealedRecord(nil), archive.Records...)
	for i, r := range tampered.Records {
		if bytes.HasPrefix([]byte(r.Record.Key), []byte(sample.prefix)) {
			tampered.Records[i].Ciphertext = bytes.Clone(r.Ciphertext)
			tampered.Records[i].Ciphertext[len(r.Ciphertext)-1] ^= 1
			break
		}
	}
	if _, e = owner.RecoveryTrust(tampered, profile); e == nil {
		t.Fatal("sample ciphertext was skipped without authentication")
	}
	// Pin transition must retain every sample record byte-for-byte. The selector
	// authenticates the entire archive, including sample ciphertext.
	before := map[string]cs.SealedRecord{}
	for _, r := range archive.Records {
		before[r.Record.Kind+"/"+r.Record.Key] = r
	}
	if _, e = owner.TransitionHeldAnchor(ctx, archive, profile, nextProfile, "test-owner-pin-transition", original, time.Now().Add(time.Hour), false); e != nil {
		t.Fatal("sample blocked genuine pin transition", e)
	}
	changed, e := owner.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range changed.Records {
		if !bytes.HasPrefix([]byte(r.Record.Key), []byte(sample.prefix)) {
			continue
		}
		old := before[r.Record.Kind+"/"+r.Record.Key]
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(r)
		if !bytes.Equal(a, b) {
			t.Fatal("genuine pin transition changed synthetic history")
		}
	}
	checkpoint, e := owner.RecoveryTrust(changed, nextProfile)
	if e != nil || !bytes.Equal(checkpoint, original) {
		t.Fatal("successor checkpoint selection", e)
	}
	target, e := cs.NewSQL(db.Admin, key, "new-recovery-epoch-synthetic-case")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = owner.RecoverHeld(ctx, target, changed, nextProfile, original, false); e != nil {
		t.Fatal("sample blocked governed genuine recovery", e)
	}
	recovered, e := target.CaptureHeld(ctx)
	if e != nil {
		t.Fatal(e)
	}
	activeGenuine := 0
	heldSamples := 0
	for _, r := range recovered.Records {
		if r.Record.Kind == "trust" && r.Record.Key == nextProfile && r.Record.Active {
			activeGenuine++
		}
		if bytes.HasPrefix([]byte(r.Record.Key), []byte(sample.prefix)) {
			if r.Record.Active {
				t.Fatal("recovery silently re-enabled sample authority/state")
			}
			heldSamples++
		}
	}
	if activeGenuine != 1 || heldSamples != 4 {
		t.Fatal("recovery did not separate trust domains")
	}
}

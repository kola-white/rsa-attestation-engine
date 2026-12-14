package connectorstate

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectortest"
)

func TestSQLStateIsolationAtomicityAndRecovery(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	s, e := NewSQL(f.Runtime, key, f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	r := Record{Kind: "oauth_code", Key: "code_fixture", Subject: "tenant_fixture", RequestID: "grant_fixture", Expires: time.Now().Add(time.Hour), Value: []byte(`{"synthetic":"private proof"}`), Active: true}
	if e = s.Put(ctx, r); e != nil {
		t.Fatal(e)
	}
	got, e := s.Get(ctx, r.Kind, r.Key)
	if e != nil || !bytes.Equal(got.Value, r.Value) || !got.Active {
		t.Fatal("encrypted round trip", e)
	}
	var sealed []byte
	if e = f.Admin.QueryRow(`SELECT payload FROM connector_records WHERE record_key=$1`, r.Key).Scan(&sealed); e != nil || bytes.Contains(sealed, []byte("private proof")) {
		t.Fatal("plaintext persisted", e)
	}
	for _, role := range []string{"cvera_api_runtime", "connector_intruder"} {
		var allowed bool
		if e = f.Admin.QueryRow(`SELECT has_table_privilege($1,'public.connector_records','SELECT,INSERT,UPDATE,DELETE') OR has_table_privilege($1,'public.connector_control','SELECT,INSERT,UPDATE,DELETE')`, role).Scan(&allowed); e != nil || allowed {
			t.Fatal("private table access", role, e)
		}
		if role == "connector_intruder" {
			if e = f.Admin.QueryRow(`SELECT has_function_privilege($1,'public.connector_state_get(text,text,text)','EXECUTE')`, role).Scan(&allowed); e != nil || allowed {
				t.Fatal("hostile function default survived", e)
			}
		}
	}
	if _, e = f.Runtime.Exec(`UPDATE public.connector_control SET enabled=true`); e == nil {
		t.Fatal("runtime activated control")
	}
	tx, e := s.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	r.Key = "rolled_back"
	if e = s.Put(tx, r); e != nil {
		t.Fatal(e)
	}
	if e = s.Rollback(tx); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, r.Kind, r.Key); !errors.Is(e, ErrNotFound) {
		t.Fatal("rollback retained record", e)
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := s.Begin(ctx)
			if e != nil {
				t.Error(e)
				return
			}
			defer s.Rollback(c)
			e = s.Invalidate(c, "oauth_code", "code_fixture")
			if errors.Is(e, ErrConflict) {
				return
			}
			if e != nil {
				t.Error(e)
				return
			}
			if e = s.Commit(c); e != nil {
				t.Error(e)
				return
			}
			winners.Add(1)
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("multiple code consumers", winners.Load())
	}
	consumed, e := s.Get(ctx, "oauth_code", "code_fixture")
	if e != nil {
		t.Fatal(e)
	}
	consumed.Active = true
	if e = s.Put(ctx, consumed); e == nil {
		t.Fatal("consumed code rearmed")
	}
	if e = s.Delete(ctx, "oauth_code", "code_fixture"); e == nil {
		t.Fatal("runtime removed replay tombstone")
	}
	mutable := Record{Kind: "transaction", Key: "revision_fixture", Subject: "tenant_fixture", RequestID: "revision_request", Expires: time.Now().Add(time.Hour), Value: []byte(`{"state":"first"}`), Active: true}
	if e = s.Put(ctx, mutable); e != nil {
		t.Fatal(e)
	}
	first, e := s.Get(ctx, mutable.Kind, mutable.Key)
	if e != nil || first.Revision != 1 {
		t.Fatal("first revision", e)
	}
	var firstCipher []byte
	if e = f.Admin.QueryRow(`SELECT payload FROM connector_records WHERE record_key=$1`, mutable.Key).Scan(&firstCipher); e != nil {
		t.Fatal(e)
	}
	second := first
	second.Value = []byte(`{"state":"second"}`)
	if e = s.Put(ctx, second); e != nil {
		t.Fatal(e)
	}
	if e = s.Put(ctx, first); !errors.Is(e, ErrConflict) {
		t.Fatal("stale write accepted", e)
	}
	current, e := s.Get(ctx, mutable.Kind, mutable.Key)
	if e != nil || current.Revision != 2 || !bytes.Equal(current.Value, second.Value) {
		t.Fatal("stale write changed state", e)
	}
	// Even a holder of the SQL runtime credential cannot replay old ciphertext
	// at a new database revision without the separately held AEAD key.
	_, e = f.Runtime.Exec(`SELECT public.connector_state_put($1,$2,$3,$4,$5,$6,$7,$8,$9)`, f.Epoch, current.Kind, current.Key, current.Subject, current.RequestID, current.Expires, true, firstCipher, current.Revision)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, current.Kind, current.Key); !errors.Is(e, ErrUnavailable) {
		t.Fatal("ciphertext rollback accepted", e)
	}
	if _, e = f.Admin.Exec(`UPDATE connector_records SET expires_at=expires_at+interval '1 second' WHERE record_key='code_fixture'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, "oauth_code", "code_fixture"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("metadata tampering accepted", e)
	}
	bad, _ := NewSQL(f.Runtime, key, "different_recovery_epoch")
	if _, e = bad.Get(ctx, "oauth_code", "code_fixture"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("wrong epoch accepted", e)
	}
	if _, e = f.Admin.Exec(`UPDATE connector_control SET enabled=false`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, "oauth_code", "code_fixture"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("disabled connector read state", e)
	}
	var marker string
	if e = f.Admin.QueryRow(`SELECT value FROM protected_synthetic_marker`).Scan(&marker); e != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("source marker changed", e)
	}
}

func TestPublicTrustFloorsSurviveCopyExpiryAndReadinessHold(t *testing.T) {
	f := connectortest.Postgres(t)
	ctx := context.Background()
	s, e := NewSQL(f.Runtime, bytes.Repeat([]byte{7}, 32), f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	expires := time.Now().Add(time.Second)
	for _, r := range []Record{
		{Kind: "trust", Key: "retained-public-floor", Value: []byte(`{"publicHighWater":7}`)},
		{Kind: "receipt", Key: "expired-private-copy", Value: []byte(`{"syntheticPrivateCopy":true}`)},
	} {
		r.Active = true
		r.Expires = expires
		if e = s.Put(ctx, r); e != nil {
			t.Fatal(e)
		}
	}
	if delay := time.Until(expires) + 20*time.Millisecond; delay > 0 {
		time.Sleep(delay)
	}
	if _, e = f.Admin.Exec(`UPDATE public.connector_control SET enabled=false`); e != nil {
		t.Fatal(e)
	}
	if n, e := s.Prune(ctx); e != nil || n != 1 {
		t.Fatal("held cleanup did not distinguish public floors/private copies", n, e)
	}
	var n int
	if f.Admin.QueryRow(`SELECT count(*) FROM public.connector_records WHERE kind='trust'`).Scan(&n) != nil || n != 1 {
		t.Fatal("held cleanup erased public rollback knowledge")
	}
	// Disposable fixture activation only: expired public storage metadata cannot
	// erase trust history. It never establishes freshness of a signed artifact.
	if _, e = f.Admin.Exec(`UPDATE public.connector_control SET enabled=true`); e != nil {
		t.Fatal(e)
	}
	r, e := s.Get(ctx, "trust", "retained-public-floor")
	if e != nil || !bytes.Equal(r.Value, []byte(`{"publicHighWater":7}`)) {
		t.Fatal("retained floor unreadable after hold", e)
	}
	if e = s.Put(ctx, Record{Kind: "client", Key: "fresh-client", Value: []byte(`{}`), Active: true, Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(ctx, "trust", "retained-public-floor"); e != nil {
		t.Fatal("write-time cleanup erased public floor", e)
	}
	r.Expires = time.Now().Add(30 * 24 * time.Hour)
	if e = s.Put(ctx, r); e != nil {
		t.Fatal("public state cannot advance after hold", e)
	}
	if _, e = s.Get(ctx, "receipt", "expired-private-copy"); !errors.Is(e, ErrNotFound) {
		t.Fatal("expired private data retained", e)
	}
}

func TestOwnerReadinessWithdrawalSerializesWithAcceptance(t *testing.T) {
	f := connectortest.Postgres(t)
	s, e := NewSQL(f.Runtime, bytes.Repeat([]byte{7}, 32), f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if !s.Ready(ctx, "SYNTHETIC") || s.Ready(ctx, "GENUINE") {
		t.Fatal("initial readiness")
	}
	if _, e = f.Runtime.Exec(`UPDATE public.connector_control SET mode='GENUINE',genuine_ready=true,readiness_ref='forbidden'`); e == nil {
		t.Fatal("runtime granted readiness")
	}
	// Synthetic control test only; this string does not assert real acceptance.
	if _, e = f.Admin.Exec(`UPDATE public.connector_control SET mode='GENUINE',genuine_ready=true,readiness_ref='synthetic-control-test-not-genuine-acceptance'`); e != nil {
		t.Fatal(e)
	}
	tx, e := s.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Rollback(tx)
	if !s.Ready(tx, "GENUINE") {
		t.Fatal("owner-controlled readiness")
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, e := f.Admin.Exec(`UPDATE public.connector_control SET genuine_ready=false`)
		done <- e
	}()
	<-started
	select {
	case e := <-done:
		t.Fatal("readiness withdrawal crossed active acceptance lock", e)
	case <-time.After(80 * time.Millisecond):
	}
	if e = s.Commit(tx); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("withdrawal remained blocked")
	}
	if s.Ready(ctx, "GENUINE") {
		t.Fatal("withdrawn readiness remained active")
	}
}

func TestExpiryPruningWhileDisabledCannotDeleteProtectedRecords(t *testing.T) {
	f := connectortest.Postgres(t)
	s, e := NewSQL(f.Runtime, bytes.Repeat([]byte{7}, 32), f.Epoch)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	for _, key := range []string{"expired-copy", "retained-copy"} {
		if e = s.Put(ctx, Record{Kind: "receipt", Key: key, Active: true, Expires: time.Now().Add(time.Hour), Value: []byte(`{"synthetic":true}`)}); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = f.Admin.Exec(`UPDATE public.connector_records SET expires_at=clock_timestamp()-interval '1 hour' WHERE record_key='expired-copy';UPDATE public.connector_control SET enabled=false`); e != nil {
		t.Fatal(e)
	}
	wrong, e := NewSQL(f.Runtime, bytes.Repeat([]byte{7}, 32), "wrong-epoch-synthetic")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = wrong.Prune(ctx); e == nil {
		t.Fatal("wrong epoch pruned")
	}
	n, e := s.Prune(ctx)
	if e != nil || n != 1 {
		t.Fatal("disabled expiry cleanup", n, e)
	}
	var count int
	var marker string
	if f.Admin.QueryRow(`SELECT count(*) FROM public.connector_records WHERE record_key='retained-copy'`).Scan(&count) != nil || count != 1 {
		t.Fatal("unexpired copy deleted")
	}
	if f.Admin.QueryRow(`SELECT value FROM public.protected_synthetic_marker`).Scan(&marker) != nil || marker != "synthetic-not-human-adjudication" {
		t.Fatal("protected record deleted")
	}
}

package mcpverify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	b "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portableverify"
)

func setup(t *testing.T) (*Adapter, string, string) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	c := Config{Version: 1, Principal: "test", Transactions: map[string]Transaction{"authorized_ref_01": {Trust: pt.Input{Credential: "invalid", Anchor: pt.Anchor{Synthetic: true}, Policy: pt.Policy{AllowSynthetic: true}}, Context: hp.Input{Base: b.Input{Credential: "invalid"}}}}}
	raw, _ := json.Marshal(c)
	p := filepath.Join(dir, "config.json")
	if e := os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(dir, "ledger")
	if e := os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	if e := Initialize(p, state); e != nil {
		t.Fatal("initialize", e)
	}
	a, e := New(p, state)
	if e != nil {
		t.Fatal(e)
	}
	return a, p, state
}

func TestLocalBoundaries(t *testing.T) {
	t.Run("genuine-context-not-enabled", func(t *testing.T) {
		_, p, d := setup(t)
		raw, _ := os.ReadFile(p)
		var c Config
		if json.Unmarshal(raw, &c) != nil {
			t.Fatal("config")
		}
		tx := c.Transactions["authorized_ref_01"]
		tx.Trust.Anchor.Synthetic = false
		c.Transactions["authorized_ref_01"] = tx
		raw, _ = json.Marshal(c)
		os.WriteFile(p, raw, 0600)
		if _, e := New(p, d); e == nil {
			t.Fatal("genuine context accepted")
		}
	})
	t.Run("admission-rate-bounded", func(t *testing.T) {
		a, _, _ := setup(t)
		for i := 0; i < 64; i++ {
			a.limiter.Allow()
		}
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e == nil || e.Error() != "RATE_LIMITED: local capacity exceeded; reconcile earlier calls before retrying" {
			t.Fatal("local rate limit not enforced", e)
		}
	})
	t.Run("explicit-init-only", func(t *testing.T) {
		a, p, d := setup(t)
		if Initialize(p, d) == nil {
			t.Fatal("overwrote existing ledger")
		}
		if os.Remove(filepath.Join(d, "state.json")) != nil {
			t.Fatal("remove")
		}
		if _, e := New(p, d); e == nil {
			t.Fatal("missing ledger accepted")
		}
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e == nil {
			t.Fatal("missing state accepted")
		}
	})
	t.Run("unknown-reference-before-state", func(t *testing.T) {
		a, _, d := setup(t)
		before, _ := os.ReadFile(filepath.Join(d, "state.json"))
		if _, e := a.Verify(context.Background(), Arguments{"x", "unauthorized_ref_01"}); e != ErrAccess {
			t.Fatal(e)
		}
		after, _ := os.ReadFile(filepath.Join(d, "state.json"))
		if string(before) != string(after) {
			t.Fatal("unknown reference mutated ledger")
		}
	})
	t.Run("cross-process-lock-and-corruption", func(t *testing.T) {
		a, _, d := setup(t)
		if e := os.Mkdir(filepath.Join(d, "operation.lock"), 0700); e != nil {
			t.Fatal(e)
		}
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e != ErrState {
			t.Fatal("lock ignored")
		}
		os.Remove(filepath.Join(d, "operation.lock"))
		os.WriteFile(filepath.Join(d, "state.json"), []byte("invalid"), 0600)
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e != ErrState {
			t.Fatal("corrupt state accepted")
		}
		if _, e := os.Stat(filepath.Join(d, "operation.lock")); e != nil {
			t.Fatal("ambiguous operation lock removed")
		}
	})
	t.Run("permissions-and-symlinks", func(t *testing.T) {
		a, p, d := setup(t)
		os.Chmod(p, 0644)
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e != ErrState {
			t.Fatal("public config accepted")
		}
		os.Chmod(p, 0600)
		link := filepath.Join(filepath.Dir(p), "link.json")
		os.Symlink(p, link)
		if _, e := New(link, d); e == nil {
			t.Fatal("symlink accepted")
		}
		os.Chmod(d, 0755)
		if _, e := New(p, d); e == nil {
			t.Fatal("public state directory accepted")
		}
	})
	t.Run("busy-and-cancelled", func(t *testing.T) {
		a, _, _ := setup(t)
		a.gate <- struct{}{}
		if _, e := a.Verify(context.Background(), Arguments{"x", "authorized_ref_01"}); e == nil {
			t.Fatal("busy accepted")
		}
		<-a.gate
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, e := a.Verify(ctx, Arguments{"x", "authorized_ref_01"}); e == nil {
			t.Fatal("cancel ignored")
		}
	})
}

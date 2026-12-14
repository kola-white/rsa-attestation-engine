package connectorcontrol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
)

func TestRecoveryPreparationAndFenceAreNegativeOnly(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	c := app.FileConfig{Epoch: "old_epoch_1234567890", Generation: "old_generation_1234567890", OAuthSecret: "old-oauth-secret", StateKey: "unchanged-encryption-key", ReferenceKey: "unchanged-references", FenceFile: filepath.Join(dir, "fence")}
	if e := os.WriteFile(c.FenceFile, []byte(c.Epoch+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	next, plan, e := PrepareRecovery(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateRecovery(c, next, plan); e != nil {
		t.Fatal(e)
	}
	if next.StateKey != c.StateKey || next.ReferenceKey != c.ReferenceKey || next.RequestUntil != c.RequestUntil || next.RequestKID != c.RequestKID {
		t.Fatal("recovery changed unrelated key or authority")
	}
	if next.Epoch == c.Epoch || next.Generation == c.Generation || next.OAuthSecret == c.OAuthSecret {
		t.Fatal("old grants not fenced")
	}
	copyConfig := next
	copyConfig.Origin = "https://attacker.invalid"
	if ValidateRecovery(c, copyConfig, plan) == nil {
		t.Fatal("unrelated configuration change allowed")
	}
	raw, _ := json.Marshal(plan)
	if string(raw) == "" || plan.NewConfigurationSHA256 == "" {
		t.Fatal("missing durable plan")
	}
	if e = WriteFence(c, next); e != nil {
		t.Fatal(e)
	}
	if app.EpochAllowed(c) || !app.EpochAllowed(next) {
		t.Fatal("old configuration survived fence")
	}
	if e = WriteFence(c, next); e != nil {
		t.Fatal("exact ambiguous-write reconciliation", e)
	}
	if e = os.WriteFile(c.FenceFile, []byte("unrecognized_epoch_1234567890"), 0600); e != nil {
		t.Fatal(e)
	}
	if WriteFence(c, next) == nil {
		t.Fatal("unrecognized fence reset")
	}
}

func TestRecoveryFenceRejectsSymlinksAndUnsafePermissions(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	actual := filepath.Join(dir, "actual")
	if e := os.WriteFile(actual, []byte("old_epoch_1234567890"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(actual, link); e != nil {
		t.Fatal(e)
	}
	c := app.FileConfig{Epoch: "old_epoch_1234567890", FenceFile: link}
	next := c
	next.Epoch = "new_epoch_1234567890"
	if WriteFence(c, next) == nil || app.EpochAllowed(c) {
		t.Fatal("symlink fence accepted")
	}
	c.FenceFile = actual
	next.FenceFile = actual
	if e := os.Chmod(actual, 0644); e != nil {
		t.Fatal(e)
	}
	if WriteFence(c, next) == nil {
		t.Fatal("public fence accepted")
	}
}

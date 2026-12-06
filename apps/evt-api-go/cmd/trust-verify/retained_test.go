package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRetainedVerifierState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	_, replay, commit, err := loadRetained(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadRetained(dir); err == nil {
		t.Fatal("concurrent state lock bypassed")
	}
	if !replay.Consume("verifier/challenge") {
		t.Fatal("fresh challenge")
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	_, restored, commit, err := loadRetained(dir)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Consume("verifier/challenge") {
		t.Fatal("replay accepted after reopen")
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"version":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadRetained(dir); err == nil {
		t.Fatal("malformed state accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "verification.lock")); err != nil {
		t.Fatal("uncertain state was silently unlocked")
	}
}

func TestVerifierStateRejectsPublicDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := loadRetained(dir); err == nil {
		t.Fatal("public verifier state directory accepted")
	}
}

package main

import (
	"encoding/json"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedCanonicalPredecessorFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "predecessor.json")
	raw, _ := json.Marshal(pub.Predecessor{Contract: "cvera.publication-predecessor.v1"})
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readPredecessor(file); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []os.FileMode{0644, 0620, 0604} {
		if e := os.Chmod(file, mode); e != nil {
			t.Fatal(e)
		}
		if _, e := readPredecessor(file); e == nil {
			t.Fatal("unprotected operator pin accepted", mode)
		}
	}
	if e := os.Chmod(file, 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readPredecessor(link); e == nil {
		t.Fatal("symlink selected operator pin")
	}
	for _, bad := range [][]byte{append(append([]byte{}, raw...), []byte(` {}`)...), []byte(`{"contract":"x","contract":"y"}`), append([]byte(`{"unknown":true,`), raw[1:]...)} {
		if e := os.WriteFile(file, bad, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := readPredecessor(file); e == nil {
			t.Fatal("ambiguous operator configuration accepted")
		}
	}
}

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerFilesArePrivateBoundedAndNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "intent.json")
	if e := write(p, map[string]string{"synthetic": "only"}); e != nil {
		t.Fatal(e)
	}
	if e := write(p, map[string]string{"overwrite": "denied"}); e == nil {
		t.Fatal("overwrote durable intent")
	}
	if _, e := read(p, 2, true); e == nil {
		t.Fatal("oversize accepted")
	}
	if _, e := read(p, 1024, true); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := read(link, 1024, true); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := read(p, 1024, true); e == nil {
		t.Fatal("nonprivate owner intent accepted")
	}
	if _, e := read(p, 1024, false); e != nil {
		t.Fatal("public signed input denied", e)
	}
}

func TestOwnerJSONRejectsUnknownOrTrailingFields(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for i, raw := range []string{`{"known":"value","unknown":true}`, `{"known":"value"} {}`} {
		p := filepath.Join(dir, string(rune('a'+i)))
		if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		var v struct {
			Known string `json:"known"`
		}
		if readJSON(p, 1024, &v) == nil {
			t.Fatal("ambiguous owner input accepted")
		}
	}
}

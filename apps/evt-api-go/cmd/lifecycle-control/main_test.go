package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNoGeneralExecutionOrSecretArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"sql", "select 1"}, {"execute", "../other"}, {"execute", "11111111-1111-4111-8111-111111111111", "postgres://secret"}, {"shell", "whoami"}} {
		if run(context.Background(), args) == nil {
			t.Fatal("arbitrary execution accepted")
		}
	}
}
func TestConnectionRejectsWeakenedTLSAndAlternateCredentials(t *testing.T) {
	for _, dsn := range []string{"postgres://cvera_migration_admin:secret@private-x/evt?sslmode=verify-full", "postgres://cvera_api_runtime@private-x/evt?sslmode=verify-full", "postgres://cvera_migration_admin@public-x/evt?sslmode=require", "postgres://cvera_migration_admin@private-x/evt?sslmode=disable", "postgres://cvera_migration_admin@private-x/evt?sslmode=verify-full&sslrootcert=/tmp/other", "postgres://cvera_migration_admin@private-x/evt?sslmode=verify-full&sslrootcert=/opt/cvera/infrastructure/postgresql/ca-certificate.crt&passfile=/tmp/secret"} {
		if _, e := connection(dsn, "synthetic"); e == nil {
			t.Fatal("weak/alternate credential path")
		}
	}
}
func TestPrivateArtifactsRefuseSymlinkPermissionsAndOverwrite(t *testing.T) {
	cache, e := os.UserCacheDir()
	if e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp(cache, "cvera-lifecycle-synthetic-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "result.json")
	if write(path, []byte("synthetic")) != nil {
		t.Fatal("write")
	}
	if write(path, []byte("different")) == nil {
		t.Fatal("overwrite")
	}
	if raw, e := read(path, 1024); e != nil || string(raw) != "synthetic" {
		t.Fatal("valid protected artifact refused", e)
	}
	link := filepath.Join(dir, "link")
	_ = os.Symlink(path, link)
	if _, e := read(link, 1024); e == nil {
		t.Fatal("symlink")
	}
	_ = os.Chmod(path, 0644)
	if _, e := read(path, 1024); e == nil {
		t.Fatal("public artifact")
	}
}

func TestApprovedSignerPathPreservesFixedOwnerSelection(t *testing.T) {
	for _, path := range []string{"/opt/cvera/secrets/issuer-prod-2026-12.pem", "/opt/cvera/secrets/issuer-reviewer-2026-12-26.pem"} {
		if !approvedSignerPath(path) {
			t.Errorf("registered fixed signer path rejected: %s", path)
		}
	}
	for _, path := range []string{"", "issuer-reviewer-2026-12-26.pem", "/tmp/issuer-reviewer-2026-12-26.pem", "/opt/cvera/secrets/../secrets/issuer-reviewer-2026-12-26.pem", "/opt/cvera/secrets/arbitrary.pem", "/opt/cvera/secrets/issuer-reviewer-2026-12-26.pem/child"} {
		if approvedSignerPath(path) {
			t.Errorf("unapproved or noncanonical signer path accepted: %s", path)
		}
	}
}

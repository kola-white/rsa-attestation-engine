package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryAdmissionRetainsActualAndWholeJobFreshness(t *testing.T) {
	now := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		ok   bool
	}{
		{"current", func(m map[string]any) {}, true},
		{"budget-exhausts-backup", func(m map[string]any) { m["age_seconds"] = 781 }, false},
		{"budget-exhausts-observation", func(m map[string]any) { m["observed_at"] = now.Add(-181 * time.Second).Format(time.RFC3339) }, false},
		{"future-observation", func(m map[string]any) { m["observed_at"] = now.Add(time.Second).Format(time.RFC3339) }, false},
		{"review-unhealthy", func(m map[string]any) { m["healthy"] = false }, false},
		{"integrity-failed", func(m map[string]any) { m["ciphertext_integrity"] = false }, false},
		{"rehearsal", func(m map[string]any) { m["classification"] = "rehearsal" }, false},
		{"missing-integrity", func(m map[string]any) { delete(m, "ciphertext_integrity") }, false},
		{"ambiguous-fields", func(m map[string]any) { m["unreviewed"] = true }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			m := map[string]any{"healthy": true, "observed_at": now.Format(time.RFC3339), "age_seconds": 100,
				"ciphertext_integrity": true, "id": "synthetic", "classification": "production",
				"cross_database_atomic": false, "Mac_availability_required": true}
			tc.edit(m)
			b, _ := json.Marshal(m)
			path := filepath.Join(dir, "managed-health.json")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if (recoveryAdmission(path, now) == nil) != tc.ok {
				t.Fatal("wrong recovery admission")
			}
			if tc.ok {
				// A local marker (including a dangling symlink) always denies.
				if err := os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "BACKUP_REVIEW_REQUIRED")); err != nil {
					t.Fatal(err)
				}
				if recoveryAdmission(path, now) == nil {
					t.Fatal("review marker bypassed")
				}
			}
		})
	}
}

func TestRecoveryAdmissionRejectsUnprotectedOrReplacedSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "health.json")
	if err := os.WriteFile(p, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if recoveryAdmission(p, time.Now()) == nil {
		t.Fatal("nonprivate source accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if recoveryAdmission(link, time.Now()) == nil {
		t.Fatal("symlink accepted")
	}
	if recoveryAdmission("relative", time.Now()) == nil {
		t.Fatal("relative path accepted")
	}
}

func TestNativePublisherRoleAdmission(t *testing.T) {
	dsn := os.Getenv("CVERA_AUTHORITY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("synthetic PostgreSQL integration requires existing CI database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	for _, tc := range []struct {
		name, alter, until string
		member, ok         bool
	}{
		{"finite-minimum-privilege", "", "future", false, true},
		{"unbounded", "", "infinity", false, false},
		{"missing-expiry", "", "", false, false},
		{"expired", "", "past", false, false},
		{"insufficient-operation-window", "", "near", false, false},
		{"superuser", "SUPERUSER", "future", false, false},
		{"bypassrls", "BYPASSRLS", "future", false, false},
		{"createdb", "CREATEDB", "future", false, false},
		{"createrole", "CREATEROLE", "future", false, false},
		{"inherit", "INHERIT", "future", false, false},
		{"replication", "REPLICATION", "future", false, false},
		{"connections", "CONNECTION LIMIT -1", "future", false, false},
		{"no-login", "NOLOGIN", "future", false, false},
		{"membership", "", "future", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			id := make([]byte, 8)
			if _, err = rand.Read(id); err != nil {
				t.Fatal(err)
			}
			name := "cvera_pub_admit_" + hex.EncodeToString(id)
			quoted := pgx.Identifier{name}.Sanitize()
			sql := "CREATE ROLE " + quoted + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1"
			until := tc.until
			switch until {
			case "future":
				until = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			case "past":
				until = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
			case "near":
				until = time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
			}
			if until != "" {
				sql += " VALID UNTIL '" + until + "'"
			}
			if _, err = tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
			if tc.alter != "" {
				if _, err = tx.Exec(ctx, "ALTER ROLE "+quoted+" "+tc.alter); err != nil {
					t.Fatal(err)
				}
			}
			if tc.member {
				if _, err = tx.Exec(ctx, "GRANT pg_read_all_data TO "+quoted); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = tx.Exec(ctx, "SET LOCAL ROLE "+quoted); err != nil {
				t.Fatal(err)
			}
			var eligible bool
			if err = tx.QueryRow(ctx, publisherRoleQuery, name).Scan(&eligible); err != nil {
				t.Fatal(err)
			}
			if eligible != tc.ok {
				t.Fatal("incorrect native role admission")
			}
			if err = tx.QueryRow(ctx, publisherRoleQuery, "a-different-operator").Scan(&eligible); err != nil || eligible {
				t.Fatal("wrong technical actor accepted")
			}
		})
	}
}

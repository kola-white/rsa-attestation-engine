package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestActualBoundaryExportsUnavailableInsteadOfSuppressingIt(t *testing.T) {
	var out, log bytes.Buffer
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "missing-health.json")
	if exit := run([]string{"--recovery-health", p}, &out, &log, now); exit != 0 {
		t.Fatal(exit)
	}
	var v struct {
		Namespace  string
		MetricData []struct {
			Value     int
			Timestamp string
		}
	}
	if json.Unmarshal(out.Bytes(), &v) != nil || v.Namespace != "NorStar/CveraRecovery" || len(v.MetricData) != 1 || v.MetricData[0].Value != 3 {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), p) || strings.Contains(log.String(), p) {
		t.Fatal("private path exported")
	}
}

func TestNativeProducerToMetadataAndPrivateFieldExclusion(t *testing.T) {
	var out, log bytes.Buffer
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	p := filepath.Join(t.TempDir(), "managed-health.json")
	raw := `{"healthy":true,"observed_at":"2026-12-20T02:59:00Z","age_seconds":200,"ciphertext_integrity":true,"id":"private-backup-reference","classification":"production","cross_database_atomic":false,"Mac_availability_required":true}`
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if run([]string{"--recovery-health", p}, &out, &log, now) != 0 || !strings.Contains(out.String(), `"Value":0`) || strings.Contains(out.String(), "private-backup-reference") {
		t.Fatal(out.String())
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(p), "BACKUP_REVIEW_REQUIRED"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	log.Reset()
	if run([]string{"--recovery-health", p}, &out, &log, now) != 0 || !strings.Contains(out.String(), `"Value":1`) {
		t.Fatal(out.String())
	}
}

func TestInsecureSymlinkAndMalformedSourceRemainUnavailable(t *testing.T) {
	for _, kind := range []string{"public", "symlink", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "health.json")
			mode := os.FileMode(0600)
			if kind == "public" {
				mode = 0644
			}
			now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
			raw := `{"healthy":true,"observed_at":"2026-12-20T03:00:00Z","age_seconds":1,"ciphertext_integrity":true,"id":"must-not-be-exported","classification":"production"}`
			if kind == "malformed" {
				raw = `{"secret":"must-not-be-exported"}`
			}
			if err := os.WriteFile(p, []byte(raw), mode); err != nil {
				t.Fatal(err)
			}
			if kind == "symlink" {
				q := p + ".link"
				if err := os.Symlink(p, q); err != nil {
					t.Fatal(err)
				}
				p = q
			}
			var out, log bytes.Buffer
			if run([]string{"--recovery-health", p}, &out, &log, now) != 0 || !strings.Contains(out.String(), `"Value":3`) || strings.Contains(out.String()+log.String(), "must-not-be-exported") {
				t.Fatal(out.String())
			}
		})
	}
}

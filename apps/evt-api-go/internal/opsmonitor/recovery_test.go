package opsmonitor

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNativeHealthContractAndAdvancingAge(t *testing.T) {
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	// Fields are those emitted by the existing managed-backup.py health mode.
	native := map[string]any{"healthy": true, "observed_at": now.Add(-120 * time.Second).Format(time.RFC3339Nano), "age_seconds": 600.0, "ciphertext_integrity": true, "id": "synthetic-backup-reference", "classification": "production", "cross_database_atomic": false, "Mac_availability_required": true}
	encode := func() string {
		b, err := json.Marshal(native)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := Recovery(strings.NewReader(encode()), now, false); got.State != Healthy {
		t.Fatal(got)
	}
	// Exporting the same observation later must not reset its backup age.
	if got := Recovery(strings.NewReader(encode()), now.Add(181*time.Second), false); got.State != Stale {
		t.Fatal(got)
	}
	native["observed_at"] = now.Add(-250 * time.Second).Format(time.RFC3339Nano)
	native["age_seconds"] = 700.0
	if got := Recovery(strings.NewReader(encode()), now, false); got.Reason != "BACKUP_STALE" {
		t.Fatal(got)
	}
	native["age_seconds"] = 650.0 // Exact native900-second boundary remains accepted.
	if got := Recovery(strings.NewReader(encode()), now, false); got.State != Healthy {
		t.Fatal(got)
	}
	if got := Recovery(strings.NewReader(encode()), now, true); got.Reason != "REVIEW_REQUIRED" {
		t.Fatal(got)
	}
}

func TestMissingMalformedAndUntrustedHealthNeverHealthy(t *testing.T) {
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	for _, raw := range []string{"", "{}", "null", `{"healthy":true}`, `{"healthy":true} {}`, `{"healthy":true,"observed_at":"invalid"}`, `{"raw_credential":"must-not-appear-in-output"}`} {
		got := Recovery(strings.NewReader(raw), now, false)
		if got.State != Unavailable || strings.Contains(got.Reason, "must-not") {
			t.Fatalf("unsafe observation: %+v", got)
		}
	}
	if got := Recovery(nil, now, false); got.State != Unavailable {
		t.Fatal(got)
	}
	for _, change := range []string{"future", "negative", "integrity", "held", "unhealthy", "oversized"} {
		v := map[string]any{"healthy": true, "observed_at": now.Format(time.RFC3339Nano), "age_seconds": 1, "ciphertext_integrity": true, "id": "synthetic", "classification": "production"}
		switch change {
		case "future":
			v["observed_at"] = now.Add(time.Second).Format(time.RFC3339Nano)
		case "negative":
			v["age_seconds"] = -1
		case "integrity":
			v["ciphertext_integrity"] = false
		case "held":
			v["classification"] = "rehearsal"
		case "unhealthy":
			v["healthy"] = false
		case "oversized":
			v["id"] = strings.Repeat("x", 5000)
		}
		b, _ := json.Marshal(v)
		if got := Recovery(strings.NewReader(string(b)), now, false); got.State == Healthy {
			t.Fatalf("%s incorrectly healthy", change)
		}
	}
}

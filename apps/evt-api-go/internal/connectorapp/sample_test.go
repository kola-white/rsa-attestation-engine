package connectorapp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	rs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/reviewersample"
)

func TestReviewerSampleConfigurationIsPrivateDistinctAndOptional(t *testing.T) {
	path, f := protectedFixture(t)
	dir := filepath.Dir(path)
	spec := &ReviewerSampleConfig{Enabled: true, Account: "f0000000-0000-4000-8000-000000000011", FixtureFile: filepath.Join(dir, "sample-private.json"), InstallationFile: filepath.Join(dir, "sample-installation.json"), StateKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)), ReferenceKey: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))}
	f.ReviewerSample = spec
	writeConfig(t, path, f)
	// Runtime parsing keeps the tombstone even if the optional sample cannot be
	// loaded. The explicit operator requires actual valid private fixture data.
	loaded, e := load(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = loadSample(loaded); e == nil {
		t.Fatal("missing fixture admitted")
	}
	if _, _, e = ControlConfig(path); e == nil {
		t.Fatal("operator accepted missing sample")
	}
	fixture, e := rs.Generate(time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(fixture)
	if e = os.WriteFile(spec.FixtureFile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = ControlConfig(path); e != nil {
		t.Fatal("bounded private sample rejected", e)
	}
	for _, change := range []func(*ReviewerSampleConfig){func(s *ReviewerSampleConfig) { s.Account = "caller-chosen" }, func(s *ReviewerSampleConfig) { s.StateKey = f.StateKey }, func(s *ReviewerSampleConfig) { s.ReferenceKey = s.StateKey }, func(s *ReviewerSampleConfig) { s.FixtureFile = "relative" }, func(s *ReviewerSampleConfig) { s.InstallationFile = s.FixtureFile }} {
		clone := *spec
		change(&clone)
		f.ReviewerSample = &clone
		writeConfig(t, path, f)
		if _, e = load(path); e == nil {
			t.Fatal("unsafe sample configuration accepted")
		}
	}
	f.ReviewerSample = spec
	writeConfig(t, path, f)
	if e = os.Chmod(spec.FixtureFile, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e = ControlConfig(path); e == nil {
		t.Fatal("publicly readable sample keys accepted")
	}
	if e = os.Chmod(spec.FixtureFile, 0600); e != nil {
		t.Fatal(e)
	}
	spec.Enabled = false
	writeConfig(t, path, f)
	if e = os.Remove(spec.FixtureFile); e != nil {
		t.Fatal(e)
	}
	if _, _, e = ControlConfig(path); e != nil {
		t.Fatal("disabled account tombstone depends on private fixture", e)
	}
}
func TestSampleAdmissionNeedsIndependentExactCommittedReceipt(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	path := filepath.Join(dir, "receipt.json")
	marker := "expected-installation-sha"
	check := sampleAdmission(path, func() string { return marker })
	if check() {
		t.Fatal("missing installation admitted")
	}
	for _, r := range []SampleInstallation{{Profile: rs.Profile, InstallationSHA256: marker}, {Profile: rs.Profile, InstallationSHA256: "other", Committed: true}, {Profile: "other", InstallationSHA256: marker, Committed: true}} {
		raw, _ := json.Marshal(r)
		os.WriteFile(path, raw, 0600)
		if check() {
			t.Fatal("uncommitted or wrong installation admitted")
		}
	}
	raw, _ := json.Marshal(SampleInstallation{Profile: rs.Profile, InstallationSHA256: marker, Committed: true})
	os.WriteFile(path, raw, 0600)
	if !check() {
		t.Fatal("exact installation rejected")
	}
	os.Chmod(path, 0644)
	if check() {
		t.Fatal("insecure installation receipt accepted")
	}
}

package connectorcontrol

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

type HeldRecovery struct {
	Contract            string          `json:"contract"`
	PreviousEpochSHA256 string          `json:"previousEpochSHA256"`
	NextEpochSHA256     string          `json:"nextEpochSHA256"`
	ArchiveSHA256       string          `json:"archiveSHA256"`
	Checkpoint          json.RawMessage `json:"checkpoint"`
	Trust               string          `json:"trust"`
	Status              string          `json:"status"`
	Snapshot            json.RawMessage `json:"snapshot"`
}

func PrepareHeld(before, after app.FileConfig, source *cs.SQLStore, archive cs.RecoveryArchive, checkpoint []byte, trust, status string) (HeldRecovery, error) {
	old, e := source.RecoveryTrust(archive, pa.ProfileStateKey(before.Trust))
	if e != nil {
		return HeldRecovery{}, ErrIntent
	}
	if _, e = pt.RestoreProfileCheckpoint(old, before.Trust); e != nil {
		return HeldRecovery{}, ErrIntent
	}
	if _, e = pt.RestoreProfileCheckpoint(checkpoint, before.Trust); e != nil {
		return HeldRecovery{}, ErrIntent
	}
	state, e := pt.MergeRetained(old, checkpoint)
	if e != nil {
		return HeldRecovery{}, ErrIntent
	}
	p := before.Trust.Policy
	p.Now = time.Now().Unix()
	if _, e = pt.ObservePublication(trust, status, before.Trust.Anchor, p, state); e != nil {
		return HeldRecovery{}, ErrIntent
	}
	snapshot, e := state.Snapshot()
	if e != nil || len(snapshot) > 2<<20 {
		return HeldRecovery{}, ErrIntent
	}
	b, _ := json.Marshal(archive)
	return HeldRecovery{Contract: "cvera.mcp03.held-recovery.v1", PreviousEpochSHA256: hash(before.Epoch), NextEpochSHA256: hash(after.Epoch), ArchiveSHA256: hash(string(b)), Checkpoint: checkpoint, Trust: trust, Status: status, Snapshot: snapshot}, nil
}
func ValidateHeld(before, after app.FileConfig, source *cs.SQLStore, archive cs.RecoveryArchive, in HeldRecovery, historical bool) error {
	b, _ := json.Marshal(archive)
	if in.Contract != "cvera.mcp03.held-recovery.v1" || in.PreviousEpochSHA256 != hash(before.Epoch) || in.NextEpochSHA256 != hash(after.Epoch) || in.ArchiveSHA256 != hash(string(b)) || len(in.Snapshot) > 2<<20 {
		return ErrIntent
	}
	old, e := source.RecoveryTrust(archive, pa.ProfileStateKey(before.Trust))
	if e != nil {
		return ErrIntent
	}
	if _, e = pt.RestoreProfileCheckpoint(old, before.Trust); e != nil {
		return ErrIntent
	}
	if _, e = pt.RestoreProfileCheckpoint(in.Checkpoint, before.Trust); e != nil {
		return ErrIntent
	}
	state, e := pt.MergeRetained(old, in.Checkpoint)
	if e != nil {
		return ErrIntent
	}
	// Reconciliation still checks signature/applicability historically. Exact
	// snapshot equality is additionally checked against committed ciphertext by
	// RecoverHeld; this branch cannot write a historical replacement.
	if historical {
		p := before.Trust.Policy
		p.Now = time.Now().Unix()
		if _, e = pt.InspectPublication(in.Trust, in.Status, before.Trust.Anchor, p, true); e != nil {
			return ErrIntent
		}
		if _, e = pt.RestoreState(in.Snapshot); e != nil {
			return ErrIntent
		}
		_, e = state.Snapshot()
		return e
	}
	expected, e := PrepareHeld(before, after, source, archive, in.Checkpoint, in.Trust, in.Status)
	if e != nil || !bytes.Equal(expected.Snapshot, in.Snapshot) {
		return ErrIntent
	}
	return nil
}

type RecoveryPlan struct {
	Contract               string   `json:"contract"`
	PreviousEpochSHA256    string   `json:"previousEpochSHA256"`
	NextEpochSHA256        string   `json:"nextEpochSHA256"`
	NewConfigurationSHA256 string   `json:"newConfigurationSHA256"`
	Instructions           []string `json:"instructions"`
}

func random() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", ErrIntent
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func PrepareRecovery(c app.FileConfig) (app.FileConfig, RecoveryPlan, error) {
	next := c
	var e error
	if next.Epoch, e = random(); e != nil {
		return app.FileConfig{}, RecoveryPlan{}, e
	}
	if next.Generation, e = random(); e != nil {
		return app.FileConfig{}, RecoveryPlan{}, e
	}
	if next.OAuthSecret, e = random(); e != nil {
		return app.FileConfig{}, RecoveryPlan{}, e
	}
	// Retain the existing data key for controlled re-encryption/history. No
	// issuer key, authority window, audience or claim policy is changed.
	plan, e := RecoveryPlanFor(c, next)
	return next, plan, e
}

// RecoveryPlanFor reconciles already-prepared files without generating new
// secrets or resetting a fence. This handles a failure between the two durable
// preparation writes.
func RecoveryPlanFor(c, next app.FileConfig) (RecoveryPlan, error) {
	for _, v := range []string{next.Epoch, next.Generation, next.OAuthSecret} {
		b, e := base64.RawURLEncoding.DecodeString(v)
		if e != nil || len(b) != 32 {
			return RecoveryPlan{}, ErrIntent
		}
	}
	plan := RecoveryPlan{Contract: "cvera.mcp03.recovery-fence.v1", PreviousEpochSHA256: hash(c.Epoch), NextEpochSHA256: hash(next.Epoch), Instructions: []string{
		"Keep the connector and all application writers stopped/fenced before any database restoration; this tool performs no restoration.",
		"Install the new external epoch fence and confirm the owner-held disabled state. Old processes/configurations must remain blocked.",
		"Preserve the prepared configurations, intent, backup ciphertext, restored encrypted connector records and protected history before changes.",
		"Reconcile/re-encrypt only connector records under the new epoch, revoke all old client grants/challenges, and preserve historical private receipts. Never initialize missing history as a normal start.",
		"Advance trust/status floors from protected independent checkpoints and authenticated current public material; do not infer current freshness from backup time.",
		"Keep genuine readiness false pending explicit recovery review; require fresh client connection and holder authorization. Do not change issuer permissions or human adjudication.",
	}}
	b, _ := json.Marshal(next)
	plan.NewConfigurationSHA256 = hash(string(b))
	if ValidateRecovery(c, next, plan) != nil {
		return RecoveryPlan{}, ErrIntent
	}
	return plan, nil
}
func ValidateRecovery(before, after app.FileConfig, plan RecoveryPlan) error {
	if plan.Contract != "cvera.mcp03.recovery-fence.v1" || plan.PreviousEpochSHA256 != hash(before.Epoch) || plan.NextEpochSHA256 != hash(after.Epoch) || before.Epoch == after.Epoch || before.Generation == after.Generation || before.OAuthSecret == after.OAuthSecret {
		return ErrIntent
	}
	b, _ := json.Marshal(after)
	if plan.NewConfigurationSHA256 != hash(string(b)) {
		return ErrIntent
	}
	expected := after
	expected.Epoch = before.Epoch
	expected.Generation = before.Generation
	expected.OAuthSecret = before.OAuthSecret
	x, _ := json.Marshal(expected)
	y, _ := json.Marshal(before)
	if !bytes.Equal(x, y) {
		return ErrIntent
	}
	return nil
}

// WriteFence replaces only the existing protected fence, accepting an exact
// previous or already-applied next epoch. A mismatched fence is not reset.
func WriteFence(before, after app.FileConfig) error {
	if before.FenceFile != after.FenceFile || before.Epoch == after.Epoch || !filepath.IsAbs(before.FenceFile) {
		return ErrIntent
	}
	parent, e := os.Lstat(filepath.Dir(before.FenceFile))
	if e != nil || !parent.IsDir() || parent.Mode().Perm()&0077 != 0 {
		return ErrIntent
	}
	st, e := os.Lstat(before.FenceFile)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 256 {
		return ErrIntent
	}
	fd, e := unix.Open(before.FenceFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return ErrIntent
	}
	fence := os.NewFile(uintptr(fd), before.FenceFile)
	var actual unix.Stat_t
	if unix.Fstat(fd, &actual) != nil || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Mode&0077 != 0 || actual.Size > 256 || (os.Geteuid() != 0 && actual.Uid != uint32(os.Geteuid())) {
		fence.Close()
		return ErrIntent
	}
	b := make([]byte, 257)
	n, e := fence.Read(b)
	fence.Close()
	if e != nil || n > 256 {
		return ErrIntent
	}
	current := strings.TrimSpace(string(b[:n]))
	if current == after.Epoch {
		return syncDirectory(filepath.Dir(before.FenceFile))
	}
	if current != before.Epoch {
		return ErrIntent
	}
	temporary := before.FenceFile + ".recovery-next"
	f, e := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrIntent
	}
	if os.Geteuid() == 0 {
		if owner, ok := st.Sys().(*syscall.Stat_t); ok {
			if e = f.Chown(int(owner.Uid), int(owner.Gid)); e != nil {
				f.Close()
				return ErrIntent
			}
		}
	}
	if _, e = f.WriteString(after.Epoch + "\n"); e != nil {
		f.Close()
		return ErrIntent
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return ErrIntent
	}
	if e = f.Close(); e != nil {
		return ErrIntent
	}
	if e = os.Rename(temporary, before.FenceFile); e != nil {
		return ErrIntent
	}
	return syncDirectory(filepath.Dir(before.FenceFile))
}
func syncDirectory(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return ErrIntent
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrIntent
	}
	return nil
}

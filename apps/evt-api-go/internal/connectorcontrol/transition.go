package connectorcontrol

import (
	"bytes"
	"encoding/json"
	"github.com/google/uuid"
	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	cs "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorstate"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
	"time"
)

type AnchorTransition struct {
	Contract      string          `json:"contract"`
	Operation     string          `json:"operation"`
	BeforeSHA256  string          `json:"beforeSHA256"`
	AfterSHA256   string          `json:"afterSHA256"`
	ArchiveSHA256 string          `json:"archiveSHA256"`
	OldTrust      string          `json:"oldTrust"`
	OldStatus     string          `json:"oldStatus"`
	Trust         string          `json:"trust"`
	Status        string          `json:"status"`
	Snapshot      json.RawMessage `json:"snapshot"`
	PreparedUTC   time.Time       `json:"preparedUTC"`
	ExecuteUntil  time.Time       `json:"executeUntil"`
	RecordExpires time.Time       `json:"recordExpires"`
}

func transitionConfig(before, after app.FileConfig) bool {
	if before.Trust.Anchor.KID == after.Trust.Anchor.KID || before.Trust.Anchor.Key.N == after.Trust.Anchor.Key.N || after.Trust.Policy.MinTrustVersion < before.Trust.Policy.MinTrustVersion || after.Trust.Policy.MinStatusVersion < before.Trust.Policy.MinStatusVersion {
		return false
	}
	// Dedicated broker renewal may accompany the pin change; all epoch, data,
	// OAuth/reference secrets, policies, endpoints and usage limits stay exact.
	expected := after
	expected.Trust.Anchor = before.Trust.Anchor
	expected.Trust.Policy.MinTrustVersion = before.Trust.Policy.MinTrustVersion
	expected.Trust.Policy.MinStatusVersion = before.Trust.Policy.MinStatusVersion
	expected.RequestKID = before.RequestKID
	expected.RequestKeyFile = before.RequestKeyFile
	expected.RequestFrom = before.RequestFrom
	expected.RequestUntil = before.RequestUntil
	x, _ := json.Marshal(expected)
	y, _ := json.Marshal(before)
	return bytes.Equal(x, y)
}

func PrepareAnchorTransition(before, after app.FileConfig, source *cs.SQLStore, archive cs.RecoveryArchive, oldTrust, oldStatus, trust, status, operation string) (AnchorTransition, error) {
	id, e := uuid.Parse(operation)
	if e != nil || id == uuid.Nil || id.String() != operation || !transitionConfig(before, after) {
		return AnchorTransition{}, ErrIntent
	}
	old, e := source.RecoveryTrust(archive, pa.ProfileStateKey(before.Trust))
	if e != nil {
		return AnchorTransition{}, ErrIntent
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	b, a := before.Trust, after.Trust
	b.Policy.Now = now.Unix()
	a.Policy.Now = now.Unix()
	checkpoints, e := pt.TransitionAnchor(old, b, a, oldTrust, oldStatus, trust, status)
	if e != nil {
		return AnchorTransition{}, ErrIntent
	}
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	z, _ := json.Marshal(archive)
	return AnchorTransition{Contract: "cvera.mcp03.anchor-transition.v1", Operation: operation, BeforeSHA256: hash(string(x)), AfterSHA256: hash(string(y)), ArchiveSHA256: hash(string(z)), OldTrust: oldTrust, OldStatus: oldStatus, Trust: trust, Status: status, Snapshot: checkpoints.Next, PreparedUTC: now, ExecuteUntil: now.Add(15 * time.Minute), RecordExpires: now.Add(30 * 24 * time.Hour)}, nil
}

func ValidateAnchorTransition(before, after app.FileConfig, source *cs.SQLStore, archive cs.RecoveryArchive, in AnchorTransition, reconcile bool) error {
	x, _ := json.Marshal(before)
	y, _ := json.Marshal(after)
	z, _ := json.Marshal(archive)
	id, e := uuid.Parse(in.Operation)
	if e != nil || id == uuid.Nil || id.String() != in.Operation || in.Contract != "cvera.mcp03.anchor-transition.v1" || in.BeforeSHA256 != hash(string(x)) || in.AfterSHA256 != hash(string(y)) || in.ArchiveSHA256 != hash(string(z)) || !transitionConfig(before, after) || in.PreparedUTC.IsZero() || !in.ExecuteUntil.Equal(in.PreparedUTC.Add(15*time.Minute)) || !in.RecordExpires.Equal(in.PreparedUTC.Add(30*24*time.Hour)) || time.Now().Before(in.PreparedUTC) {
		return ErrIntent
	}
	if !reconcile && !time.Now().Before(in.ExecuteUntil) {
		return ErrIntent
	}
	old, e := source.RecoveryTrust(archive, pa.ProfileStateKey(before.Trust))
	if e != nil {
		return ErrIntent
	}
	b, a := before.Trust, after.Trust
	now := time.Now().Unix()
	if reconcile {
		now = in.PreparedUTC.Unix()
	}
	b.Policy.Now = now
	a.Policy.Now = now
	expected, e := pt.TransitionAnchor(old, b, a, in.OldTrust, in.OldStatus, in.Trust, in.Status)
	if e != nil || !bytes.Equal(expected.Next, in.Snapshot) {
		return ErrIntent
	}
	return nil
}

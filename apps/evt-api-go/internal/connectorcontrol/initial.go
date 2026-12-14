// Package connectorcontrol prepares explicit owner operations. It is not
// imported by the running API and contains no activation or issuance operation.
package connectorcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	app "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorapp"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
	pa "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/presentationaccess"
)

var ErrIntent = errors.New("MCP03_OWNER_INTENT_UNAVAILABLE: preserve and reconcile existing evidence; do not reset state")

type InitialIntent struct {
	Contract    string          `json:"contract"`
	EpochSHA256 string          `json:"epochSHA256"`
	ProfileKey  string          `json:"profileKey"`
	PreparedUTC string          `json:"preparedUTC"`
	Trust       string          `json:"trust"`
	Status      string          `json:"status"`
	Snapshot    json.RawMessage `json:"snapshot"`
}

func hash(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func PrepareInitial(c app.FileConfig, trust, status string) (InitialIntent, error) {
	p := c.Trust.Policy
	p.Now = time.Now().Unix()
	state := pt.NewState()
	if _, e := pt.ObservePublication(trust, status, c.Trust.Anchor, p, state); e != nil {
		return InitialIntent{}, ErrIntent
	}
	b, e := state.Snapshot()
	if e != nil || len(b) > 2<<20 {
		return InitialIntent{}, ErrIntent
	}
	return InitialIntent{Contract: "cvera.mcp03.initial-state.v1", EpochSHA256: hash(c.Epoch), ProfileKey: pa.ProfileStateKey(c.Trust), PreparedUTC: time.Now().UTC().Format(time.RFC3339), Trust: trust, Status: status, Snapshot: b}, nil
}
func ValidateInitial(c app.FileConfig, in InitialIntent, historicalReconcileOnly bool) error {
	if in.Contract != "cvera.mcp03.initial-state.v1" || in.EpochSHA256 != hash(c.Epoch) || in.ProfileKey != pa.ProfileStateKey(c.Trust) || len(in.Snapshot) > 2<<20 {
		return ErrIntent
	}
	if _, e := pt.RestoreState(in.Snapshot); e != nil {
		return ErrIntent
	}
	p := c.Trust.Policy
	p.Now = time.Now().Unix()
	if historicalReconcileOnly {
		if _, e := pt.InspectPublication(in.Trust, in.Status, c.Trust.Anchor, p, true); e != nil {
			return ErrIntent
		}
		return nil
	}
	expected, e := PrepareInitial(c, in.Trust, in.Status)
	if e != nil || !bytes.Equal(expected.Snapshot, in.Snapshot) {
		return ErrIntent
	}
	return nil
}

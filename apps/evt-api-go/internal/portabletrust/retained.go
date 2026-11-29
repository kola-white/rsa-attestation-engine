package portabletrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Snapshot retains authenticated public artifacts and their high-water marks.
// It is trusted verifier-local state, never a credential-sender input. Protect
// its storage and recovery against rollback; this is not a signed trust bundle.
func (s *State) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.data)
}

// RestoreState restores only a bounded, trusted local snapshot. Authentication
// and applicability of artifacts on use remain the responsibility of Verify.
func RestoreState(raw []byte) (*State, error) {
	if len(raw) > 16<<20 {
		return nil, errors.New("state too large")
	}
	var data map[string]entry
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&data) != nil || data == nil || len(data) > 256 {
		return nil, errors.New("invalid state")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("trailing state")
	}
	for k, v := range data {
		if len(k) == 0 || len(k) > 2048 || v.Version < 1 || v.Version > safeMax || v.Iat < 0 || v.Iat > safeMax || len(v.Raw) == 0 || len(v.Raw) > MaxBytes {
			return nil, errors.New("invalid state entry")
		}
	}
	return &State{data: data}, nil
}

package portabletrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Snapshot retains authenticated public artifacts and their high-water marks.
// It is trusted verifier-local state, never a credential-sender input. Protect
// its storage and recovery against rollback; this is not a signed trust bundle.
func (s *State) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.data)
}

// RestoreProfileCheckpoint requires a nonempty protected local checkpoint for
// this exact configured anchor/issuer/URI. A different profile is not an
// independent floor for recovery. Artifact authentication still occurs on use.
func RestoreProfileCheckpoint(raw []byte, in Input) (*State, error) {
	s, e := RestoreState(raw)
	if e != nil {
		return nil, e
	}
	prefix := scope(in)
	if _, ok := s.data[prefix+"/trust"]; !ok {
		return nil, errors.New("missing profile trust checkpoint")
	}
	for key := range s.data {
		if key == prefix+"/trust" {
			continue
		}
		if !strings.HasPrefix(key, prefix+"/status/") || !uri(strings.TrimPrefix(key, prefix+"/status/")) {
			return nil, errors.New("foreign profile checkpoint")
		}
	}
	return s, nil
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

// MergeRetained joins two protected verifier-owned recovery checkpoints. Never
// accept either argument from a credential sender. It preserves every known
// floor and rejects equivocation or crossed version/time histories; it does not
// authenticate artifacts or establish their current freshness.
func MergeRetained(first, second []byte) (*State, error) {
	a, err := RestoreState(first)
	if err != nil {
		return nil, err
	}
	b, err := RestoreState(second)
	if err != nil {
		return nil, err
	}
	for k, next := range b.data {
		old, ok := a.data[k]
		if !ok {
			a.data[k] = next
			continue
		}
		if next.Version == old.Version {
			if next.Iat != old.Iat || next.Raw != old.Raw {
				return nil, errors.New("recovery equivocation")
			}
		} else if next.Version > old.Version {
			if next.Iat < old.Iat {
				return nil, errors.New("crossed recovery history")
			}
			a.data[k] = next
		} else if next.Iat > old.Iat {
			return nil, errors.New("crossed recovery history")
		}
	}
	if len(a.data) > 256 {
		return nil, errors.New("recovery state too large")
	}
	return a, nil
}

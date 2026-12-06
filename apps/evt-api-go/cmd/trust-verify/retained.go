package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"

	hp "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/holderpresentation"
	pt "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portabletrust"
)

type localState struct {
	Version int             `json:"version"`
	Trust   json.RawMessage `json:"trust"`
	Replay  []string        `json:"replay"`
}

// One exclusive local directory; no distributed-storage or rollback-resistant
// hardware claim. A stale lock or uncertain write requires reconciliation.
func loadRetained(dir string) (*pt.State, *hp.Store, func() error, error) {
	fail := func() (*pt.State, *hp.Store, func() error, error) {
		return nil, nil, nil, errors.New("private verifier state unavailable; reconcile before retry")
	}
	d, err := os.Lstat(dir)
	if err != nil || !d.IsDir() || d.Mode()&os.ModeSymlink != 0 || d.Mode().Perm()&0077 != 0 {
		return fail()
	}
	lock := filepath.Join(dir, "verification.lock")
	f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fail()
	}
	if err = f.Close(); err != nil {
		return fail()
	}
	state, replay := pt.NewState(), hp.NewStore()
	path := filepath.Join(dir, "state.json")
	if stat, e := os.Lstat(path); e == nil {
		if !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 || stat.Size() > 16<<20 {
			return fail()
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return fail()
		}
		var saved localState
		if json.Unmarshal(raw, &saved) != nil || saved.Version != 1 {
			return fail()
		}
		state, e = pt.RestoreState(saved.Trust)
		if e != nil {
			return fail()
		}
		replay, e = hp.RestoreStore(saved.Replay)
		if e != nil {
			return fail()
		}
	} else if !os.IsNotExist(e) {
		return fail()
	}
	commit := func() error {
		trust, err := state.Snapshot()
		if err != nil {
			return err
		}
		consumed := replay.Consumed()
		if _, err := hp.RestoreStore(consumed); err != nil {
			return err
		}
		sort.Strings(consumed)
		raw, err := json.Marshal(localState{1, trust, consumed})
		if err != nil || len(raw) > 16<<20 {
			return errors.New("state capacity exceeded")
		}
		next := filepath.Join(dir, "state.next")
		file, err := os.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if _, err = file.Write(raw); err != nil {
			file.Close()
			return err
		}
		if err = file.Sync(); err != nil {
			file.Close()
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		if err = os.Rename(next, path); err != nil {
			return err
		}
		directory, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer directory.Close()
		if err = directory.Sync(); err != nil {
			return err
		}
		return os.Remove(lock)
	}
	return state, replay, commit, nil
}

package main

import (
	"bytes"
	"encoding/json"
	pub "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/portablepublication"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Exact operator-selected public predecessor only. A root-owned bind mount may
// grant the nonroot publisher group read, never write or public access.
func readPredecessor(path string) (*pub.Predecessor, error) {
	if !filepath.IsAbs(path) {
		return nil, errAdmission
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, errAdmission
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 3<<20 || st.Mode().Perm()&0037 != 0 {
		return nil, errAdmission
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
		return nil, errAdmission
	}
	raw, e := io.ReadAll(io.LimitReader(f, (3<<20)+1))
	if e != nil || len(raw) > 3<<20 {
		return nil, errAdmission
	}
	var p pub.Predecessor
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return nil, errAdmission
	}
	// Canonical encoding also rejects duplicate fields and ambiguous shapes.
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return nil, errAdmission
	}
	return &p, nil
}

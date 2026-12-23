package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	op "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/opsmonitor"
)

var errAdmission = errors.New("publication_admission_unavailable")

// A root-operated transport copies the existing native health observation over
// approved authenticated SSH. Mount its private DIRECTORY read-only, so atomic
// health replacements remain visible. No client input can select this source.
func recoveryAdmission(path string, now time.Time) error {
	if !filepath.IsAbs(path) {
		return errAdmission
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return errAdmission
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 || st.Mode().Perm()&0077 != 0 {
		return errAdmission
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); !ok || raw.Uid != uint32(os.Geteuid()) {
		return errAdmission
	}
	f, err := os.Open(path)
	if err != nil {
		return errAdmission
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return errAdmission
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return errAdmission
	}
	_, markerErr := os.Lstat(filepath.Join(filepath.Dir(path), "BACKUP_REVIEW_REQUIRED"))
	review := markerErr == nil || !os.IsNotExist(markerErr)
	// Check actual now first (including future-date rejection), then reserve the
	// entire existing 120-second job budget inside the UNCHANGED 300s/900s limits.
	for _, at := range []time.Time{now, now.Add(120 * time.Second)} {
		if op.Recovery(bytes.NewReader(raw), at, review).State != op.Healthy {
			return errAdmission
		}
	}
	return nil
}

func reserveAdmission() error {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil || op.MemoryReserve(bytes.NewReader(raw)).State != op.Healthy {
		return errAdmission
	}
	// Retain the 256MiB floor after the entire 64MiB worker allocation. The
	// supervised runtime must enforce that allocation, not merely estimate RSS.
	spare := false
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "MemAvailable:" && f[2] == "kB" {
			k, e := strconv.ParseUint(f[1], 10, 64)
			spare = e == nil && k >= (256+64)*1024
		}
	}
	var st syscall.Statfs_t
	if !spare || syscall.Statfs("/", &st) != nil || st.Bsize <= 0 || op.DiskReserve(uint64(st.Bavail)*uint64(st.Bsize)).State != op.Healthy {
		return errAdmission
	}
	return nil
}

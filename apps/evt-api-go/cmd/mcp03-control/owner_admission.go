package main

import (
	"bytes"
	ctl "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/connectorcontrol"
	op "github.com/kola-white/rsa-attestation-engine/apps/evt-api-go/internal/opsmonitor"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ownerAdmission() error {
	file := "/run/cvera/recovery/managed-health.json"
	raw, e := read(file, 4096, true)
	if e != nil || len(raw) > 4096 {
		return ctl.ErrIntent
	}
	_, marker := os.Lstat(filepath.Join(filepath.Dir(file), "BACKUP_REVIEW_REQUIRED"))
	review := marker == nil || !os.IsNotExist(marker)
	now := time.Now()
	if op.Recovery(bytes.NewReader(raw), now, review).State != op.Healthy || op.Recovery(bytes.NewReader(raw), now.Add(120*time.Second), review).State != op.Healthy {
		return ctl.ErrIntent
	}
	memory, e := os.ReadFile("/proc/meminfo")
	if e != nil || op.MemoryReserve(bytes.NewReader(memory)).State != op.Healthy {
		return ctl.ErrIntent
	}
	spare := false
	for _, line := range strings.Split(string(memory), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "MemAvailable:" && f[2] == "kB" {
			k, e := strconv.ParseUint(f[1], 10, 64)
			spare = e == nil && k >= (256+64)*1024
		}
	}
	if !spare {
		return ctl.ErrIntent
	}
	var disk syscall.Statfs_t
	if syscall.Statfs("/", &disk) != nil || disk.Bsize <= 0 || op.DiskReserve(uint64(disk.Bavail)*uint64(disk.Bsize)).State != op.Healthy {
		return ctl.ErrIntent
	}
	return nil
}

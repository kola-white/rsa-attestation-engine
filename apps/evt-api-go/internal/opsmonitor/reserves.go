package opsmonitor

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// MemoryReserve consumes the existing Linux MemAvailable measurement. The
// accepted 256MiB floor is a held-operation safeguard, not pilot capacity.
func MemoryReserve(r io.Reader) Observation {
	if r == nil {
		return Observation{Unavailable, "MEMORY_UNAVAILABLE"}
	}
	s := bufio.NewScanner(io.LimitReader(r, 65536))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 0 || f[0] != "MemAvailable:" {
			continue
		}
		if len(f) != 3 || f[2] != "kB" {
			break
		}
		k, e := strconv.ParseUint(f[1], 10, 64)
		if e != nil {
			break
		}
		if k < 256*1024 {
			return Observation{Unhealthy, "MEMORY_RESERVE_LOW"}
		}
		return Observation{Healthy, "MEMORY_RESERVE_PRESENT"}
	}
	return Observation{Unavailable, "MEMORY_UNAVAILABLE"}
}

func DiskReserve(availableBytes uint64) Observation {
	if availableBytes < 3*1024*1024*1024 {
		return Observation{Unhealthy, "DISK_RESERVE_LOW"}
	}
	return Observation{Healthy, "DISK_RESERVE_PRESENT"}
}
